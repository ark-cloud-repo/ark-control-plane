package images

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	rawURLPattern   = regexp.MustCompile(`https?://[^\s"']+`)
	queryTokPattern = regexp.MustCompile(`(?i)([?&](?:token|sig|signature|x-amz-[^=\s]+|auth|key|password|secret)=[^\s&"']+)`)
)

func SanitizePublicError(err error) error {
	if err == nil {
		return nil
	}
	return sanitizeURLImportError(err)
}

func SanitizePublicMessage(raw string) string {
	cleaned := rawURLPattern.ReplaceAllString(raw, "[redacted-url]")
	cleaned = queryTokPattern.ReplaceAllString(cleaned, "[redacted-param]")
	return cleaned
}

func sanitizeURLImportError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrSSRFBlockedTarget):
		return fmt.Errorf("%w: target IP or host is blocked by SSRF policy", ErrSSRFBlockedTarget)
	case errors.Is(err, ErrSSRFTooManyRedirects):
		return fmt.Errorf("%w: exceeded maximum HTTP redirect hops", ErrSSRFTooManyRedirects)
	case errors.Is(err, ErrInvalidImageURL):
		return fmt.Errorf("%w: malformed or missing source URL", ErrInvalidImageURL)
	case errors.Is(err, ErrPrivateLANDisallowed):
		return fmt.Errorf("%w: private LAN import is disabled", ErrPrivateLANDisallowed)
	case errors.Is(err, ErrHTTPDowngradeRejected):
		return fmt.Errorf("%w: insecure HTTP URL or downgrade is blocked", ErrHTTPDowngradeRejected)
	case errors.Is(err, ErrUploadBytesExceeded):
		return fmt.Errorf("%w: image exceeds maximum allowed size", ErrUploadBytesExceeded)
	case errors.Is(err, ErrVirtualSizeExceedsDisk):
		return fmt.Errorf("%w: image virtual size exceeds target PVC capacity", ErrVirtualSizeExceedsDisk)
	case errors.Is(err, ErrDiskSizeOverflow):
		return fmt.Errorf("%w: requested disk size exceeds allowed bounds", ErrDiskSizeOverflow)
	case errors.Is(err, ErrInvalidImageHeader):
		return fmt.Errorf("%w: image header validation failed", ErrInvalidImageHeader)
	case errors.Is(err, ErrChecksumMismatch):
		return fmt.Errorf("%w: downloaded image SHA-256 checksum mismatch", ErrChecksumMismatch)
	case errors.Is(err, ErrStoragePoolRequired):
		return fmt.Errorf("%w: target storage pool is required", ErrStoragePoolRequired)
	case errors.Is(err, ErrStoragePoolNotFound):
		return fmt.Errorf("%w: target storage pool not found", ErrStoragePoolNotFound)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("URL_IMPORT_CANCELED: URL import cancelled: %w", context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("URL_IMPORT_TIMEOUT: URL import timed out: %w", context.DeadlineExceeded)
	case errors.Is(err, ErrCDIUploadFailed):
		return fmt.Errorf("%w: internal CDI upload proxy transfer failed", ErrCDIUploadFailed)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return fmt.Errorf("URL_IMPORT_TIMEOUT: remote image fetch timed out")
		}
		if strings.Contains(strings.ToLower(urlErr.Error()), "redirect") {
			return fmt.Errorf("URL_IMPORT_REDIRECT_FAILED: remote redirect rejected")
		}
		return fmt.Errorf("URL_IMPORT_CONNECT_FAILED: failed to fetch remote image")
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "HTTP_") {
		parts := strings.SplitN(msg, ":", 2)
		return fmt.Errorf("%s: upstream image server returned HTTP error", strings.TrimSpace(parts[0]))
	}
	sanitized := SanitizePublicMessage(msg)
	if sanitized != msg {
		return fmt.Errorf("URL_IMPORT_FAILED: upstream image transfer failed")
	}
	return errors.New(sanitized)
}

func (r *Registry) InitImageUpload(ctx context.Context, actor string, req *arkv1.InitImageUploadRequest) (*arkv1.InitImageUploadResponse, error) {
	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("image name is required")
	}
	if req.Format == arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED || req.Format == arkv1.ImageFormat_IMAGE_FORMAT_OCI {
		return nil, fmt.Errorf("unsupported upload format %s", req.Format.String())
	}
	if req.ExpectedSizeBytes > r.maxUploadBytes {
		return nil, fmt.Errorf("%w: expected_size_bytes %d exceeds max_upload_bytes %d", ErrUploadBytesExceeded, req.ExpectedSizeBytes, r.maxUploadBytes)
	}
	pool, err := r.resolveAndValidatePool(req.StoragePool)
	if err != nil {
		return nil, err
	}
	pvcGiB, maxVirtualBytes, err := ComputePvcGiBAndMaxVirtualBytes(req.ExpectedSizeBytes, req.VirtualDiskGib, r.maxPvcGiB)
	if err != nil {
		return nil, err
	}

	id := allocateImageID(req.Name)
	token, err := randomSessionToken()
	if err != nil {
		return nil, err
	}
	expiresAt := r.now().Add(r.uploadIdleTimeout)
	r.mu.Lock()
	r.creatingImages[id] = true
	r.localManaged[id] = true
	r.mu.Unlock()

	labels := map[string]string{
		"ark.cloud/image-id": id,
	}
	annotations := map[string]string{
		"ark.cloud/image-name":   strings.TrimSpace(req.Name),
		"ark.cloud/image-os":     firstNonEmptyStr(req.OsFamily, "Linux"),
		"ark.cloud/image-arch":   firstNonEmptyStr(req.Arch, "amd64"),
		"ark.cloud/image-format": req.Format.String(),
		"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
		"ark.cloud/storage-pool": pool,
	}
	if err := r.backend.CreateUploadDataVolume(ctx, id, pool, pvcGiB, labels, annotations); err != nil {
		r.mu.Lock()
		delete(r.creatingImages, id)
		delete(r.localManaged, id)
		r.mu.Unlock()
		return nil, err
	}
	if err := r.backend.CreateDataSource(ctx, id, labels, annotations); err != nil {
		r.mu.Lock()
		delete(r.creatingImages, id)
		r.cleaningUp[id] = true
		r.abortedImages[id] = true
		r.mu.Unlock()
		delErr := r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
		r.mu.Lock()
		delete(r.cleaningUp, id)
		if delErr != nil {
			r.pendingCleanups[id] = arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD
		}
		r.mu.Unlock()
		return nil, err
	}

	img := &arkv1.CatalogImage{
		Id:             id,
		Name:           strings.TrimSpace(req.Name),
		OsFamily:       firstNonEmptyStr(req.OsFamily, "Linux"),
		Arch:           firstNonEmptyStr(req.Arch, "amd64"),
		Format:         req.Format,
		SourceType:     arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
		SourceRef:      "upload://" + id,
		StoragePool:    pool,
		VirtualDiskGib: req.VirtualDiskGib,
		MinDiskGib:     pvcGiB,
		Status:         arkv1.ImageStatus_IMAGE_STATUS_PENDING_UPLOAD,
		StatusMessage:  "Awaiting chunk 0",
		Sha256Checksum: strings.TrimSpace(req.Sha256Checksum),
		CreatedAt:      timestamppb.New(r.now()),
	}
	sess := &uploadSession{
		imageID:         id,
		token:           token,
		actor:           actor,
		format:          req.Format,
		storagePool:     pool,
		expectedBytes:   req.ExpectedSizeBytes,
		maxVirtualBytes: maxVirtualBytes,
		maxUploadBytes:  r.maxUploadBytes,
		expiresAt:       expiresAt,
		cancelCh:        make(chan struct{}),
		hasher:          newSHA256(),
	}

	r.mu.Lock()
	delete(r.creatingImages, id)
	delete(r.abortedImages, id)
	r.images[id] = proto.Clone(img).(*arkv1.CatalogImage)
	r.uploads[id] = sess
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, img, "")
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnInitImageUpload(id, token)
	}

	return &arkv1.InitImageUploadResponse{
		Image:              img,
		UploadSessionToken: token,
		MaxUploadBytes:     r.maxUploadBytes,
		ExpiresAt:          timestamppb.New(expiresAt),
		MaxChunkBytes:      MaxChunkBytes,
	}, nil
}

func (r *Registry) UploadImageChunk(ctx context.Context, actor string, req *arkv1.UploadImageChunkRequest) (*arkv1.UploadImageChunkResponse, error) {
	if req == nil || strings.TrimSpace(req.ImageId) == "" {
		return nil, fmt.Errorf("%w: image_id is required", ErrUploadSessionInvalid)
	}
	if len(req.Data) == 0 || uint32(len(req.Data)) > MaxChunkBytes {
		return nil, fmt.Errorf("%w: chunk length %d must be between 1 and %d bytes", ErrChunkSizeExceeded, len(req.Data), MaxChunkBytes)
	}

	r.mu.Lock()
	sess, ok := r.uploads[req.ImageId]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: upload session not found for %s", ErrUploadSessionInvalid, req.ImageId)
	}

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
	}
	if !tokensEqual(sess.token, req.UploadSessionToken) || (sess.actor != "" && actor != "" && sess.actor != actor) {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: invalid upload session token or actor", ErrUploadSessionInvalid)
	}
	now := r.now()
	if now.After(sess.expiresAt) {
		sess.mu.Unlock()
		_, _ = r.abortSession(context.Background(), sess, "upload session expired")
		return nil, fmt.Errorf("%w: upload session expired", ErrUploadSessionExpired)
	}
	if sess.writeInFlight {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: concurrent chunk write in flight", ErrChunkSequenceMismatch)
	}
	if req.SequenceNumber != sess.nextSeq {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: expected sequence_number %d, got %d", ErrChunkSequenceMismatch, sess.nextSeq, req.SequenceNumber)
	}
	if req.ByteOffset != sess.bytesReceived {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: expected byte_offset %d, got %d", ErrChunkOffsetMismatch, sess.bytesReceived, req.ByteOffset)
	}
	nextBytes := sess.bytesReceived + uint64(len(req.Data))
	if nextBytes > sess.maxUploadBytes || (sess.expectedBytes > 0 && nextBytes > sess.expectedBytes) {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload size %d exceeds allowed limit", ErrUploadBytesExceeded, nextBytes)
	}

	sess.writeInFlight = true
	firstChunk := req.SequenceNumber == 0
	cancelCh := sess.cancelCh
	sess.mu.Unlock()

	clearInFlight := func() {
		sess.mu.Lock()
		sess.writeInFlight = false
		sess.mu.Unlock()
	}

	if firstChunk {
		select {
		case r.uploadSem <- struct{}{}:
		case <-cancelCh:
			clearInFlight()
			return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
		case <-ctx.Done():
			clearInFlight()
			return nil, ctx.Err()
		}
		sess.mu.Lock()
		if sess.closed {
			sess.writeInFlight = false
			sess.mu.Unlock()
			<-r.uploadSem
			return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
		}
		sess.slotAcquired = true
		sess.mu.Unlock()

		r.mu.Lock()
		if img, exists := r.images[sess.imageID]; exists {
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_UPLOADING
			img.StatusMessage = "Uploading chunks"
		}
		r.mu.Unlock()
	}

	var pw *io.PipeWriter
	var headerSnapshot []byte
	var remainder []byte

	sess.mu.Lock()
	if sess.closed {
		sess.writeInFlight = false
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
	}
	if !sess.headerValidated {
		copied := 0
		if len(sess.headerBuf) < HeaderProbeBytes {
			take := HeaderProbeBytes - len(sess.headerBuf)
			if len(req.Data) < take {
				take = len(req.Data)
			}
			sess.headerBuf = append(sess.headerBuf, req.Data[:take]...)
			copied = take
		}
		remainder = req.Data[copied:]
		minHdr := MinHeaderBytes(sess.format)
		if len(sess.headerBuf) >= minHdr {
			var err error
			pw, headerSnapshot, err = r.preparePipeForValidatedHeaderLocked(sess)
			if err != nil {
				sess.writeInFlight = false
				sess.mu.Unlock()
				_, _ = r.abortSession(context.Background(), sess, err.Error())
				return nil, err
			}
		} else if sess.expectedBytes > 0 && nextBytes == sess.expectedBytes {
			if _, inspectErr := InspectImageHeader(sess.format, sess.headerBuf, sess.maxVirtualBytes); inspectErr != nil {
				sess.writeInFlight = false
				sess.mu.Unlock()
				_, _ = r.abortSession(context.Background(), sess, inspectErr.Error())
				return nil, inspectErr
			}
		}
	} else {
		pw = sess.pipeWriter
		remainder = req.Data
	}
	sess.mu.Unlock()

	// INVARIANT: Perform blocking pipe writes outside sess.mu so AbortImageUpload and SweepExpiredUploads never stall.
	if pw != nil {
		if len(headerSnapshot) > 0 {
			if _, wErr := pw.Write(headerSnapshot); wErr != nil {
				clearInFlight()
				_, _ = r.abortSession(context.Background(), sess, wErr.Error())
				return nil, wErr
			}
		}
		if len(remainder) > 0 {
			if _, wErr := pw.Write(remainder); wErr != nil {
				clearInFlight()
				_, _ = r.abortSession(context.Background(), sess, wErr.Error())
				return nil, wErr
			}
		}
	}

	sess.mu.Lock()
	if sess.closed {
		sess.writeInFlight = false
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
	}
	_, _ = sess.hasher.Write(req.Data)
	sess.bytesReceived = nextBytes
	sess.nextSeq++
	sess.expiresAt = r.now().Add(r.uploadIdleTimeout)
	sess.writeInFlight = false

	pct := computeUploadPct(sess.bytesReceived, sess.expectedBytes, false)
	nextSeq := sess.nextSeq
	bytesRecv := sess.bytesReceived
	sess.mu.Unlock()

	r.mu.Lock()
	var snapshot *arkv1.CatalogImage
	if img, ok := r.images[req.ImageId]; ok {
		img.SizeBytes = bytesRecv
		img.ProgressPct = pct
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_UPLOADING
		snapshot = proto.Clone(img).(*arkv1.CatalogImage)
		r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	}
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnUploadChunk(req.ImageId, req.UploadSessionToken, req.SequenceNumber, firstChunk)
	}

	return &arkv1.UploadImageChunkResponse{
		BytesReceived:      bytesRecv,
		NextSequenceNumber: nextSeq,
		ProgressPct:        pct,
	}, nil
}

func (r *Registry) preparePipeForValidatedHeaderLocked(sess *uploadSession) (*io.PipeWriter, []byte, error) {
	virtGiB, inspectErr := InspectImageHeader(sess.format, sess.headerBuf, sess.maxVirtualBytes)
	if inspectErr != nil {
		return nil, nil, inspectErr
	}
	sess.headerValidated = true

	streamCtx, streamCancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	doneCh := make(chan error, 1)
	sess.streamCancel = streamCancel
	sess.pipeReader = pr
	sess.pipeWriter = pw
	sess.streamDone = doneCh
	sess.streamOpened = true
	go func(id string) {
		err := r.backend.WaitUploadReadyAndOpenStream(streamCtx, id, pr)
		_ = pr.CloseWithError(err)
		doneCh <- err
	}(sess.imageID)

	r.mu.Lock()
	if img, ok := r.images[sess.imageID]; ok {
		img.VirtualDiskGib = virtGiB
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_UPLOADING
		img.StatusMessage = "Uploading chunks"
	}
	r.mu.Unlock()

	headerSnapshot := append([]byte(nil), sess.headerBuf...)
	sess.headerBuf = nil
	return pw, headerSnapshot, nil
}

func (r *Registry) CompleteImageUpload(ctx context.Context, actor string, req *arkv1.CompleteImageUploadRequest) (*arkv1.CatalogImage, error) {
	if req == nil || strings.TrimSpace(req.ImageId) == "" {
		return nil, fmt.Errorf("%w: image_id is required", ErrUploadSessionInvalid)
	}
	r.mu.Lock()
	sess, ok := r.uploads[req.ImageId]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: upload session not found", ErrUploadSessionInvalid)
	}

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
	}
	if !tokensEqual(sess.token, req.UploadSessionToken) || (sess.actor != "" && actor != "" && sess.actor != actor) {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: invalid upload session token or actor", ErrUploadSessionInvalid)
	}
	if r.now().After(sess.expiresAt) {
		sess.mu.Unlock()
		_, _ = r.abortSession(context.Background(), sess, "upload session expired")
		return nil, fmt.Errorf("%w: upload session expired", ErrUploadSessionExpired)
	}
	if sess.writeInFlight {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: chunk write is still in flight", ErrChunkSequenceMismatch)
	}
	if sess.nextSeq == 0 || req.TotalChunks != sess.nextSeq || req.TotalBytes != sess.bytesReceived {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: expected %d chunks / %d bytes, got %d / %d", ErrUploadCompleteMismatch, sess.nextSeq, sess.bytesReceived, req.TotalChunks, req.TotalBytes)
	}
	if sess.expectedBytes > 0 && sess.bytesReceived != sess.expectedBytes {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: uploaded %d bytes != expected %d bytes", ErrUploadCompleteMismatch, sess.bytesReceived, sess.expectedBytes)
	}
	if !sess.headerValidated {
		sess.writeInFlight = true
		pw, headerSnapshot, err := r.preparePipeForValidatedHeaderLocked(sess)
		if err != nil {
			sess.writeInFlight = false
			sess.mu.Unlock()
			_, _ = r.abortSession(ctx, sess, err.Error())
			return nil, err
		}
		sess.mu.Unlock()
		if len(headerSnapshot) > 0 {
			if _, wErr := pw.Write(headerSnapshot); wErr != nil {
				sess.mu.Lock()
				sess.writeInFlight = false
				sess.mu.Unlock()
				_, _ = r.abortSession(ctx, sess, wErr.Error())
				return nil, wErr
			}
		}
		sess.mu.Lock()
		sess.writeInFlight = false
		if sess.closed {
			sess.mu.Unlock()
			return nil, fmt.Errorf("%w: upload session closed", ErrUploadSessionInvalid)
		}
	}

	actualSHA := hex.EncodeToString(sess.hasher.Sum(nil))
	wantSHA := strings.TrimSpace(strings.ToLower(req.Sha256Checksum))
	if wantSHA == "" {
		r.mu.Lock()
		if img, exists := r.images[req.ImageId]; exists {
			wantSHA = strings.TrimSpace(strings.ToLower(img.Sha256Checksum))
		}
		r.mu.Unlock()
	}
	if wantSHA != "" && wantSHA != actualSHA {
		sess.mu.Unlock()
		_, _ = r.abortSession(ctx, sess, fmt.Sprintf("%s: expected %s, got %s", ErrChecksumMismatch, wantSHA, actualSHA))
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, wantSHA, actualSHA)
	}

	pr := sess.pipeReader
	pw := sess.pipeWriter
	doneCh := sess.streamDone
	cancel := sess.streamCancel
	sess.closed = true
	sess.completing = true
	sess.token = ""
	sess.cancelOnce.Do(func() {
		if sess.cancelCh != nil {
			close(sess.cancelCh)
		}
	})
	sess.mu.Unlock()

	if pw != nil {
		_ = pw.Close()
	}
	var streamErr error
	if doneCh != nil {
		select {
		case streamErr = <-doneCh:
		case <-ctx.Done():
			if cancel != nil {
				cancel()
			}
			if pr != nil {
				_ = pr.CloseWithError(ctx.Err())
			}
			<-doneCh
			streamErr = ctx.Err()
		}
	}
	if cancel != nil {
		cancel()
	}
	if streamErr == nil {
		streamErr = r.backend.WaitDataSourceReady(ctx, req.ImageId)
	}
	var virtGiB uint64
	r.mu.Lock()
	if img, ok := r.images[req.ImageId]; ok && img != nil {
		virtGiB = img.VirtualDiskGib
	}
	r.mu.Unlock()
	if streamErr == nil {
		streamErr = r.backend.MarkImageVerified(ctx, req.ImageId, actualSHA, req.TotalBytes, virtGiB)
	}

	if streamErr != nil {
		r.mu.Lock()
		r.cleaningUp[req.ImageId] = true
		r.abortedImages[req.ImageId] = true
		hasRefs := r.hasAnyReferenceLocked(req.ImageId)
		managed := r.isManagedForCleanupLocked(req.ImageId)
		r.mu.Unlock()
		var delErr error
		if hasRefs {
			delErr = fmt.Errorf("%w: image %s is referenced", ErrImageInUse, req.ImageId)
		} else if !managed {
			delErr = fmt.Errorf("%w: image %s ownership is uncertain", ErrImageOwnershipUncertain, req.ImageId)
		} else {
			delErr = r.backend.DeleteImageObjects(context.Background(), req.ImageId, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
		}
		r.mu.Lock()
		delete(r.cleaningUp, req.ImageId)
		if r.uploads[req.ImageId] == sess {
			delete(r.uploads, req.ImageId)
		}
		if delErr != nil && managed {
			r.pendingCleanups[req.ImageId] = arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD
		} else {
			delete(r.pendingCleanups, req.ImageId)
		}
		if img, ok := r.images[req.ImageId]; ok && img != nil && img.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
			statusMsg := SanitizePublicMessage(streamErr.Error())
			if delErr != nil {
				statusMsg = fmt.Sprintf("%s (cleanup pending retry)", statusMsg)
			}
			img.StatusMessage = statusMsg
			img.ProgressPct = 0
			snapshot := proto.Clone(img).(*arkv1.CatalogImage)
			r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
		}
		obs := r.observer
		r.mu.Unlock()
		r.releaseUploadSlot(sess)
		if obs != nil {
			obs.OnAbortImageUpload(req.ImageId)
		}
		if delErr != nil {
			return nil, fmt.Errorf("%w (%w: %v)", streamErr, ErrUploadCleanupFailed, SanitizePublicError(delErr))
		}
		return nil, streamErr
	}

	r.mu.Lock()
	owned := r.uploads[req.ImageId] == sess
	if owned {
		delete(r.uploads, req.ImageId)
	}
	img, exists := r.images[req.ImageId]
	if !owned || !exists || img == nil || img.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		r.mu.Unlock()
		r.releaseUploadSlot(sess)
		return nil, fmt.Errorf("%w: upload session or image %s is no longer active", ErrImageNotFound, req.ImageId)
	}
	img.Status = arkv1.ImageStatus_IMAGE_STATUS_READY
	img.ProgressPct = 100
	img.StatusMessage = "Ready"
	img.Sha256Checksum = actualSHA
	img.SizeBytes = req.TotalBytes
	snapshot := proto.Clone(img).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	obs := r.observer
	r.mu.Unlock()
	r.releaseUploadSlot(sess)

	if obs != nil {
		obs.OnCompleteImageUpload(req.ImageId, req.UploadSessionToken, req.TotalChunks)
	}
	return snapshot, nil
}

func (r *Registry) AbortImageUpload(ctx context.Context, actor string, req *arkv1.AbortImageUploadRequest) (*arkv1.CatalogImage, error) {
	if req == nil || strings.TrimSpace(req.ImageId) == "" {
		return nil, fmt.Errorf("%w: image_id is required", ErrUploadSessionInvalid)
	}
	r.mu.Lock()
	sess, ok := r.uploads[req.ImageId]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: upload session not found", ErrUploadSessionInvalid)
	}
	sess.mu.Lock()
	if sess.completing {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session is already completing", ErrUploadSessionInvalid)
	}
	if !tokensEqual(sess.token, req.UploadSessionToken) || (sess.actor != "" && actor != "" && sess.actor != actor) {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: invalid upload session token or actor", ErrUploadSessionInvalid)
	}
	reason := firstNonEmptyStr(req.Reason, "Upload aborted by user")
	return r.abortSessionLocked(ctx, sess, reason)
}

func (r *Registry) SweepExpiredUploads(ctx context.Context) int {
	now := r.now()
	// INVARIANT: Copy session pointers under r.mu and drop r.mu before acquiring sess.mu to avoid AB-BA deadlocks.
	r.mu.Lock()
	sessions := make([]*uploadSession, 0, len(r.uploads))
	for _, sess := range r.uploads {
		sessions = append(sessions, sess)
	}
	r.mu.Unlock()

	var expired []*uploadSession
	for _, sess := range sessions {
		sess.mu.Lock()
		isExp := !sess.closed && now.After(sess.expiresAt)
		sess.mu.Unlock()
		if isExp {
			expired = append(expired, sess)
		}
	}

	count := 0
	for _, sess := range expired {
		if _, err := r.abortSession(ctx, sess, "Upload session idle timeout"); err == nil {
			count++
		}
	}

	r.mu.Lock()
	candidateIDs := make([]string, 0, len(r.pendingCleanups))
	for id := range r.pendingCleanups {
		candidateIDs = append(candidateIDs, id)
	}
	r.mu.Unlock()
	sort.Strings(candidateIDs)

	for _, id := range candidateIDs {
		r.mu.Lock()
		srcType, ok := r.canRunPendingCleanupLocked(id)
		if !ok {
			r.mu.Unlock()
			continue
		}
		r.cleaningUp[id] = true
		r.mu.Unlock()

		err := r.backend.DeleteImageObjects(ctx, id, srcType)
		r.mu.Lock()
		delete(r.cleaningUp, id)
		if err == nil {
			delete(r.pendingCleanups, id)
			r.abortedImages[id] = true
			if img, exists := r.images[id]; exists && img != nil {
				if img.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING && r.observedRemoved[id] {
					delete(r.images, id)
					delete(r.observedMeta, id)
					delete(r.terminatingImages, id)
					delete(r.observedRemoved, id)
					r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, id)
				} else if strings.HasSuffix(img.StatusMessage, " (cleanup pending retry)") {
					img.StatusMessage = strings.TrimSuffix(img.StatusMessage, " (cleanup pending retry)")
					snapshot := proto.Clone(img).(*arkv1.CatalogImage)
					r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
				}
			}
			count++
		}
		r.mu.Unlock()
	}
	return count
}

func (r *Registry) abortSession(ctx context.Context, sess *uploadSession, reason string) (*arkv1.CatalogImage, error) {
	sess.mu.Lock()
	return r.abortSessionLocked(ctx, sess, reason)
}

func (r *Registry) abortSessionLocked(ctx context.Context, sess *uploadSession, reason string) (*arkv1.CatalogImage, error) {
	if sess.closed {
		if sess.completing {
			sess.mu.Unlock()
			return nil, fmt.Errorf("%w: upload session is already completing", ErrUploadSessionInvalid)
		}
		doneCh := sess.abortDone
		sess.mu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			sess.mu.Lock()
			prevErr := sess.abortErr
			sess.mu.Unlock()
			if prevErr != nil {
				r.mu.Lock()
				srcType, canRetry := r.canRunPendingCleanupLocked(sess.imageID)
				if canRetry {
					r.cleaningUp[sess.imageID] = true
					r.mu.Unlock()
					if delErr := r.backend.DeleteImageObjects(ctx, sess.imageID, srcType); delErr == nil {
						r.mu.Lock()
						delete(r.cleaningUp, sess.imageID)
						delete(r.pendingCleanups, sess.imageID)
						if img, ok := r.images[sess.imageID]; ok && img != nil && strings.HasSuffix(img.StatusMessage, " (cleanup pending retry)") {
							img.StatusMessage = strings.TrimSuffix(img.StatusMessage, " (cleanup pending retry)")
							snap := proto.Clone(img).(*arkv1.CatalogImage)
							r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
						}
						r.mu.Unlock()
						prevErr = nil
					} else {
						r.mu.Lock()
						delete(r.cleaningUp, sess.imageID)
						r.mu.Unlock()
						prevErr = fmt.Errorf("%w: %v", ErrUploadCleanupFailed, SanitizePublicError(delErr))
					}
				} else {
					if _, stillPending := r.pendingCleanups[sess.imageID]; !stillPending && !r.cleaningUp[sess.imageID] {
						prevErr = nil
					}
					r.mu.Unlock()
				}
			}
			img, _ := r.GetImage(sess.imageID)
			return img, prevErr
		}
		return nil, fmt.Errorf("%w: upload session already closed", ErrUploadSessionInvalid)
	}
	sess.closed = true
	sess.token = ""
	abortDone := make(chan struct{})
	sess.abortDone = abortDone
	sess.cancelOnce.Do(func() {
		if sess.cancelCh != nil {
			close(sess.cancelCh)
		}
	})
	pr := sess.pipeReader
	pw := sess.pipeWriter
	doneCh := sess.streamDone
	cancel := sess.streamCancel
	sess.mu.Unlock()

	abortErr := fmt.Errorf("upload aborted: %s", reason)
	if cancel != nil {
		cancel()
	}
	if pr != nil {
		_ = pr.CloseWithError(abortErr)
	}
	if pw != nil {
		_ = pw.CloseWithError(abortErr)
	}
	if doneCh != nil {
		<-doneCh
	}
	r.mu.Lock()
	r.cleaningUp[sess.imageID] = true
	r.abortedImages[sess.imageID] = true
	hasRefs := r.hasAnyReferenceLocked(sess.imageID)
	managed := r.isManagedForCleanupLocked(sess.imageID)
	r.mu.Unlock()
	var delErr error
	if hasRefs {
		delErr = fmt.Errorf("%w: image %s is referenced", ErrImageInUse, sess.imageID)
	} else if !managed {
		delErr = fmt.Errorf("%w: image %s ownership is uncertain", ErrImageOwnershipUncertain, sess.imageID)
	} else {
		delErr = r.backend.DeleteImageObjects(ctx, sess.imageID, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
	}

	var finalErr error
	if delErr != nil {
		finalErr = fmt.Errorf("%w: %v", ErrUploadCleanupFailed, SanitizePublicError(delErr))
	}

	r.mu.Lock()
	delete(r.cleaningUp, sess.imageID)
	if r.uploads[sess.imageID] == sess {
		delete(r.uploads, sess.imageID)
	}
	if delErr != nil && managed {
		r.pendingCleanups[sess.imageID] = arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD
	} else {
		delete(r.pendingCleanups, sess.imageID)
	}
	var snapshot *arkv1.CatalogImage
	if img, ok := r.images[sess.imageID]; ok && img != nil && img.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
		statusMsg := SanitizePublicMessage(reason)
		if delErr != nil {
			statusMsg = fmt.Sprintf("%s (cleanup pending retry)", statusMsg)
		}
		img.StatusMessage = statusMsg
		img.ProgressPct = 0
		snapshot = proto.Clone(img).(*arkv1.CatalogImage)
		r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	}
	obs := r.observer
	r.mu.Unlock()
	r.releaseUploadSlot(sess)

	sess.mu.Lock()
	sess.abortErr = finalErr
	sess.mu.Unlock()
	close(abortDone)

	if obs != nil {
		obs.OnAbortImageUpload(sess.imageID)
	}
	return snapshot, finalErr
}

func (r *Registry) releaseUploadSlot(sess *uploadSession) {
	sess.mu.Lock()
	if sess.slotAcquired {
		sess.slotAcquired = false
		<-r.uploadSem
	}
	sess.mu.Unlock()
}

func (r *Registry) CreateImageFromUrl(ctx context.Context, req *arkv1.CreateImageFromUrlRequest) (*arkv1.CatalogImage, error) {
	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("image name is required")
	}
	if req.Format == arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED || req.Format == arkv1.ImageFormat_IMAGE_FORMAT_OCI {
		return nil, fmt.Errorf("unsupported URL import format %s", req.Format.String())
	}
	pool, err := r.resolveAndValidatePool(req.StoragePool)
	if err != nil {
		return nil, err
	}
	_, _, initialClass, err := ResolveAndSelectPinnedIP(ctx, req.SourceUrl, r.ssrfPolicy)
	if err != nil {
		return nil, sanitizeURLImportError(err)
	}
	pvcGiB, maxVirtualBytes, err := ComputePvcGiBAndMaxVirtualBytes(0, req.VirtualDiskGib, r.maxPvcGiB)
	if err != nil {
		return nil, sanitizeURLImportError(err)
	}

	id := allocateImageID(req.Name)
	sanitizedURL := SanitizeURL(req.SourceUrl)
	r.mu.Lock()
	r.creatingImages[id] = true
	r.localManaged[id] = true
	r.mu.Unlock()
	labels := map[string]string{
		"ark.cloud/image-id": id,
	}
	annotations := map[string]string{
		"ark.cloud/image-name":   strings.TrimSpace(req.Name),
		"ark.cloud/image-os":     firstNonEmptyStr(req.OsFamily, "Linux"),
		"ark.cloud/image-arch":   firstNonEmptyStr(req.Arch, "amd64"),
		"ark.cloud/image-format": req.Format.String(),
		"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL.String(),
		"ark.cloud/storage-pool": pool,
	}
	if err := r.backend.CreateUploadDataVolume(ctx, id, pool, pvcGiB, labels, annotations); err != nil {
		r.mu.Lock()
		delete(r.creatingImages, id)
		delete(r.localManaged, id)
		r.mu.Unlock()
		return nil, err
	}
	if err := r.backend.CreateDataSource(ctx, id, labels, annotations); err != nil {
		r.mu.Lock()
		delete(r.creatingImages, id)
		r.cleaningUp[id] = true
		r.abortedImages[id] = true
		r.mu.Unlock()
		delErr := r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL)
		r.mu.Lock()
		delete(r.cleaningUp, id)
		if delErr != nil {
			r.pendingCleanups[id] = arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL
		}
		r.mu.Unlock()
		return nil, err
	}

	img := &arkv1.CatalogImage{
		Id:             id,
		Name:           strings.TrimSpace(req.Name),
		OsFamily:       firstNonEmptyStr(req.OsFamily, "Linux"),
		Arch:           firstNonEmptyStr(req.Arch, "amd64"),
		Format:         req.Format,
		SourceType:     arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL,
		SourceRef:      sanitizedURL,
		StoragePool:    pool,
		VirtualDiskGib: req.VirtualDiskGib,
		MinDiskGib:     pvcGiB,
		Status:         arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
		StatusMessage:  "Importing via pinned-IP downloader",
		Sha256Checksum: strings.TrimSpace(req.Sha256Checksum),
		CreatedAt:      timestamppb.New(r.now()),
	}

	r.mu.Lock()
	delete(r.creatingImages, id)
	delete(r.abortedImages, id)
	r.activeImports[id] = true
	r.images[id] = proto.Clone(img).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, img, "")
	obs := r.observer
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.activeImports, id)
		r.mu.Unlock()
	}()
	if obs != nil {
		obs.OnCreateImageFromUrl(id, initialClass)
	}

	client := NewPinnedHTTPClient(r.ssrfPolicy, 30*time.Minute, func(hopClass IPClass) {
		if obs != nil {
			obs.OnUrlHop(id, hopClass)
		}
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(req.SourceUrl), nil)
	if err != nil {
		cleanErr := sanitizeURLImportError(err)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		cleanErr := sanitizeURLImportError(err)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		cleanErr := fmt.Errorf("HTTP_%d: upstream image server returned status %d", resp.StatusCode, resp.StatusCode)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}
	if resp.ContentLength > 0 && uint64(resp.ContentLength) > r.maxUploadBytes {
		sizeErr := sanitizeURLImportError(fmt.Errorf("%w: Content-Length %d exceeds max_upload_bytes %d", ErrUploadBytesExceeded, resp.ContentLength, r.maxUploadBytes))
		r.failUrlImport(id, sizeErr.Error())
		return nil, sizeErr
	}

	headerBuf := make([]byte, HeaderProbeBytes)
	n, readErr := io.ReadFull(resp.Body, headerBuf)
	if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
		cleanErr := sanitizeURLImportError(readErr)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}
	headerSlice := headerBuf[:n]
	virtGiB, inspectErr := InspectImageHeader(req.Format, headerSlice, maxVirtualBytes)
	if inspectErr != nil {
		cleanErr := sanitizeURLImportError(inspectErr)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}

	hasher := newSHA256()
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	pr, pw := io.Pipe()
	doneCh := make(chan error, 1)
	go func() {
		err := r.backend.WaitUploadReadyAndOpenStream(streamCtx, id, pr)
		_ = pr.CloseWithError(err)
		doneCh <- err
	}()

	var totalBytes uint64
	copyBuf := make([]byte, streamCopyBufferSize)
	isRaw := req.Format == arkv1.ImageFormat_IMAGE_FORMAT_RAW || req.Format == arkv1.ImageFormat_IMAGE_FORMAT_IMG
	if len(headerSlice) > 0 {
		if uint64(len(headerSlice)) > r.maxUploadBytes || (isRaw && uint64(len(headerSlice)) > maxVirtualBytes) {
			sizeErr := sanitizeURLImportError(fmt.Errorf("%w: URL stream exceeds capacity", ErrVirtualSizeExceedsDisk))
			_ = pw.CloseWithError(sizeErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, sizeErr.Error())
			return nil, sizeErr
		}
		if _, wErr := pw.Write(headerSlice); wErr != nil {
			cleanErr := sanitizeURLImportError(wErr)
			_ = pw.CloseWithError(cleanErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, cleanErr.Error())
			return nil, cleanErr
		}
		_, _ = hasher.Write(headerSlice)
		totalBytes += uint64(len(headerSlice))
	}

	for {
		nr, rErr := resp.Body.Read(copyBuf)
		if nr > 0 {
			nextTotal := totalBytes + uint64(nr)
			if nextTotal > r.maxUploadBytes {
				sizeErr := sanitizeURLImportError(fmt.Errorf("%w: URL stream exceeded max_upload_bytes %d", ErrUploadBytesExceeded, r.maxUploadBytes))
				_ = pw.CloseWithError(sizeErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, sizeErr.Error())
				return nil, sizeErr
			}
			if isRaw && nextTotal > maxVirtualBytes {
				sizeErr := sanitizeURLImportError(fmt.Errorf("%w: RAW image size %d exceeds target PVC bytes %d", ErrVirtualSizeExceedsDisk, nextTotal, maxVirtualBytes))
				_ = pw.CloseWithError(sizeErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, sizeErr.Error())
				return nil, sizeErr
			}
			if _, wErr := pw.Write(copyBuf[:nr]); wErr != nil {
				cleanErr := sanitizeURLImportError(wErr)
				_ = pw.CloseWithError(cleanErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, cleanErr.Error())
				return nil, cleanErr
			}
			_, _ = hasher.Write(copyBuf[:nr])
			totalBytes = nextTotal
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			cleanErr := sanitizeURLImportError(rErr)
			_ = pw.CloseWithError(cleanErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, cleanErr.Error())
			return nil, cleanErr
		}
	}
	_ = pw.Close()
	if streamErr := <-doneCh; streamErr != nil {
		cleanErr := sanitizeURLImportError(streamErr)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA := strings.TrimSpace(strings.ToLower(req.Sha256Checksum)); wantSHA != "" && wantSHA != actualSHA {
		csErr := fmt.Errorf("%w: downloaded SHA-256 checksum mismatch", ErrChecksumMismatch)
		r.failUrlImport(id, csErr.Error())
		return nil, csErr
	}
	if err := r.backend.WaitDataSourceReady(ctx, id); err != nil {
		cleanErr := sanitizeURLImportError(err)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}
	if isRaw {
		computedGiB := (totalBytes + GiB - 1) / GiB
		if computedGiB < 1 {
			computedGiB = 1
		}
		virtGiB = computedGiB
	}
	if err := r.backend.MarkImageVerified(ctx, id, actualSHA, totalBytes, virtGiB); err != nil {
		cleanErr := sanitizeURLImportError(err)
		r.failUrlImport(id, cleanErr.Error())
		return nil, cleanErr
	}

	r.mu.Lock()
	delete(r.activeImports, id)
	cur, exists := r.images[id]
	if !exists || cur == nil || cur.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: image %s is no longer active", ErrImageNotFound, id)
	}
	cur.SizeBytes = totalBytes
	cur.VirtualDiskGib = virtGiB
	cur.Sha256Checksum = actualSHA
	cur.ProgressPct = 100
	cur.Status = arkv1.ImageStatus_IMAGE_STATUS_READY
	cur.StatusMessage = "Ready"
	snapshot := proto.Clone(cur).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	obs = r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnCompleteUrlImport(id)
	}
	return snapshot, nil
}

func (r *Registry) failUrlImport(id, reason string) {
	r.mu.Lock()
	r.cleaningUp[id] = true
	r.abortedImages[id] = true
	hasRefs := r.hasAnyReferenceLocked(id)
	managed := r.isManagedForCleanupLocked(id)
	r.mu.Unlock()
	var delErr error
	if hasRefs {
		delErr = fmt.Errorf("%w: image %s is referenced", ErrImageInUse, id)
	} else if !managed {
		delErr = fmt.Errorf("%w: image %s ownership is uncertain", ErrImageOwnershipUncertain, id)
	} else {
		delErr = r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL)
	}
	cleanReason := SanitizePublicMessage(reason)
	r.mu.Lock()
	delete(r.cleaningUp, id)
	delete(r.activeImports, id)
	if delErr != nil && managed {
		r.pendingCleanups[id] = arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL
	} else {
		delete(r.pendingCleanups, id)
	}
	var snapshot *arkv1.CatalogImage
	if img, ok := r.images[id]; ok && img != nil && img.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
		if delErr != nil {
			cleanReason = fmt.Sprintf("%s (cleanup pending retry)", cleanReason)
		}
		img.StatusMessage = cleanReason
		img.ProgressPct = 0
		snapshot = proto.Clone(img).(*arkv1.CatalogImage)
		r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	}
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnFailUrlImport(id)
	}
}

func computeUploadPct(received, expected uint64, completed bool) uint32 {
	if completed {
		return 100
	}
	if expected == 0 {
		return 0
	}
	pct := uint32((received * 99) / expected)
	if pct >= 100 {
		return 99
	}
	return pct
}
