package images

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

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
		return nil, err
	}
	if err := r.backend.CreateDataSource(ctx, id, labels, annotations); err != nil {
		_ = r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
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
		hasher:          newSHA256(),
	}

	r.mu.Lock()
	r.images[id] = proto.Clone(img).(*arkv1.CatalogImage)
	r.uploads[id] = sess
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnInitImageUpload(id, token)
	}
	r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, img, "")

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

	firstChunk := req.SequenceNumber == 0
	if firstChunk {
		select {
		case r.uploadSem <- struct{}{}:
			sess.slotAcquired = true
		case <-ctx.Done():
			sess.mu.Unlock()
			return nil, ctx.Err()
		}
		r.mu.Lock()
		if img, exists := r.images[sess.imageID]; exists {
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_UPLOADING
			img.StatusMessage = "Uploading chunks"
		}
		r.mu.Unlock()
	}

	_, _ = sess.hasher.Write(req.Data)

	if !sess.headerValidated {
		if len(sess.headerBuf) < HeaderProbeBytes {
			take := HeaderProbeBytes - len(sess.headerBuf)
			if len(req.Data) < take {
				take = len(req.Data)
			}
			sess.headerBuf = append(sess.headerBuf, req.Data[:take]...)
		}
		minHdr := MinHeaderBytes(sess.format)
		if len(sess.headerBuf) >= minHdr {
			if err := r.validateAndOpenPipeLocked(sess, req.Data); err != nil {
				sess.mu.Unlock()
				_, _ = r.abortSession(context.Background(), sess, err.Error())
				return nil, err
			}
		} else if sess.expectedBytes > 0 && nextBytes == sess.expectedBytes {
			if _, inspectErr := InspectImageHeader(sess.format, sess.headerBuf, sess.maxVirtualBytes); inspectErr != nil {
				sess.mu.Unlock()
				_, _ = r.abortSession(context.Background(), sess, inspectErr.Error())
				return nil, inspectErr
			}
		}
	} else {
		if _, wErr := sess.pipeWriter.Write(req.Data); wErr != nil {
			sess.mu.Unlock()
			_, _ = r.abortSession(context.Background(), sess, wErr.Error())
			return nil, wErr
		}
	}

	sess.bytesReceived = nextBytes
	sess.nextSeq++
	sess.expiresAt = now.Add(r.uploadIdleTimeout)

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
	}
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnUploadChunk(req.ImageId, req.UploadSessionToken, req.SequenceNumber, firstChunk)
	}
	if snapshot != nil {
		r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	}

	return &arkv1.UploadImageChunkResponse{
		BytesReceived:      bytesRecv,
		NextSequenceNumber: nextSeq,
		ProgressPct:        pct,
	}, nil
}

func (r *Registry) validateAndOpenPipeLocked(sess *uploadSession, currentChunk []byte) error {
	virtGiB, inspectErr := InspectImageHeader(sess.format, sess.headerBuf, sess.maxVirtualBytes)
	if inspectErr != nil {
		return inspectErr
	}
	sess.headerValidated = true

	streamCtx, streamCancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	doneCh := make(chan error, 1)
	sess.streamCancel = streamCancel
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

	if len(sess.headerBuf) > 0 {
		if _, wErr := sess.pipeWriter.Write(sess.headerBuf); wErr != nil {
			return wErr
		}
		if len(currentChunk) > 0 && len(currentChunk) > len(sess.headerBuf) {
			extraOffset := 0
			if sess.bytesReceived == 0 {
				extraOffset = len(sess.headerBuf)
			} else if len(sess.headerBuf) > int(sess.bytesReceived) {
				prevBuffered := int(sess.bytesReceived)
				extraOffset = len(sess.headerBuf) - prevBuffered
			}
			if extraOffset > 0 && extraOffset < len(currentChunk) {
				if _, wErr := sess.pipeWriter.Write(currentChunk[extraOffset:]); wErr != nil {
					return wErr
				}
			}
		}
		sess.headerBuf = nil
	}
	return nil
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
	if sess.nextSeq == 0 || req.TotalChunks != sess.nextSeq || req.TotalBytes != sess.bytesReceived {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: expected %d chunks / %d bytes, got %d / %d", ErrUploadCompleteMismatch, sess.nextSeq, sess.bytesReceived, req.TotalChunks, req.TotalBytes)
	}
	if sess.expectedBytes > 0 && sess.bytesReceived != sess.expectedBytes {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: uploaded %d bytes != expected %d bytes", ErrUploadCompleteMismatch, sess.bytesReceived, sess.expectedBytes)
	}
	if !sess.headerValidated {
		if err := r.validateAndOpenPipeLocked(sess, nil); err != nil {
			sess.mu.Unlock()
			_, _ = r.abortSession(ctx, sess, err.Error())
			return nil, err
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

	_ = sess.pipeWriter.Close()
	doneCh := sess.streamDone
	cancel := sess.streamCancel
	sess.closed = true
	sess.token = ""
	sess.mu.Unlock()

	streamErr := <-doneCh
	if cancel != nil {
		cancel()
	}
	if streamErr == nil {
		streamErr = r.backend.WaitDataSourceReady(ctx, req.ImageId)
	}
	r.releaseUploadSession(sess)

	if streamErr != nil {
		_ = r.backend.DeleteImageObjects(context.Background(), req.ImageId, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
		r.mu.Lock()
		if img, ok := r.images[req.ImageId]; ok {
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
			img.StatusMessage = streamErr.Error()
			img.ProgressPct = 0
		}
		snapshot := proto.Clone(r.images[req.ImageId]).(*arkv1.CatalogImage)
		obs := r.observer
		r.mu.Unlock()
		if obs != nil {
			obs.OnAbortImageUpload(req.ImageId)
		}
		if snapshot != nil {
			r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
		}
		return nil, streamErr
	}

	r.mu.Lock()
	img := r.images[req.ImageId]
	img.Status = arkv1.ImageStatus_IMAGE_STATUS_READY
	img.ProgressPct = 100
	img.StatusMessage = "Ready"
	img.Sha256Checksum = actualSHA
	img.SizeBytes = req.TotalBytes
	snapshot := proto.Clone(img).(*arkv1.CatalogImage)
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnCompleteImageUpload(req.ImageId, req.UploadSessionToken, req.TotalChunks)
	}
	r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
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
	valid := tokensEqual(sess.token, req.UploadSessionToken) && (sess.actor == "" || actor == "" || sess.actor == actor)
	sess.mu.Unlock()
	if !valid {
		return nil, fmt.Errorf("%w: invalid upload session token or actor", ErrUploadSessionInvalid)
	}
	reason := firstNonEmptyStr(req.Reason, "Upload aborted by user")
	return r.abortSession(ctx, sess, reason)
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
	return count
}

func (r *Registry) abortSession(ctx context.Context, sess *uploadSession, reason string) (*arkv1.CatalogImage, error) {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		img, _ := r.GetImage(sess.imageID)
		return img, nil
	}
	sess.closed = true
	sess.token = ""
	pw := sess.pipeWriter
	doneCh := sess.streamDone
	cancel := sess.streamCancel
	sess.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if pw != nil {
		_ = pw.CloseWithError(fmt.Errorf("upload aborted: %s", reason))
	}
	if doneCh != nil {
		<-doneCh
	}
	r.releaseUploadSession(sess)
	_ = r.backend.DeleteImageObjects(ctx, sess.imageID, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)

	r.mu.Lock()
	var snapshot *arkv1.CatalogImage
	if img, ok := r.images[sess.imageID]; ok {
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
		img.StatusMessage = reason
		img.ProgressPct = 0
		snapshot = proto.Clone(img).(*arkv1.CatalogImage)
	}
	obs := r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnAbortImageUpload(sess.imageID)
	}
	if snapshot != nil {
		r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	}
	return snapshot, nil
}

func (r *Registry) releaseUploadSession(sess *uploadSession) {
	r.mu.Lock()
	delete(r.uploads, sess.imageID)
	r.mu.Unlock()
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
		return nil, err
	}
	pvcGiB, maxVirtualBytes, err := ComputePvcGiBAndMaxVirtualBytes(0, req.VirtualDiskGib, r.maxPvcGiB)
	if err != nil {
		return nil, err
	}

	id := allocateImageID(req.Name)
	sanitizedURL := SanitizeURL(req.SourceUrl)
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
		return nil, err
	}
	if err := r.backend.CreateDataSource(ctx, id, labels, annotations); err != nil {
		_ = r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL)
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
	r.images[id] = proto.Clone(img).(*arkv1.CatalogImage)
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnCreateImageFromUrl(id, initialClass)
	}
	r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, img, "")

	client := NewPinnedHTTPClient(r.ssrfPolicy, 30*time.Minute, func(hopClass IPClass) {
		if obs != nil {
			obs.OnUrlHop(id, hopClass)
		}
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(req.SourceUrl), nil)
	if err != nil {
		r.failUrlImport(id, err.Error())
		return nil, err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		r.failUrlImport(id, err.Error())
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("HTTP_%d: upstream image server returned status %d", resp.StatusCode, resp.StatusCode)
		r.failUrlImport(id, msg)
		return nil, fmt.Errorf("%s", msg)
	}
	if resp.ContentLength > 0 && uint64(resp.ContentLength) > r.maxUploadBytes {
		sizeErr := fmt.Errorf("%w: Content-Length %d exceeds max_upload_bytes %d", ErrUploadBytesExceeded, resp.ContentLength, r.maxUploadBytes)
		r.failUrlImport(id, sizeErr.Error())
		return nil, sizeErr
	}

	headerBuf := make([]byte, HeaderProbeBytes)
	n, readErr := io.ReadFull(resp.Body, headerBuf)
	if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
		r.failUrlImport(id, readErr.Error())
		return nil, readErr
	}
	headerSlice := headerBuf[:n]
	virtGiB, inspectErr := InspectImageHeader(req.Format, headerSlice, maxVirtualBytes)
	if inspectErr != nil {
		r.failUrlImport(id, inspectErr.Error())
		return nil, inspectErr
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
			sizeErr := fmt.Errorf("%w: URL stream exceeds capacity", ErrVirtualSizeExceedsDisk)
			_ = pw.CloseWithError(sizeErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, sizeErr.Error())
			return nil, sizeErr
		}
		if _, wErr := pw.Write(headerSlice); wErr != nil {
			_ = pw.CloseWithError(wErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, wErr.Error())
			return nil, wErr
		}
		_, _ = hasher.Write(headerSlice)
		totalBytes += uint64(len(headerSlice))
	}

	for {
		nr, rErr := resp.Body.Read(copyBuf)
		if nr > 0 {
			nextTotal := totalBytes + uint64(nr)
			if nextTotal > r.maxUploadBytes {
				sizeErr := fmt.Errorf("%w: URL stream exceeded max_upload_bytes %d", ErrUploadBytesExceeded, r.maxUploadBytes)
				_ = pw.CloseWithError(sizeErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, sizeErr.Error())
				return nil, sizeErr
			}
			if isRaw && nextTotal > maxVirtualBytes {
				sizeErr := fmt.Errorf("%w: RAW image size %d exceeds target PVC bytes %d", ErrVirtualSizeExceedsDisk, nextTotal, maxVirtualBytes)
				_ = pw.CloseWithError(sizeErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, sizeErr.Error())
				return nil, sizeErr
			}
			if _, wErr := pw.Write(copyBuf[:nr]); wErr != nil {
				_ = pw.CloseWithError(wErr)
				streamCancel()
				<-doneCh
				r.failUrlImport(id, wErr.Error())
				return nil, wErr
			}
			_, _ = hasher.Write(copyBuf[:nr])
			totalBytes = nextTotal
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = pw.CloseWithError(rErr)
			streamCancel()
			<-doneCh
			r.failUrlImport(id, rErr.Error())
			return nil, rErr
		}
	}
	_ = pw.Close()
	if streamErr := <-doneCh; streamErr != nil {
		r.failUrlImport(id, streamErr.Error())
		return nil, streamErr
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA := strings.TrimSpace(strings.ToLower(req.Sha256Checksum)); wantSHA != "" && wantSHA != actualSHA {
		csErr := fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, wantSHA, actualSHA)
		r.failUrlImport(id, csErr.Error())
		return nil, csErr
	}
	if err := r.backend.WaitDataSourceReady(ctx, id); err != nil {
		r.failUrlImport(id, err.Error())
		return nil, err
	}

	r.mu.Lock()
	cur := r.images[id]
	cur.SizeBytes = totalBytes
	if isRaw {
		computedGiB := (totalBytes + GiB - 1) / GiB
		if computedGiB < 1 {
			computedGiB = 1
		}
		virtGiB = computedGiB
	}
	cur.VirtualDiskGib = virtGiB
	cur.Sha256Checksum = actualSHA
	cur.ProgressPct = 100
	cur.Status = arkv1.ImageStatus_IMAGE_STATUS_READY
	cur.StatusMessage = "Ready"
	snapshot := proto.Clone(cur).(*arkv1.CatalogImage)
	obs = r.observer
	r.mu.Unlock()

	if obs != nil {
		obs.OnCompleteUrlImport(id)
	}
	r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	return snapshot, nil
}

func (r *Registry) failUrlImport(id, reason string) {
	_ = r.backend.DeleteImageObjects(context.Background(), id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL)
	r.mu.Lock()
	var snapshot *arkv1.CatalogImage
	if img, ok := r.images[id]; ok {
		img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
		img.StatusMessage = reason
		img.ProgressPct = 0
		snapshot = proto.Clone(img).(*arkv1.CatalogImage)
	}
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnFailUrlImport(id)
	}
	if snapshot != nil {
		r.publishWatchLockedOut(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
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
