package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *services) ListImages(_ context.Context, req *connect.Request[arkv1.ListImagesRequest]) (*connect.Response[arkv1.ListImagesResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	list := s.imageReg.ListImages(req.Msg.StatusFilter, req.Msg.FormatFilter, req.Msg.Query)
	return connect.NewResponse(&arkv1.ListImagesResponse{Images: list}), nil
}

func (s *services) CreateImageFromUrl(ctx context.Context, req *connect.Request[arkv1.CreateImageFromUrlRequest]) (*connect.Response[arkv1.CreateImageFromUrlResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	img, err := s.imageReg.CreateImageFromUrl(ctx, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	receipt := s.recordImageActivity(
		ctx,
		arkv1.ActionType_ACTION_TYPE_CREATE_IMAGE,
		"IMPORT URL",
		img.Name,
		fmt.Sprintf("Import catalog image %s from URL", img.Name),
		"Importing",
	)
	return connect.NewResponse(&arkv1.CreateImageFromUrlResponse{
		Image:   img,
		Receipt: receipt,
	}), nil
}

func (s *services) InitImageUpload(ctx context.Context, req *connect.Request[arkv1.InitImageUploadRequest]) (*connect.Response[arkv1.InitImageUploadResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	actor, err := s.uploadActor(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := s.imageReg.InitImageUpload(ctx, actor, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) UploadImageChunk(ctx context.Context, req *connect.Request[arkv1.UploadImageChunkRequest]) (*connect.Response[arkv1.UploadImageChunkResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	actor, err := s.uploadActor(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := s.imageReg.UploadImageChunk(ctx, actor, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) CompleteImageUpload(ctx context.Context, req *connect.Request[arkv1.CompleteImageUploadRequest]) (*connect.Response[arkv1.CompleteImageUploadResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	actor, err := s.uploadActor(ctx)
	if err != nil {
		return nil, err
	}
	img, err := s.imageReg.CompleteImageUpload(ctx, actor, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	receipt := s.recordImageActivity(
		ctx,
		arkv1.ActionType_ACTION_TYPE_CREATE_IMAGE,
		"UPLOAD IMAGE",
		img.Name,
		fmt.Sprintf("Uploaded catalog image %s (%s)", img.Name, img.Format.String()),
		"Ready",
	)
	return connect.NewResponse(&arkv1.CompleteImageUploadResponse{
		Image:   img,
		Receipt: receipt,
	}), nil
}

func (s *services) AbortImageUpload(ctx context.Context, req *connect.Request[arkv1.AbortImageUploadRequest]) (*connect.Response[arkv1.AbortImageUploadResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	actor, err := s.uploadActor(ctx)
	if err != nil {
		return nil, err
	}
	img, err := s.imageReg.AbortImageUpload(ctx, actor, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	target := req.Msg.ImageId
	if img != nil && img.Name != "" {
		target = img.Name
	}
	receipt := s.recordImageActivity(
		ctx,
		arkv1.ActionType_ACTION_TYPE_DELETE_IMAGE,
		"ABORT UPLOAD",
		target,
		fmt.Sprintf("Aborted upload for catalog image %s", target),
		"Aborted",
	)
	return connect.NewResponse(&arkv1.AbortImageUploadResponse{
		Image:   img,
		Receipt: receipt,
	}), nil
}

func (s *services) RegisterOciImage(ctx context.Context, req *connect.Request[arkv1.RegisterOciImageRequest]) (*connect.Response[arkv1.RegisterOciImageResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	img, err := s.imageReg.RegisterOciImage(ctx, req.Msg)
	if err != nil {
		return nil, imageConnectError(err)
	}
	receipt := s.recordImageActivity(
		ctx,
		arkv1.ActionType_ACTION_TYPE_CREATE_IMAGE,
		"REGISTER OCI",
		img.Name,
		fmt.Sprintf("Registered OCI catalog image %s (%s)", img.Name, img.SourceRef),
		"Ready",
	)
	return connect.NewResponse(&arkv1.RegisterOciImageResponse{
		Image:   img,
		Receipt: receipt,
	}), nil
}

func (s *services) DeleteImage(ctx context.Context, req *connect.Request[arkv1.DeleteImageRequest]) (*connect.Response[arkv1.DeleteImageResponse], error) {
	if s.imageReg == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	name := req.Msg.Id
	if cur, ok := s.imageReg.GetImage(req.Msg.Id); ok && cur.Name != "" {
		name = cur.Name
	}
	if err := s.imageReg.DeleteImage(ctx, req.Msg.Id); err != nil {
		return nil, imageConnectError(err)
	}
	receipt := s.recordImageActivity(
		ctx,
		arkv1.ActionType_ACTION_TYPE_DELETE_IMAGE,
		"DELETE IMAGE",
		name,
		fmt.Sprintf("Deleted catalog image %s", name),
		"Deleted",
	)
	return connect.NewResponse(&arkv1.DeleteImageResponse{Receipt: receipt}), nil
}

func (s *services) WatchImages(
	ctx context.Context,
	_ *connect.Request[arkv1.WatchImagesRequest],
	stream *connect.ServerStream[arkv1.WatchImagesResponse],
) error {
	if s.imageReg == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("image registry unavailable"))
	}
	ch, snapshot := s.imageReg.SubscribeAndSnapshot(ctx)
	for _, img := range snapshot {
		if err := stream.Send(&arkv1.WatchImagesResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Image:     img,
		}); err != nil {
			return err
		}
	}
	if err := stream.Send(&arkv1.WatchImagesResponse{
		EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
	}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return connect.NewError(connect.CodeAborted, images.ErrImageWatchOverflow)
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) uploadActor(ctx context.Context) (string, error) {
	id := auth.FromContext(ctx)
	if s.requireAuth && !id.Authenticated {
		return "", connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required for image upload"))
	}
	actor := strings.TrimSpace(id.Actor)
	if actor == "" {
		actor = auth.DefaultActor
	}
	return actor, nil
}

func (s *services) recordImageActivity(
	ctx context.Context,
	actionType arkv1.ActionType,
	badge, targetName, summary, stateLabel string,
) *arkv1.MutationReceipt {
	id := auth.FromContext(ctx)
	now := time.Now().UTC()
	revID := ""
	if s.engine != nil {
		if cur, err := s.engine.HeadRevision(); err == nil {
			revID = cur
		}
	}
	timing := &arkv1.ValidationTiming{PreflightUs: 25, DryRunMs: 1, ReconcileMs: 1}
	ev := &arkv1.ActivityEvent{
		Id:         newRuntimeBatchID("img"),
		TenantId:   images.ImagesNamespace,
		RevisionId: revID,
		Title:      summary,
		Actor:      id.Actor,
		SourceIp:   sourceIPFromContext(ctx),
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		Timing:     timing,
		Actions: []*arkv1.ActionItem{{
			ActionType: actionType,
			BadgeLabel: badge,
			TargetKind: "CatalogImage",
			TargetName: targetName,
			Summary:    summary,
			StateLabel: stateLabel,
		}},
		OccurredAt: timestamppb.New(now),
	}
	if s.store != nil {
		s.store.RecordActivity(ev)
	}
	return &arkv1.MutationReceipt{
		Revision:   &arkv1.RevisionRef{Id: revID, CommittedAt: timestamppb.New(now)},
		Timing:     timing,
		ActivityId: ev.Id,
	}
}

func imageConnectError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, err)
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	case errors.Is(err, images.ErrImageNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, images.ErrImageExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, images.ErrUploadSessionInvalid):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, images.ErrImageRegistryRecovery):
		return connect.NewError(connect.CodeUnavailable, err)
	case errors.Is(err, images.ErrImageInUse),
		errors.Is(err, images.ErrImageNotReady),
		errors.Is(err, images.ErrImageOwnershipUncertain),
		errors.Is(err, images.ErrCloudInitSecretNotFound),
		errors.Is(err, images.ErrCloudInitSecretUnapproved),
		errors.Is(err, images.ErrCloudInitSystemNamespaceForbidden),
		errors.Is(err, images.ErrCloudInitTenantNotReady),
		errors.Is(err, images.ErrUploadSessionExpired),
		errors.Is(err, images.ErrChunkSequenceMismatch),
		errors.Is(err, images.ErrChunkOffsetMismatch),
		errors.Is(err, images.ErrUploadCompleteMismatch):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, images.ErrUploadCleanupFailed):
		return connect.NewError(connect.CodeInternal, err)
	case errors.Is(err, ErrImageRefConflict),
		errors.Is(err, images.ErrSSRFBlockedTarget),
		errors.Is(err, images.ErrSSRFTooManyRedirects),
		errors.Is(err, images.ErrInvalidImageURL),
		errors.Is(err, images.ErrPrivateLANDisallowed),
		errors.Is(err, images.ErrHTTPDowngradeRejected),
		errors.Is(err, images.ErrDiskSizeOverflow),
		errors.Is(err, images.ErrVirtualSizeExceedsDisk),
		errors.Is(err, images.ErrInvalidImageHeader),
		errors.Is(err, images.ErrChunkSizeExceeded),
		errors.Is(err, images.ErrUploadBytesExceeded),
		errors.Is(err, images.ErrChecksumMismatch),
		errors.Is(err, images.ErrStoragePoolRequired),
		errors.Is(err, images.ErrStoragePoolNotFound):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInvalidArgument, images.SanitizePublicError(err))
	}
}

func defaultStoragePoolFromStore(store *cache.Store) string {
	if store == nil {
		return ""
	}
	pools := store.ListStoragePools()
	for _, p := range pools {
		if p != nil && p.DefaultPool {
			return p.Name
		}
	}
	if len(pools) > 0 && pools[0] != nil {
		return pools[0].Name
	}
	return ""
}

func (s *services) resolveDefaultBootPool() string {
	if s.storageAdmin != nil {
		if def := s.storageAdmin.GitDefaultPool(); def != "" {
			return def
		}
	}
	return defaultStoragePoolFromStore(s.store)
}

var ErrImageRefConflict = errors.New("IMAGE_REF_CONFLICT")

func rawOpForEnrichment(
	rawByOpID map[string]*arkv1.TransactionOperation,
	rawOps []*arkv1.TransactionOperation,
	idx int,
	op *arkv1.TransactionOperation,
) *arkv1.TransactionOperation {
	if op != nil && op.OperationId != "" {
		if rop, ok := rawByOpID[op.OperationId]; ok {
			return rop
		}
	}
	if idx >= 0 && idx < len(rawOps) {
		return rawOps[idx]
	}
	return nil
}

type reservedImageSnapshot struct {
	ImageID    string
	SourceType arkv1.ImageSourceType
	Format     arkv1.ImageFormat
	SourceRef  string
}

func (s *services) enrichAndPrepareTransactionOps(
	ops []*arkv1.TransactionOperation,
	rawOps []*arkv1.TransactionOperation,
	reserveClones bool,
) ([]*arkv1.TransactionOperation, []func(bool), []images.CloneReservation, map[int]reservedImageSnapshot, error) {
	enriched := make([]*arkv1.TransactionOperation, len(ops))
	var handles []func(bool)
	var reservations []images.CloneReservation
	snapshots := make(map[int]reservedImageSnapshot)

	rawByOpID := make(map[string]*arkv1.TransactionOperation, len(rawOps))
	for _, rop := range rawOps {
		if rop != nil && rop.OperationId != "" {
			rawByOpID[rop.OperationId] = rop
		}
	}

	releaseAll := func(committed bool) {
		for _, fn := range handles {
			if fn != nil {
				fn(committed)
			}
		}
	}

	for i, op := range ops {
		if op == nil {
			continue
		}
		opClone := proto.Clone(op).(*arkv1.TransactionOperation)
		enriched[i] = opClone
		var specMap map[string]any
		if opClone.Spec != nil {
			specMap = opClone.Spec.AsMap()
		}
		if opClone.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE || len(specMap) == 0 {
			continue
		}
		if opClone.Kind == arkv1.ResourceKind_RESOURCE_KIND_VOLUME {
			if opClone.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE && reserveClones && s.storageAdmin != nil {
				reqPool := strings.TrimSpace(strFromMap(specMap, "pool_name"))
				if reqPool == "" {
					reqPool = strings.TrimSpace(strFromMap(specMap, "storage_pool"))
				}
				resolvedPool, pErr := s.storageAdmin.ResolveExplicitStoragePool(reqPool)
				if pErr != nil {
					releaseAll(false)
					return nil, nil, nil, nil, storageAdminConnectError(pErr)
				}
				specMap["pool_name"] = resolvedPool
				if st, sErr := structpb.NewStruct(specMap); sErr == nil {
					opClone.Spec = st
				}
			}
			continue
		}
		if opClone.Kind != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE {
			continue
		}
		if reserveClones && s.storageAdmin != nil {
			for _, ref := range extractSpecStoragePools(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, specMap) {
				if _, pErr := s.storageAdmin.ResolveExplicitStoragePool(ref.pool); pErr != nil {
					releaseAll(false)
					return nil, nil, nil, nil, storageAdminConnectError(pErr)
				}
			}
		}
		imgID := strings.TrimSpace(strFromMap(specMap, "image_id"))
		if imgID == "" || s.imageReg == nil {
			continue
		}
		tenant := adapters.NormalizeTenant(opClone.TenantId)
		if reserveClones {
			res, rel, rErr := s.imageReg.ReserveClone(imgID, tenant, opClone.TargetName)
			if rErr != nil {
				releaseAll(false)
				return nil, nil, nil, nil, imageConnectError(rErr)
			}
			handles = append(handles, rel)
			reservations = append(reservations, res)
		}
		var rawSpec map[string]any
		if rop := rawOpForEnrichment(rawByOpID, rawOps, i, opClone); rop != nil && rop.Spec != nil {
			rawSpec = rop.Spec.AsMap()
		}
		img, ok := s.imageReg.GetImage(imgID)
		if !ok || img == nil {
			if reserveClones {
				releaseAll(false)
				return nil, nil, nil, nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog image %s unavailable", images.ErrImageNotReady, imgID))
			}
			continue
		}
		if reserveClones {
			if img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
				releaseAll(false)
				return nil, nil, nil, nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog image %s is %s", images.ErrImageNotReady, imgID, img.Status.String()))
			}
			snapshots[i] = reservedImageSnapshot{
				ImageID:    img.Id,
				SourceType: img.SourceType,
				Format:     img.Format,
				SourceRef:  strings.TrimSpace(img.SourceRef),
			}
		}
		if eErr := enrichVMImageSpec(specMap, rawSpec, img, s.resolveDefaultBootPool); eErr != nil {
			releaseAll(false)
			return nil, nil, nil, nil, eErr
		}
		if st, err := structpb.NewStruct(specMap); err == nil {
			opClone.Spec = st
		}
	}
	return enriched, handles, reservations, snapshots, nil
}

func verifyCatalogImageForCommit(
	imgID string,
	img *arkv1.CatalogImage,
	snap reservedImageSnapshot,
	hasSnap bool,
	priorSpec map[string]any,
) error {
	if img == nil || img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog image %s is not ready", images.ErrImageNotReady, imgID))
	}
	if hasSnap {
		if img.ActiveClones == 0 {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: clone reservation lost for catalog image %s", images.ErrImageNotReady, snap.ImageID))
		}
		if img.Id != snap.ImageID || img.SourceType != snap.SourceType || img.Format != snap.Format || strings.TrimSpace(img.SourceRef) != snap.SourceRef {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog image %s changed before commit", images.ErrImageNotReady, snap.ImageID))
		}
		return nil
	}
	if priorSpec != nil && strings.TrimSpace(strFromMap(priorSpec, "image_id")) == img.Id {
		isOCI := img.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI || img.Format == arkv1.ImageFormat_IMAGE_FORMAT_OCI
		if isOCI {
			if priorRef := strings.TrimSpace(strFromMap(priorSpec, "image_ref")); priorRef != "" && strings.TrimSpace(img.SourceRef) != priorRef {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog OCI image %s reference changed from committed manifest", images.ErrImageNotReady, img.Id))
			}
		}
	}
	return nil
}

func enrichVMImageSpec(specMap, rawSpec map[string]any, img *arkv1.CatalogImage, defaultPoolFn func() string) error {
	if specMap == nil || img == nil {
		return nil
	}
	specMap["image_format"] = img.Format.String()
	specMap["image_source_type"] = img.SourceType.String()
	reqMin := img.MinDiskGib
	if img.VirtualDiskGib > reqMin {
		reqMin = img.VirtualDiskGib
	}
	explicitRef := strings.TrimSpace(strFromMap(rawSpec, "image_ref"))
	isOCI := img.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI || img.Format == arkv1.ImageFormat_IMAGE_FORMAT_OCI
	if isOCI {
		resolvedRef := strings.TrimSpace(img.SourceRef)
		if resolvedRef == "" {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("IMAGE_NOT_READY: catalog OCI image %s missing source_ref", img.Id))
		}
		if explicitRef != "" && explicitRef != resolvedRef {
			return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%w: image_ref %q conflicts with catalog OCI image %s (%q)", ErrImageRefConflict, explicitRef, img.Id, resolvedRef))
		}
		if reqMin > 0 {
			specMap["image_min_disk_gib"] = reqMin
		}
		specMap["image_ref"] = resolvedRef
		return nil
	}
	if explicitRef != "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%w: image_ref %q cannot be set alongside non-OCI catalog image %s", ErrImageRefConflict, explicitRef, img.Id))
	}
	delete(specMap, "image_ref")
	if reqMin == 0 {
		reqMin = 1
	}
	specMap["image_min_disk_gib"] = reqMin
	if strings.TrimSpace(strFromMap(specMap, "boot_storage_pool")) == "" && defaultPoolFn != nil {
		if defPool := defaultPoolFn(); defPool != "" {
			specMap["boot_storage_pool"] = defPool
		}
	}
	if intFromMap(specMap, "boot_disk_gib") <= 0 {
		boot := uint64(10)
		if reqMin > boot {
			boot = reqMin
		}
		specMap["boot_disk_gib"] = boot
	}
	return nil
}

func (s *services) reserveCloneImagesFromFiles(files map[string][]byte) ([]func(bool), []images.CloneReservation, error) {
	if s.imageReg == nil || len(files) == 0 {
		return nil, nil, nil
	}
	refs := images.ExtractGitImageReferences(files)
	var handles []func(bool)
	var reservations []images.CloneReservation
	for imgID, owners := range refs {
		for ownerKey := range owners {
			parts := strings.SplitN(ownerKey, "/", 2)
			if len(parts) != 2 {
				continue
			}
			res, rel, err := s.imageReg.ReserveClone(imgID, parts[0], parts[1])
			if err != nil {
				for _, fn := range handles {
					fn(false)
				}
				return nil, nil, imageConnectError(err)
			}
			handles = append(handles, rel)
			reservations = append(reservations, res)
		}
	}
	return handles, reservations, nil
}

func (s *services) reserveCloneImagesForVMDoc(tenant, vmName string, doc *adapters.ManifestDocument) ([]func(bool), []images.CloneReservation, error) {
	if s.imageReg == nil || doc == nil {
		return nil, nil, nil
	}
	ids := images.ExtractImageIDsFromManifest(doc)
	if len(ids) == 0 {
		return nil, nil, nil
	}
	var handles []func(bool)
	var reservations []images.CloneReservation
	for _, imgID := range ids {
		res, rel, err := s.imageReg.ReserveClone(imgID, tenant, vmName)
		if err != nil {
			for _, fn := range handles {
				fn(false)
			}
			return nil, nil, imageConnectError(err)
		}
		handles = append(handles, rel)
		reservations = append(reservations, res)
	}
	return handles, reservations, nil
}

func (s *services) gcCloudInitForTenants(ctx context.Context, tenants map[string]struct{}) {
	if s.cloudInitMgr == nil || s.engine == nil || len(tenants) == 0 {
		return
	}
	for tenant := range tenants {
		_, _ = s.cloudInitMgr.GcUnreferencedSecretsWithEngine(ctx, tenant, s.engine)
	}
}

func cloudInitRefToMap(ref *arkv1.CloudInitReference) map[string]any {
	if ref == nil {
		return nil
	}
	m := map[string]any{
		"secret_name":         strings.TrimSpace(ref.SecretName),
		"username":            strings.TrimSpace(ref.Username),
		"password_configured": ref.PasswordConfigured,
	}
	if len(ref.SshAuthorizedKeys) > 0 {
		keys := make([]any, 0, len(ref.SshAuthorizedKeys))
		for _, k := range ref.SshAuthorizedKeys {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				keys = append(keys, trimmed)
			}
		}
		if len(keys) > 0 {
			m["ssh_authorized_keys"] = keys
		}
	}
	return m
}

func cloudInitRefFromMap(spec map[string]any) *arkv1.CloudInitReference {
	raw, ok := spec["cloud_init"].(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	sec := strings.TrimSpace(strFromMap(raw, "secret_name"))
	user := strings.TrimSpace(strFromMap(raw, "username"))
	pwCfg, _ := raw["password_configured"].(bool)
	var keys []string
	switch rawKeys := raw["ssh_authorized_keys"].(type) {
	case []any:
		for _, item := range rawKeys {
			if k, ok := item.(string); ok && strings.TrimSpace(k) != "" {
				keys = append(keys, strings.TrimSpace(k))
			}
		}
	case []string:
		for _, k := range rawKeys {
			if strings.TrimSpace(k) != "" {
				keys = append(keys, strings.TrimSpace(k))
			}
		}
	}
	if sec == "" && user == "" && len(keys) == 0 && !pwCfg {
		return nil
	}
	return &arkv1.CloudInitReference{
		SecretName:         sec,
		Username:           user,
		SshAuthorizedKeys:  keys,
		PasswordConfigured: pwCfg,
	}
}
