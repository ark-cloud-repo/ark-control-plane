package server

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
)

const storageWatchSubscriberBuffer = 64

var errStorageWatchOverflow = errors.New("STORAGE_WATCH_OVERFLOW: storage watch stream lagged behind")

type storageAdminBroadcaster struct {
	mu          sync.Mutex
	nextID      uint64
	backendSubs map[uint64]chan *arkv1.WatchStorageBackendsResponse
	diskSubs    map[uint64]chan *arkv1.WatchNodeDisksResponse
}

func newStorageAdminBroadcaster() *storageAdminBroadcaster {
	return &storageAdminBroadcaster{
		backendSubs: make(map[uint64]chan *arkv1.WatchStorageBackendsResponse),
		diskSubs:    make(map[uint64]chan *arkv1.WatchNodeDisksResponse),
	}
}

func (b *storageAdminBroadcaster) SubscribeBackends() (<-chan *arkv1.WatchStorageBackendsResponse, func()) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	ch := make(chan *arkv1.WatchStorageBackendsResponse, storageWatchSubscriberBuffer)
	b.backendSubs[id] = ch
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.backendSubs, id)
		b.mu.Unlock()
	}
}

func (b *storageAdminBroadcaster) SubscribeDisks() (<-chan *arkv1.WatchNodeDisksResponse, func()) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	ch := make(chan *arkv1.WatchNodeDisksResponse, storageWatchSubscriberBuffer)
	b.diskSubs[id] = ch
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.diskSubs, id)
		b.mu.Unlock()
	}
}

func (b *storageAdminBroadcaster) PublishBackend(evType arkv1.WatchEventType, backend *arkv1.StorageBackend, pool *arkv1.StoragePool, deletedPoolName string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, ch := range b.backendSubs {
		var clonedBackend *arkv1.StorageBackend
		if backend != nil {
			clonedBackend = proto.Clone(backend).(*arkv1.StorageBackend)
		}
		var clonedPool *arkv1.StoragePool
		if pool != nil {
			clonedPool = proto.Clone(pool).(*arkv1.StoragePool)
		}
		msg := &arkv1.WatchStorageBackendsResponse{
			EventType:       evType,
			Backend:         clonedBackend,
			Pool:            clonedPool,
			DeletedPoolName: deletedPoolName,
		}
		select {
		case ch <- msg:
		default:
			delete(b.backendSubs, id)
			close(ch)
		}
	}
}

func (b *storageAdminBroadcaster) PublishDisk(evType arkv1.WatchEventType, nodeName, stableID string, disk *arkv1.NodeDisk) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, ch := range b.diskSubs {
		var clonedDisk *arkv1.NodeDisk
		if disk != nil {
			clonedDisk = proto.Clone(disk).(*arkv1.NodeDisk)
		}
		msg := &arkv1.WatchNodeDisksResponse{
			EventType: evType,
			NodeName:  nodeName,
			StableId:  stableID,
			Disk:      clonedDisk,
		}
		select {
		case ch <- msg:
		default:
			delete(b.diskSubs, id)
			close(ch)
		}
	}
}

func (s *services) ListStorageBackends(ctx context.Context, _ *connect.Request[arkv1.ListStorageBackendsRequest]) (*connect.Response[arkv1.ListStorageBackendsResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	resp, err := s.storageAdmin.ListStorageBackends(ctx)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) SetStorageBackendEnabled(ctx context.Context, req *connect.Request[arkv1.SetStorageBackendEnabledRequest]) (*connect.Response[arkv1.SetStorageBackendEnabledResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.SetStorageBackendEnabled(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) CreateStoragePool(ctx context.Context, req *connect.Request[arkv1.CreateStoragePoolRequest]) (*connect.Response[arkv1.CreateStoragePoolResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.CreateStoragePool(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminCreateConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) UpdateStoragePool(ctx context.Context, req *connect.Request[arkv1.UpdateStoragePoolRequest]) (*connect.Response[arkv1.UpdateStoragePoolResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.UpdateStoragePool(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) DeleteStoragePool(ctx context.Context, req *connect.Request[arkv1.DeleteStoragePoolRequest]) (*connect.Response[arkv1.DeleteStoragePoolResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.DeleteStoragePool(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) SetDefaultStoragePool(ctx context.Context, req *connect.Request[arkv1.SetDefaultStoragePoolRequest]) (*connect.Response[arkv1.SetDefaultStoragePoolResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.SetDefaultStoragePool(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) WatchStorageBackends(
	ctx context.Context,
	_ *connect.Request[arkv1.WatchStorageBackendsRequest],
	stream *connect.ServerStream[arkv1.WatchStorageBackendsResponse],
) error {
	if s.storageAdmin == nil || s.storageHub == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	ch, unsub := s.storageHub.SubscribeBackends()
	defer unsub()

	snap, err := s.storageAdmin.ListStorageBackends(ctx)
	if err != nil {
		return storageAdminConnectError(err)
	}
	for _, b := range snap.Backends {
		if err := stream.Send(&arkv1.WatchStorageBackendsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Backend:   b,
		}); err != nil {
			return err
		}
	}
	for _, p := range snap.Pools {
		if err := stream.Send(&arkv1.WatchStorageBackendsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Pool:      p,
		}); err != nil {
			return err
		}
	}
	if err := stream.Send(&arkv1.WatchStorageBackendsResponse{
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
				return connect.NewError(connect.CodeAborted, errStorageWatchOverflow)
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ListNodeDisks(ctx context.Context, req *connect.Request[arkv1.ListNodeDisksRequest]) (*connect.Response[arkv1.ListNodeDisksResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	resp, err := s.storageAdmin.ListNodeDisks(ctx, req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) WatchNodeDisks(
	ctx context.Context,
	req *connect.Request[arkv1.WatchNodeDisksRequest],
	stream *connect.ServerStream[arkv1.WatchNodeDisksResponse],
) error {
	if s.storageAdmin == nil || s.storageHub == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	ch, unsub := s.storageHub.SubscribeDisks()
	defer unsub()

	nodeFilter := strings.TrimSpace(req.Msg.NodeName)
	snap, err := s.storageAdmin.ListNodeDisks(ctx, &arkv1.ListNodeDisksRequest{NodeName: nodeFilter})
	if err != nil {
		return storageAdminConnectError(err)
	}
	for _, d := range snap.Disks {
		if err := stream.Send(&arkv1.WatchNodeDisksResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			NodeName:  d.NodeName,
			StableId:  d.StableId,
			Disk:      d,
		}); err != nil {
			return err
		}
	}
	if err := stream.Send(&arkv1.WatchNodeDisksResponse{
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
				return connect.NewError(connect.CodeAborted, errStorageWatchOverflow)
			}
			if nodeFilter != "" && msg.NodeName != nodeFilter {
				continue
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ProvisionNodeDisk(ctx context.Context, req *connect.Request[arkv1.ProvisionNodeDiskRequest]) (*connect.Response[arkv1.ProvisionNodeDiskResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	id := auth.FromContext(ctx)
	resp, err := s.storageAdmin.ProvisionNodeDisk(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, storageAdminCreateConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) ReportNodeDisks(ctx context.Context, req *connect.Request[arkv1.ReportNodeDisksRequest]) (*connect.Response[arkv1.ReportNodeDisksResponse], error) {
	if s.storageAdmin == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("storage admin unavailable"))
	}
	authHeader := strings.TrimSpace(req.Header().Get("Authorization"))
	if len(authHeader) < 8 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("bearer probe token is required"))
	}
	bearerToken := strings.TrimSpace(authHeader[7:])
	if bearerToken == "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("bearer probe token is required"))
	}

	certSHA256 := strings.TrimSpace(req.Header().Get(diskprobe.HeaderProbeCertSHA256))
	probePort := 8444
	if rawPort := strings.TrimSpace(req.Header().Get(diskprobe.HeaderProbePort)); rawPort != "" {
		parsed, err := strconv.Atoi(rawPort)
		if err != nil || parsed < 1 || parsed > 65535 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid X-Ark-Probe-Port header"))
		}
		probePort = parsed
	}

	resp, err := s.storageAdmin.ReportNodeDisks(ctx, bearerToken, certSHA256, probePort, req.Msg)
	if err != nil {
		return nil, storageAdminConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) ProbeNodeDisks(_ context.Context, _ *connect.Request[arkv1.ProbeNodeDisksRequest]) (*connect.Response[arkv1.ProbeNodeDisksResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("ProbeNodeDisks is only served by ark-disk-probe"))
}

func storageAdminCreateConnectError(err error) error {
	if errors.Is(err, storageadmin.ErrPoolTombstoned) {
		return connect.NewError(connect.CodeAlreadyExists, err)
	}
	return storageAdminConnectError(err)
}

func storageAdminConnectError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, err)
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	case errors.Is(err, storageadmin.ErrPermissionDenied):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, storageadmin.ErrPoolNotFound),
		errors.Is(err, storageadmin.ErrBackendNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, storageadmin.ErrPoolAlreadyExists),
		errors.Is(err, storageadmin.ErrDiskAlreadyClaimed):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, storageadmin.ErrDiskIdentityChanged):
		return connect.NewError(connect.CodeAborted, err)
	case errors.Is(err, storageadmin.ErrPoolTombstoned),
		errors.Is(err, storageadmin.ErrPoolHasOrphanPVCs),
		errors.Is(err, storageadmin.ErrProtectedSystemPool),
		errors.Is(err, storageadmin.ErrCannotDeleteDefaultPool),
		errors.Is(err, storageadmin.ErrPoolHasActivePVCs),
		errors.Is(err, storageadmin.ErrBackendNotReady),
		errors.Is(err, storageadmin.ErrBackendHasActivePools),
		errors.Is(err, storageadmin.ErrBackendHasActivePVCs),
		errors.Is(err, storageadmin.ErrBackendHasClaimedDisks),
		errors.Is(err, storageadmin.ErrHelmReleaseNotArkManaged),
		errors.Is(err, storageadmin.ErrHelmReleaseStateAmbiguous),
		errors.Is(err, storageadmin.ErrDiskOSProtected),
		errors.Is(err, storageadmin.ErrPoolQuiescenceUnsupported),
		errors.Is(err, storageadmin.ErrAPIServerPVCWriteIndeterminate),
		errors.Is(err, storageadmin.ErrAPIServerFencePropagation),
		errors.Is(err, storageadmin.ErrAPIServerInFlightNotDrained),
		errors.Is(err, diskprobe.ErrDiskStableIDUnavailable):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, storageadmin.ErrDiskVerificationUnavailable),
		errors.Is(err, storageadmin.ErrTalosPatchFailed):
		return connect.NewError(connect.CodeUnavailable, err)
	case errors.Is(err, storageadmin.ErrInvalidStorageArg),
		errors.Is(err, storageadmin.ErrInvalidPoolName),
		errors.Is(err, storageadmin.ErrInvalidLocalPath),
		errors.Is(err, storageadmin.ErrInvalidNFSEndpoint),
		errors.Is(err, storageadmin.ErrInvalidNFSOptions),
		errors.Is(err, storageadmin.ErrInvalidISCSIConfig),
		errors.Is(err, diskprobe.ErrDiskByPathForbidden):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, errors.New("internal storage administration error"))
	}
}

type storagePoolRef struct {
	field string
	pool  string
}

func extractSpecStoragePools(kind arkv1.ResourceKind, specMap map[string]any) []storagePoolRef {
	if len(specMap) == 0 {
		return nil
	}
	var refs []storagePoolRef
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		pool := strings.TrimSpace(strFromMap(specMap, "pool_name"))
		field := "pool_name"
		if pool == "" {
			pool = strings.TrimSpace(strFromMap(specMap, "storage_pool"))
			field = "storage_pool"
		}
		if pool != "" {
			refs = append(refs, storagePoolRef{field: field, pool: pool})
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		if bootPool := strings.TrimSpace(strFromMap(specMap, "boot_storage_pool")); bootPool != "" {
			refs = append(refs, storagePoolRef{field: "boot_storage_pool", pool: bootPool})
		}
		switch rawVols := specMap["volumes"].(type) {
		case []any:
			for _, item := range rawVols {
				if m, ok := item.(map[string]any); ok {
					if sp := strings.TrimSpace(strFromMap(m, "storage_pool")); sp != "" {
						refs = append(refs, storagePoolRef{field: "volumes.storage_pool", pool: sp})
					}
				}
			}
		case []map[string]any:
			for _, m := range rawVols {
				if sp := strings.TrimSpace(strFromMap(m, "storage_pool")); sp != "" {
					refs = append(refs, storagePoolRef{field: "volumes.storage_pool", pool: sp})
				}
			}
		}
	}
	return refs
}

func validateOpStoragePoolsAgainstGitFiles(op *arkv1.TransactionOperation, specMap map[string]any, files map[string][]byte) error {
	if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		return nil
	}
	for _, ref := range extractSpecStoragePools(op.Kind, specMap) {
		if _, err := storageadmin.ValidatePoolInGitFiles(ref.pool, files); err != nil {
			return storageAdminConnectError(err)
		}
	}
	return nil
}

func storagePoolErrorCode(err error) string {
	switch {
	case errors.Is(err, storageadmin.ErrPoolTombstoned):
		return "POOL_NAME_TOMBSTONED"
	case errors.Is(err, storageadmin.ErrPoolHasActivePVCs):
		return "POOL_HAS_ACTIVE_PVCS"
	case errors.Is(err, storageadmin.ErrInvalidPoolName), errors.Is(err, storageadmin.ErrInvalidStorageArg):
		return "INVALID_POOL_NAME"
	case errors.Is(err, storageadmin.ErrPoolNotFound):
		return "STORAGE_POOL_NOT_FOUND"
	default:
		return "STORAGE_POOL_UNAVAILABLE"
	}
}
