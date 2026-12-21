package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/clusterjoin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/migration"
	"github.com/ark-cloud-os/ark-control-plane/pkg/nettrace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/dnsbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/faasbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type services struct {
	arkv1connect.UnimplementedNetworkServiceHandler
	arkv1connect.UnimplementedNetworkDiagnosticsServiceHandler
	arkv1connect.UnimplementedPatchBayServiceHandler
	arkv1connect.UnimplementedActivityServiceHandler
	arkv1connect.UnimplementedTimeMachineServiceHandler
	arkv1connect.UnimplementedTransactionServiceHandler
	arkv1connect.UnimplementedIntentServiceHandler
	arkv1connect.UnimplementedPluginConfigServiceHandler
	arkv1connect.UnimplementedDnsDhcpServiceHandler
	arkv1connect.UnimplementedFaasServiceHandler
	arkv1connect.UnimplementedMigrationServiceHandler
	store                       *cache.Store
	engine                      *gitengine.Engine
	validator                   *validator.Validator
	upgrade                     *upgrade.Manager
	proxy                       *consoleproxy.Proxy
	joinManager                 *clusterjoin.Manager
	postCommitHook              PostCommitHook
	tracer                      nettrace.PacketTracer
	jevBridge                   *jevbridge.Client
	jevCompiler                 jevbridge.Compiler
	pluginMgr                   *plugins.Manager
	dnsBridge                   *dnsbridge.Bridge
	faasBridge                  *faasbridge.Bridge
	migrationMgr                *migration.Manager
	ghostDrafts                 *GhostDraftStore
	batchWatchdog               *watchdog.BatchWatchdog
	imageReg                    *images.Registry
	cloudInitMgr                *images.CloudInitManager
	storageAdmin                *storageadmin.Manager
	storageHub                  *storageAdminBroadcaster
	requireAuth                 bool
	stagedObserver              StagedTraceObserver
	cpObserver                  CherryPickTraceObserver
	simulateCrashBeforeWatchdog *atomic.Bool
}

func (s *services) notifyPostCommit(ctx context.Context, revID, tenantID string, paths []string) {
	if s.postCommitHook != nil && revID != "" {
		s.postCommitHook(ctx, revID, tenantID, paths)
	}
	if s.dnsBridge != nil && tenantID != "" && tenantID != "system" {
		s.dnsBridge.TriggerAutoSyncDebounced(tenantID)
	}
}

func (s *services) ListWorkloads(_ context.Context, req *connect.Request[arkv1.ListWorkloadsRequest]) (*connect.Response[arkv1.ListWorkloadsResponse], error) {
	items := s.store.ListWorkloads(req.Msg.TenantId, req.Msg.KindFilter, req.Msg.Query)
	return connect.NewResponse(&arkv1.ListWorkloadsResponse{Workloads: items}), nil
}

func (s *services) GetWorkload(_ context.Context, req *connect.Request[arkv1.GetWorkloadRequest]) (*connect.Response[arkv1.GetWorkloadResponse], error) {
	w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.Id))
	}
	return connect.NewResponse(&arkv1.GetWorkloadResponse{Workload: w}), nil
}

func (s *services) CreateWorkload(ctx context.Context, req *connect.Request[arkv1.CreateWorkloadRequest]) (*connect.Response[arkv1.CreateWorkloadResponse], error) {
	if err := images.ValidateCloudInitInput(req.Msg.CloudInitInput); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if req.Msg.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		resKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	if resKind != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && images.HasCloudInitCredentials(req.Msg.CloudInitInput) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cloud_init_input is only supported for virtual machine workloads"))
	}
	if resKind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && s.storageAdmin != nil && req.Msg.Spec != nil {
		if bootPool := strings.TrimSpace(req.Msg.Spec.BootStoragePool); bootPool != "" {
			if _, pErr := s.storageAdmin.ResolveExplicitStoragePool(bootPool); pErr != nil {
				return nil, storageAdminConnectError(pErr)
			}
		}
		for _, v := range req.Msg.Spec.Volumes {
			if v != nil && strings.TrimSpace(v.StoragePool) != "" {
				if _, pErr := s.storageAdmin.ResolveExplicitStoragePool(v.StoragePool); pErr != nil {
					return nil, storageAdminConnectError(pErr)
				}
			}
		}
	}
	specMap := workloadSpecToMap(req.Msg.Name, req.Msg.TargetNode, req.Msg.Spec)
	specStruct, err := structpb.NewStruct(specMap)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-create-workload",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        resKind,
		TenantId:    tenant,
		TargetName:  req.Msg.Name,
		Spec:        specStruct,
	}
	var ciByOp map[string]*arkv1.CloudInitInput
	if images.HasCloudInitCredentials(req.Msg.CloudInitInput) {
		ciByOp = map[string]*arkv1.CloudInitInput{op.OperationId: req.Msg.CloudInitInput}
	}
	resp, _, err := s.applyTransactionCoreWithCloudInit(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, fmt.Sprintf("Create %s %s", adapters.KindDisplayName(resKind), req.Msg.Name), []*arkv1.TransactionOperation{op}, "", "", ciByOp)
	if err != nil {
		return nil, err
	}
	w, _ := s.store.GetWorkload(tenant, req.Msg.Name)
	return connect.NewResponse(&arkv1.CreateWorkloadResponse{
		Workload: w,
		Receipt:  resp.Receipt,
	}), nil
}

func (s *services) UpdateWorkload(ctx context.Context, req *connect.Request[arkv1.UpdateWorkloadRequest]) (*connect.Response[arkv1.UpdateWorkloadResponse], error) {
	if err := images.ValidateCloudInitInput(req.Msg.CloudInitInput); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	existing, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.Id))
	}
	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if existing.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		resKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	if resKind != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && images.HasCloudInitCredentials(req.Msg.CloudInitInput) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cloud_init_input is only supported for virtual machine workloads"))
	}
	specMap := workloadSpecToMap(existing.Name, existing.NodeName, req.Msg.Spec)
	specStruct, err := structpb.NewStruct(specMap)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-update-workload",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        resKind,
		TenantId:    existing.TenantId,
		TargetName:  existing.Name,
		Spec:        specStruct,
	}
	var ciByOp map[string]*arkv1.CloudInitInput
	if images.HasCloudInitCredentials(req.Msg.CloudInitInput) {
		ciByOp = map[string]*arkv1.CloudInitInput{op.OperationId: req.Msg.CloudInitInput}
	}
	resp, _, err := s.applyTransactionCoreWithCloudInit(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, fmt.Sprintf("Update %s %s", adapters.KindDisplayName(resKind), existing.Name), []*arkv1.TransactionOperation{op}, "", "", ciByOp)
	if err != nil {
		return nil, err
	}
	w, _ := s.store.GetWorkload(existing.TenantId, existing.Name)
	return connect.NewResponse(&arkv1.UpdateWorkloadResponse{
		Workload: w,
		Receipt:  resp.Receipt,
	}), nil
}

func (s *services) DeleteWorkload(ctx context.Context, req *connect.Request[arkv1.DeleteWorkloadRequest]) (*connect.Response[arkv1.DeleteWorkloadResponse], error) {
	existing, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.Id))
	}
	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if existing.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		resKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	ops := []*arkv1.TransactionOperation{{
		OperationId: "op-delete-workload",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        resKind,
		TenantId:    existing.TenantId,
		TargetName:  existing.Name,
	}}
	if s.engine != nil {
		if files, err := s.engine.CurrentTreeFiles(); err == nil {
			normTenant := adapters.NormalizeTenant(existing.TenantId)
			fipPrefix := "tenants/" + normTenant + "/floating-ip/"
			var paths []string
			for p := range files {
				if strings.HasPrefix(p, fipPrefix) && strings.HasSuffix(p, "/manifest.yaml") {
					paths = append(paths, p)
				}
			}
			sort.Strings(paths)
			for i, p := range paths {
				doc, pErr := adapters.ParseManifest(files[p])
				if pErr != nil {
					continue
				}
				wid := strings.TrimSpace(strFromMap(doc.Spec, "workload_id"))
				if wid == "" && doc.Metadata.Annotations != nil {
					wid = strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/workload-id"])
				}
				if wid != existing.Id && wid != existing.Name {
					continue
				}
				fip := strings.TrimSpace(strFromMap(doc.Spec, "floating_ip"))
				if fip == "" && doc.Metadata.Annotations != nil {
					fip = strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/floating-ip"])
				}
				rest := strings.TrimPrefix(p, fipPrefix)
				dirName := strings.TrimSuffix(rest, "/manifest.yaml")
				if dirName == "" || strings.Contains(dirName, "/") {
					dirName = doc.Metadata.Name
				}
				if fip == "" {
					fip = dirName
				}
				specStruct, _ := structpb.NewStruct(map[string]any{
					"workload_id": wid,
					"nic_name":    strFromMap(doc.Spec, "nic_name"),
					"floating_ip": fip,
				})
				ops = append(ops, &arkv1.TransactionOperation{
					OperationId: fmt.Sprintf("op-delete-fip-%d", i),
					Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP,
					TenantId:    existing.TenantId,
					TargetName:  dirName,
					Spec:        specStruct,
				})
			}
		}
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, fmt.Sprintf("Delete %s %s", adapters.KindDisplayName(resKind), existing.Name), ops)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.DeleteWorkloadResponse{Receipt: resp.Receipt}), nil
}

func (s *services) PowerActionWorkload(ctx context.Context, req *connect.Request[arkv1.PowerActionWorkloadRequest]) (*connect.Response[arkv1.PowerActionWorkloadResponse], error) {
	w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.Id))
	}
	if w.Kind != arkv1.WorkloadKind_WORKLOAD_KIND_VM {
		return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("power actions are only supported for VirtualMachine workloads"))
	}
	var targetDetail string
	var targetRunStrategy string
	switch req.Msg.Action {
	case arkv1.PowerAction_POWER_ACTION_START, arkv1.PowerAction_POWER_ACTION_RESUME:
		targetDetail = "Starting (requested)"
		targetRunStrategy = "Always"
	case arkv1.PowerAction_POWER_ACTION_STOP, arkv1.PowerAction_POWER_ACTION_FORCE_STOP:
		targetDetail = "Stopping (requested)"
		targetRunStrategy = "Halted"
	case arkv1.PowerAction_POWER_ACTION_PAUSE, arkv1.PowerAction_POWER_ACTION_RESTART:
		return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("power action %s is not supported", req.Msg.Action.String()))
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported power action"))
	}

	tenant := adapters.NormalizeTenant(w.TenantId)
	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	manifestPath, pErr := adapters.ManifestPath(tenant, resKind, w.Name)
	if pErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, pErr)
	}
	powerOp := &arkv1.TransactionOperation{
		OperationId: "op-power-action",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        resKind,
		TenantId:    tenant,
		TargetName:  w.Name,
	}
	if _, uErr := s.findUnsettledTargetConflict([]*arkv1.TransactionOperation{powerOp}); uErr != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, uErr)
	}

	id := auth.FromContext(ctx)
	sourceIP := sourceIPFromContext(ctx)
	var committedPaths []string
	var leaseUnsettledErr error
	onLeaseAcquired := func() {
		_, leaseUnsettledErr = s.findUnsettledTargetConflict([]*arkv1.TransactionOperation{powerOp})
	}
	ev, rev, _, err := s.engine.CommitWithLeaseCheck(
		ctx,
		id.Actor,
		sourceIP,
		tenant,
		"",
		fmt.Sprintf("%s %s", req.Msg.Action.String(), w.Name),
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		&arkv1.ValidationTiming{PreflightUs: 40, DryRunMs: 1, ReconcileMs: 2},
		onLeaseAcquired,
		func(_ string, currentFiles map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if leaseUnsettledErr != nil {
				return nil, leaseUnsettledErr
			}
			curRaw, exists := currentFiles[manifestPath]
			if !exists || strings.TrimSpace(string(curRaw)) == "" {
				return nil, ErrPowerTargetNotInGit
			}
			yamlBytes, beforeStrategy, pErr := adapters.UpdateVirtualMachinePowerYAML(curRaw, tenant, w.Name, targetRunStrategy)
			if pErr != nil {
				return nil, fmt.Errorf("%w: %v", ErrPowerManifestInvalid, pErr)
			}
			if beforeStrategy == "" {
				beforeStrategy = "Always"
			}
			bundleOps := []gitengine.BundleOp{{Path: manifestPath, Content: yamlBytes}}
			committedPaths = []string{manifestPath}
			return &gitengine.LeaseCommitResult{
				Ops: bundleOps,
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_UPDATE_VM,
					BadgeLabel: "POWER",
					TargetKind: adapters.KindDisplayName(resKind),
					TargetName: w.Name,
					Summary:    fmt.Sprintf("Power action %s on %s", req.Msg.Action.String(), w.Name),
					Deltas:     []*arkv1.FieldDelta{{Field: "run_strategy", BeforeValue: beforeStrategy, AfterValue: targetRunStrategy}},
					StateLabel: "Synced",
				}},
			}, nil
		},
	)
	if err != nil {
		if errors.Is(err, ErrPowerTargetNotInGit) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		if errors.Is(err, ErrUnsettledDeletePending) || errors.Is(err, ErrUnsettledTransactionPending) || errors.Is(err, ErrPowerManifestInvalid) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	w.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_RECONCILING
	w.StatusDetail = targetDetail
	w.Revision = rev
	s.store.UpsertWorkload(w)
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, tenant, committedPaths)
	return connect.NewResponse(&arkv1.PowerActionWorkloadResponse{
		Workload: w,
		Receipt:  &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) LiveMigrateWorkload(ctx context.Context, req *connect.Request[arkv1.LiveMigrateWorkloadRequest]) (*connect.Response[arkv1.LiveMigrateWorkloadResponse], error) {
	w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.Id))
	}
	if _, nodeExists := s.store.GetNode(req.Msg.TargetNode); !nodeExists {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("target node %s not found", req.Msg.TargetNode))
	}
	prevNode := w.NodeName
	w.NodeName = req.Msg.TargetNode
	if w.Relations == nil {
		w.Relations = &arkv1.ResourceRelations{}
	}
	w.Relations.NodeId = req.Msg.TargetNode
	s.store.UpsertWorkload(w)
	id := auth.FromContext(ctx)
	ev, rev, err := s.engine.CommitBundle(
		ctx, id.Actor, sourceIPFromContext(ctx), w.TenantId,
		fmt.Sprintf("Live-migrate %s to %s", w.Name, req.Msg.TargetNode),
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 60, DryRunMs: 2, ReconcileMs: 15},
		[]*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_UPDATE_VM,
			BadgeLabel: "MIGRATE",
			TargetKind: "VirtualMachine",
			TargetName: w.Name,
			Summary:    fmt.Sprintf("Live-migrated %s from %s to %s", w.Name, prevNode, req.Msg.TargetNode),
			Deltas:     []*arkv1.FieldDelta{{Field: "node_name", BeforeValue: prevNode, AfterValue: req.Msg.TargetNode}},
			StateLabel: "Running",
		}},
		nil,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, w.TenantId, nil)
	return connect.NewResponse(&arkv1.LiveMigrateWorkloadResponse{
		Workload: w,
		Receipt:  &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) OpenConsoleTicket(ctx context.Context, req *connect.Request[arkv1.OpenConsoleTicketRequest]) (*connect.Response[arkv1.OpenConsoleTicketResponse], error) {
	if s.proxy == nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("console proxy unavailable"))
	}
	w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.WorkloadId)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.WorkloadId))
	}
	id := auth.FromContext(ctx)
	ticket, exp, err := s.proxy.IssueTicketWithIdentity(w.TenantId, w.Id, req.Msg.Kind, req.Msg.ContainerName, id.Actor, id.Groups)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&arkv1.OpenConsoleTicketResponse{
		Ticket:    ticket,
		WsPath:    "/ws/console?ticket=" + ticket,
		ExpiresAt: timestamppb.New(exp),
	}), nil
}

func (s *services) WatchWorkloads(ctx context.Context, req *connect.Request[arkv1.WatchWorkloadsRequest], stream *connect.ServerStream[arkv1.WatchWorkloadsResponse]) error {
	ch := s.store.SubscribeWorkloads(ctx)
	for _, w := range s.store.ListWorkloads(req.Msg.TenantId, arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
		if err := stream.Send(&arkv1.WatchWorkloadsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Workload:  w,
		}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if req.Msg.TenantId != "" && msg.Workload != nil && msg.Workload.TenantId != req.Msg.TenantId {
				continue
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ListVpcs(_ context.Context, req *connect.Request[arkv1.ListVpcsRequest]) (*connect.Response[arkv1.ListVpcsResponse], error) {
	return connect.NewResponse(&arkv1.ListVpcsResponse{Vpcs: s.store.ListVpcs(req.Msg.TenantId)}), nil
}

func (s *services) CreateVpc(ctx context.Context, req *connect.Request[arkv1.CreateVpcRequest]) (*connect.Response[arkv1.CreateVpcResponse], error) {
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	mtu := req.Msg.Mtu
	if mtu == 0 {
		mtu = 1450
	}
	specStruct, err := structpb.NewStruct(map[string]any{
		"id":          req.Msg.Name,
		"cidr_block":  req.Msg.CidrBlock,
		"router_name": req.Msg.Name + "-router",
		"vni":         1002,
		"mtu":         mtu,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-create-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VPC,
		TenantId:    tenant,
		TargetName:  req.Msg.Name,
		Spec:        specStruct,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Create VPC "+req.Msg.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	vpc, _ := s.store.GetVpc(tenant, req.Msg.Name)
	return connect.NewResponse(&arkv1.CreateVpcResponse{Vpc: vpc, Receipt: resp.Receipt}), nil
}

func (s *services) DeleteVpc(ctx context.Context, req *connect.Request[arkv1.DeleteVpcRequest]) (*connect.Response[arkv1.DeleteVpcResponse], error) {
	vpc, ok := s.store.GetVpc(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("vpc %s not found", req.Msg.Id))
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-delete-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VPC,
		TenantId:    vpc.TenantId,
		TargetName:  vpc.Name,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Delete VPC "+vpc.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.DeleteVpcResponse{Receipt: resp.Receipt}), nil
}

func (s *services) ListSubnets(_ context.Context, req *connect.Request[arkv1.ListSubnetsRequest]) (*connect.Response[arkv1.ListSubnetsResponse], error) {
	return connect.NewResponse(&arkv1.ListSubnetsResponse{Subnets: s.store.ListSubnets(req.Msg.TenantId, req.Msg.VpcId)}), nil
}

func (s *services) CreateSubnet(ctx context.Context, req *connect.Request[arkv1.CreateSubnetRequest]) (*connect.Response[arkv1.CreateSubnetResponse], error) {
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	mtu := req.Msg.Mtu
	if mtu == 0 {
		mtu = 1450
	}
	specStruct, err := structpb.NewStruct(map[string]any{
		"id":           req.Msg.Name,
		"vpc_id":       req.Msg.VpcId,
		"cidr_block":   req.Msg.CidrBlock,
		"gateway_ip":   req.Msg.GatewayIp,
		"vlan_id":      req.Msg.VlanId,
		"mtu":          mtu,
		"nat_outgoing": req.Msg.NatOutgoing,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-create-subnet",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    tenant,
		TargetName:  req.Msg.Name,
		Spec:        specStruct,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Create Subnet "+req.Msg.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	sub, _ := s.store.GetSubnet(tenant, req.Msg.Name)
	if len(req.Msg.SecurityRules) > 0 && sub != nil {
		sub.SecurityRules = req.Msg.SecurityRules
		s.store.UpsertSubnet(sub)
	}
	return connect.NewResponse(&arkv1.CreateSubnetResponse{Subnet: sub, Receipt: resp.Receipt}), nil
}

var (
	errSubnetNotFound    = errors.New("subnet not found in git")
	errSubnetSeqOverflow = errors.New("subnet update sequence overflow")
)

func hasClusterActivityReadRole(id auth.Identity) bool {
	for _, g := range id.Groups {
		switch strings.TrimSpace(g) {
		case "system:masters", "ark:admin", "ark:operator":
			return true
		}
	}
	return false
}

func isPluginActivityEvent(ev *arkv1.ActivityEvent) bool {
	if ev == nil {
		return false
	}
	for _, a := range ev.Actions {
		if a == nil {
			continue
		}
		if a.TargetKind == "Plugin" ||
			a.ActionType == arkv1.ActionType_ACTION_TYPE_ENABLE_PLUGIN ||
			a.ActionType == arkv1.ActionType_ACTION_TYPE_DISABLE_PLUGIN ||
			a.ActionType == arkv1.ActionType_ACTION_TYPE_CONFIGURE_PLUGIN {
			return true
		}
	}
	return false
}

func (s *services) UpdateSubnet(ctx context.Context, req *connect.Request[arkv1.UpdateSubnetRequest]) (*connect.Response[arkv1.UpdateSubnetResponse], error) {
	sub, ok := s.store.GetSubnet(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("subnet %s not found", req.Msg.Id))
	}
	p, err := adapters.ManifestPath(sub.TenantId, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, sub.Name)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	id := auth.FromContext(ctx)
	var committedSeq uint64
	committedSub := proto.Clone(sub).(*arkv1.Subnet)
	committedSub.NatOutgoing = req.Msg.NatOutgoing
	if req.Msg.SecurityRules != nil {
		committedSub.SecurityRules = req.Msg.SecurityRules
	}
	ev, rev, _, err := s.engine.CommitWithLeaseCheck(
		ctx, id.Actor, sourceIPFromContext(ctx), sub.TenantId, "",
		"Update subnet "+sub.Name,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 80, DryRunMs: 4, ReconcileMs: 2},
		nil,
		func(_ string, curFiles map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			raw, exists := curFiles[p]
			if !exists {
				return nil, errSubnetNotFound
			}
			doc, pErr := adapters.ParseManifest(raw)
			if pErr != nil {
				return nil, pErr
			}
			var curSeq uint64
			if doc.Metadata.Annotations != nil {
				if rawSeq := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/update-seq"]); rawSeq != "" {
					parsed, parseErr := strconv.ParseUint(rawSeq, 10, 64)
					if parseErr != nil || parsed == 0 {
						return nil, fmt.Errorf("invalid ark.cloud/update-seq %q", rawSeq)
					}
					curSeq = parsed
				}
			}
			if curSeq == math.MaxUint64 {
				return nil, errSubnetSeqOverflow
			}
			nextSeq := curSeq + 1
			specID := committedSub.Id
			vpcID := committedSub.VpcId
			cidr := committedSub.CidrBlock
			gw := committedSub.GatewayIp
			vlanID := committedSub.VlanId
			mtu := committedSub.Mtu
			if doc.Metadata.Annotations != nil {
				if v := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/resource-id"]); v != "" {
					specID = v
				}
				if v := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/vpc-id"]); v != "" {
					vpcID = v
				}
				if v := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/cidr-block"]); v != "" {
					cidr = v
				}
				if v := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/gateway-ip"]); v != "" {
					gw = v
				}
				if rawVlan := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/vlan-id"]); rawVlan != "" {
					if parsed, parseErr := strconv.ParseUint(rawVlan, 10, 32); parseErr == nil {
						vlanID = uint32(parsed)
					}
				}
				if rawMTU := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/mtu"]); rawMTU != "" {
					if parsed, parseErr := strconv.ParseUint(rawMTU, 10, 32); parseErr == nil {
						mtu = uint32(parsed)
					}
				}
			}
			if v := strFromMap(doc.Spec, "vpc"); v != "" {
				vpcID = v
			} else if v := strFromMap(doc.Spec, "vpc_id"); v != "" {
				vpcID = v
			}
			if v := strFromMap(doc.Spec, "cidrBlock"); v != "" {
				cidr = v
			} else if v := strFromMap(doc.Spec, "cidr_block"); v != "" {
				cidr = v
			}
			if v := strFromMap(doc.Spec, "gateway"); v != "" {
				gw = v
			} else if v := strFromMap(doc.Spec, "gateway_ip"); v != "" {
				gw = v
			}
			if v := intFromMap(doc.Spec, "vlan_id"); v > 0 {
				vlanID = uint32(v)
			}
			if v := intFromMap(doc.Spec, "mtu"); v > 0 {
				mtu = uint32(v)
			}
			y, yErr := adapters.BuildSubnetYAML(committedSub.TenantId, committedSub.Name, map[string]any{
				"id": specID, "vpc_id": vpcID, "cidr_block": cidr, "gateway_ip": gw, "vlan_id": vlanID, "mtu": mtu, "nat_outgoing": req.Msg.NatOutgoing, "update_seq": nextSeq,
			})
			if yErr != nil {
				return nil, yErr
			}
			committedSeq = nextSeq
			committedSub.VpcId = vpcID
			committedSub.CidrBlock = cidr
			committedSub.GatewayIp = gw
			committedSub.VlanId = vlanID
			committedSub.Mtu = mtu
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: p, Content: y}},
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_UPDATE_SECURITY_GROUP,
					BadgeLabel: "UPDATE SUBNET",
					TargetKind: "Subnet",
					TargetName: committedSub.Name,
					Summary:    fmt.Sprintf("Updated NAT/security rules for %s", committedSub.Name),
					StateLabel: "Synced",
				}},
			}, nil
		},
	)
	if err != nil {
		if errors.Is(err, errSubnetNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		if errors.Is(err, errSubnetSeqOverflow) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.store.UpsertSubnetWithSeq(committedSub, true, committedSeq)
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, committedSub.TenantId, []string{p})
	return connect.NewResponse(&arkv1.UpdateSubnetResponse{
		Subnet:  committedSub,
		Receipt: &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) DeleteSubnet(ctx context.Context, req *connect.Request[arkv1.DeleteSubnetRequest]) (*connect.Response[arkv1.DeleteSubnetResponse], error) {
	sub, ok := s.store.GetSubnet(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("subnet %s not found", req.Msg.Id))
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-delete-subnet",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    sub.TenantId,
		TargetName:  sub.Name,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Delete Subnet "+sub.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.DeleteSubnetResponse{Receipt: resp.Receipt}), nil
}

func (s *services) AttachFloatingIp(ctx context.Context, req *connect.Request[arkv1.AttachFloatingIpRequest]) (*connect.Response[arkv1.AttachFloatingIpResponse], error) {
	w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.WorkloadId)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.WorkloadId))
	}
	specStruct, err := structpb.NewStruct(map[string]any{
		"workload_id": w.Id,
		"nic_name":    req.Msg.NicName,
		"floating_ip": req.Msg.FloatingIp,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-attach-fip",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP,
		TenantId:    w.TenantId,
		TargetName:  req.Msg.FloatingIp,
		Spec:        specStruct,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, fmt.Sprintf("Attach floating IP %s to %s", req.Msg.FloatingIp, w.Name), []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.AttachFloatingIpResponse{
		FloatingIp: req.Msg.FloatingIp,
		Receipt:    resp.Receipt,
	}), nil
}

func (s *services) ReleaseFloatingIp(ctx context.Context, req *connect.Request[arkv1.ReleaseFloatingIpRequest]) (*connect.Response[arkv1.ReleaseFloatingIpResponse], error) {
	normTenant := adapters.NormalizeTenant(req.Msg.TenantId)
	targetName := strings.TrimSpace(req.Msg.FloatingIp)
	workloadID := strings.TrimSpace(req.Msg.WorkloadId)
	workloadLabel := workloadID
	nicName := req.Msg.NicName
	fipAddr := targetName
	if w, ok := s.store.GetWorkload(req.Msg.TenantId, req.Msg.WorkloadId); ok {
		normTenant = w.TenantId
		workloadID = w.Id
		workloadLabel = w.Name
	} else {
		foundOrphan := false
		if s.engine != nil && fipAddr != "" {
			if files, err := s.engine.CurrentTreeFiles(); err == nil {
				fipPrefix := "tenants/" + normTenant + "/floating-ip/"
				for p, raw := range files {
					if !strings.HasPrefix(p, fipPrefix) || !strings.HasSuffix(p, "/manifest.yaml") {
						continue
					}
					doc, pErr := adapters.ParseManifest(raw)
					if pErr != nil {
						continue
					}
					rest := strings.TrimPrefix(p, fipPrefix)
					dirName := strings.TrimSuffix(rest, "/manifest.yaml")
					docFIP := strings.TrimSpace(strFromMap(doc.Spec, "floating_ip"))
					if docFIP == "" && doc.Metadata.Annotations != nil {
						docFIP = strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/floating-ip"])
					}
					if docFIP != fipAddr && dirName != fipAddr && doc.Metadata.Name != fipAddr {
						continue
					}
					if dirName != "" && !strings.Contains(dirName, "/") {
						targetName = dirName
					}
					if docFIP != "" {
						fipAddr = docFIP
					}
					if manifestWID := strings.TrimSpace(strFromMap(doc.Spec, "workload_id")); manifestWID != "" {
						workloadID = manifestWID
						if workloadLabel == "" {
							workloadLabel = manifestWID
						}
					} else if doc.Metadata.Annotations != nil {
						if annWID := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/workload-id"]); annWID != "" {
							workloadID = annWID
							if workloadLabel == "" {
								workloadLabel = annWID
							}
						}
					}
					if nicName == "" {
						nicName = strFromMap(doc.Spec, "nic_name")
					}
					foundOrphan = true
					break
				}
			}
		}
		if !foundOrphan {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.WorkloadId))
		}
	}
	specStruct, _ := structpb.NewStruct(map[string]any{
		"workload_id": workloadID,
		"nic_name":    nicName,
		"floating_ip": fipAddr,
	})
	op := &arkv1.TransactionOperation{
		OperationId: "op-release-fip",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP,
		TenantId:    normTenant,
		TargetName:  targetName,
		Spec:        specStruct,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, fmt.Sprintf("Release floating IP %s from %s", fipAddr, workloadLabel), []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.ReleaseFloatingIpResponse{Receipt: resp.Receipt}), nil
}

func (s *services) GetTopology(_ context.Context, req *connect.Request[arkv1.GetTopologyRequest]) (*connect.Response[arkv1.GetTopologyResponse], error) {
	return connect.NewResponse(&arkv1.GetTopologyResponse{Topology: s.store.BuildTopology(req.Msg.TenantId, req.Msg.VpcId)}), nil
}

func (s *services) WatchTopology(ctx context.Context, req *connect.Request[arkv1.WatchTopologyRequest], stream *connect.ServerStream[arkv1.WatchTopologyResponse]) error {
	ch := s.store.SubscribeTopology(ctx, req.Msg.TenantId, req.Msg.VpcId)
	if err := stream.Send(&arkv1.WatchTopologyResponse{
		Topology: s.store.BuildTopology(req.Msg.TenantId, req.Msg.VpcId),
	}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ListStoragePools(ctx context.Context, _ *connect.Request[arkv1.ListStoragePoolsRequest]) (*connect.Response[arkv1.ListStoragePoolsResponse], error) {
	byName := make(map[string]*arkv1.StoragePool)
	for _, p := range s.store.ListStoragePools() {
		if p != nil {
			if s.storageAdmin != nil {
				if _, err := s.storageAdmin.ResolveExplicitStoragePool(p.Name); errors.Is(err, storageadmin.ErrPoolTombstoned) {
					continue
				}
			}
			byName[p.Name] = proto.Clone(p).(*arkv1.StoragePool)
		}
	}
	if s.storageAdmin != nil {
		if resp, err := s.storageAdmin.ListStorageBackends(ctx); err == nil && resp != nil {
			for _, p := range resp.Pools {
				if p != nil {
					byName[p.Name] = proto.Clone(p).(*arkv1.StoragePool)
				}
			}
		}
	}
	out := make([]*arkv1.StoragePool, 0, len(byName))
	for _, p := range byName {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return connect.NewResponse(&arkv1.ListStoragePoolsResponse{Pools: out}), nil
}

func (s *services) ListVolumes(_ context.Context, req *connect.Request[arkv1.ListVolumesRequest]) (*connect.Response[arkv1.ListVolumesResponse], error) {
	return connect.NewResponse(&arkv1.ListVolumesResponse{Volumes: s.store.ListVolumes(req.Msg.TenantId)}), nil
}

func (s *services) CreateVolume(ctx context.Context, req *connect.Request[arkv1.CreateVolumeRequest]) (*connect.Response[arkv1.CreateVolumeResponse], error) {
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	poolName := strings.TrimSpace(req.Msg.PoolName)
	if s.storageAdmin != nil {
		resolved, err := s.storageAdmin.ResolveExplicitStoragePool(poolName)
		if err != nil {
			return nil, storageAdminConnectError(err)
		}
		poolName = resolved
	} else if poolName == "" {
		pools := s.store.ListStoragePools()
		for _, p := range pools {
			if p.DefaultPool {
				poolName = p.Name
				break
			}
		}
		if poolName == "" && len(pools) > 0 {
			poolName = pools[0].Name
		}
	}
	specStruct, err := structpb.NewStruct(map[string]any{
		"id":               req.Msg.Name,
		"pool_name":        poolName,
		"size_gib":         req.Msg.SizeGib,
		"access_mode":      req.Msg.AccessMode.String(),
		"source_image_url": req.Msg.SourceImageUrl,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-create-volume",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VOLUME,
		TenantId:    tenant,
		TargetName:  req.Msg.Name,
		Spec:        specStruct,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Create Volume "+req.Msg.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	vol, _ := s.store.GetVolume(tenant, req.Msg.Name)
	return connect.NewResponse(&arkv1.CreateVolumeResponse{Volume: vol, Receipt: resp.Receipt}), nil
}

func (s *services) ResizeVolume(ctx context.Context, req *connect.Request[arkv1.ResizeVolumeRequest]) (*connect.Response[arkv1.ResizeVolumeResponse], error) {
	vol, ok := s.store.GetVolume(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("volume %s not found", req.Msg.Id))
	}
	if req.Msg.NewSizeGib <= vol.SizeGib {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("new_size_gib must exceed current size %d GiB", vol.SizeGib))
	}
	prevSize := vol.SizeGib
	vol.SizeGib = req.Msg.NewSizeGib
	s.store.UpsertVolume(vol)
	p, _ := adapters.ManifestPath(vol.TenantId, arkv1.ResourceKind_RESOURCE_KIND_VOLUME, vol.Name)
	y, _ := adapters.BuildVolumeYAML(vol.TenantId, vol.Name, map[string]any{
		"id": vol.Id, "pool_name": vol.PoolName, "size_gib": vol.SizeGib, "access_mode": vol.AccessMode.String(),
	})
	id := auth.FromContext(ctx)
	ev, rev, err := s.engine.CommitBundle(
		ctx, id.Actor, sourceIPFromContext(ctx), vol.TenantId,
		fmt.Sprintf("Resize volume %s (%d -> %d GiB)", vol.Name, prevSize, vol.SizeGib),
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 70, DryRunMs: 4, ReconcileMs: 6},
		[]*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VOLUME,
			BadgeLabel: "RESIZE VOLUME",
			TargetKind: "Volume",
			TargetName: vol.Name,
			Summary:    fmt.Sprintf("Resized %s from %d to %d GiB", vol.Name, prevSize, vol.SizeGib),
			Deltas:     []*arkv1.FieldDelta{{Field: "size_gib", BeforeValue: fmt.Sprintf("%d", prevSize), AfterValue: fmt.Sprintf("%d", vol.SizeGib)}},
			StateLabel: vol.Status.String(),
		}},
		[]gitengine.BundleOp{{Path: p, Content: y}},
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, vol.TenantId, []string{p})
	return connect.NewResponse(&arkv1.ResizeVolumeResponse{
		Volume:  vol,
		Receipt: &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) DeleteVolume(ctx context.Context, req *connect.Request[arkv1.DeleteVolumeRequest]) (*connect.Response[arkv1.DeleteVolumeResponse], error) {
	vol, ok := s.store.GetVolume(req.Msg.TenantId, req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("volume %s not found", req.Msg.Id))
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-delete-volume",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VOLUME,
		TenantId:    vol.TenantId,
		TargetName:  vol.Name,
	}
	resp, err := s.applyTransaction(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, "Delete Volume "+vol.Name, []*arkv1.TransactionOperation{op})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.DeleteVolumeResponse{Receipt: resp.Receipt}), nil
}

func (s *services) CreateSnapshot(ctx context.Context, req *connect.Request[arkv1.CreateSnapshotRequest]) (*connect.Response[arkv1.CreateSnapshotResponse], error) {
	vol, ok := s.store.GetVolume(req.Msg.TenantId, req.Msg.VolumeId)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("volume %s not found", req.Msg.VolumeId))
	}
	snap := &arkv1.VolumeSnapshot{
		Id:             req.Msg.Name,
		TenantId:       vol.TenantId,
		VolumeId:       vol.Id,
		Name:           req.Msg.Name,
		RestoreSizeGib: vol.SizeGib,
		Ready:          true,
		CreatedAt:      timestamppb.Now(),
	}
	s.store.UpsertSnapshot(snap)
	id := auth.FromContext(ctx)
	ev, rev, err := s.engine.CommitBundle(
		ctx, id.Actor, sourceIPFromContext(ctx), vol.TenantId,
		fmt.Sprintf("Snapshot %s of %s", snap.Name, vol.Name),
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 50, DryRunMs: 2, ReconcileMs: 3},
		[]*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VOLUME,
			BadgeLabel: "SNAPSHOT",
			TargetKind: "VolumeSnapshot",
			TargetName: snap.Name,
			Summary:    fmt.Sprintf("Created %d GiB snapshot %s for %s", vol.SizeGib, snap.Name, vol.Name),
			StateLabel: "Ready",
		}},
		nil,
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, vol.TenantId, nil)
	return connect.NewResponse(&arkv1.CreateSnapshotResponse{
		Snapshot: snap,
		Receipt:  &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) WatchStorage(ctx context.Context, req *connect.Request[arkv1.WatchStorageRequest], stream *connect.ServerStream[arkv1.WatchStorageResponse]) error {
	ch := s.store.SubscribeStorage(ctx)
	for _, v := range s.store.ListVolumes(req.Msg.TenantId) {
		if err := stream.Send(&arkv1.WatchStorageResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Volume:    v,
		}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if req.Msg.TenantId != "" && msg.Volume != nil && msg.Volume.TenantId != req.Msg.TenantId {
				continue
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ListNodes(_ context.Context, _ *connect.Request[arkv1.ListNodesRequest]) (*connect.Response[arkv1.ListNodesResponse], error) {
	return connect.NewResponse(&arkv1.ListNodesResponse{
		Nodes:             s.store.ListNodes(),
		SingleNodeCluster: s.store.SingleNodeCluster(),
	}), nil
}

func (s *services) GetNode(_ context.Context, req *connect.Request[arkv1.GetNodeRequest]) (*connect.Response[arkv1.GetNodeResponse], error) {
	node, ok := s.store.GetNode(req.Msg.Name)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("node %s not found", req.Msg.Name))
	}
	return connect.NewResponse(&arkv1.GetNodeResponse{Node: node}), nil
}

func (s *services) UpdateNodeRoles(ctx context.Context, req *connect.Request[arkv1.UpdateNodeRolesRequest]) (*connect.Response[arkv1.UpdateNodeRolesResponse], error) {
	node, ok := s.store.GetNode(req.Msg.Name)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("node %s not found", req.Msg.Name))
	}
	roleStrs := make([]string, 0, len(req.Msg.Roles))
	for _, r := range req.Msg.Roles {
		roleStrs = append(roleStrs, r.String())
	}
	p, err := adapters.ManifestPath("system", arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, node.Name)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	id := auth.FromContext(ctx)
	var committedSeq uint64
	ev, rev, _, err := s.engine.CommitWithLeaseCheck(
		ctx, id.Actor, sourceIPFromContext(ctx), "system", "",
		"Update roles for node "+node.Name,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 50, DryRunMs: 3, ReconcileMs: 2},
		nil,
		func(_ string, curFiles map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			var curSeq uint64
			if raw, exists := curFiles[p]; exists {
				if doc, pErr := adapters.ParseManifest(raw); pErr == nil && doc.Metadata.Annotations != nil {
					if rawSeq := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/update-seq"]); rawSeq != "" {
						parsed, parseErr := strconv.ParseUint(rawSeq, 10, 64)
						if parseErr != nil || parsed == 0 {
							return nil, fmt.Errorf("invalid ark.cloud/update-seq %q", rawSeq)
						}
						curSeq = parsed
					}
				}
			}
			if curSeq == math.MaxUint64 {
				return nil, fmt.Errorf("node role update sequence overflow for %s", node.Name)
			}
			nextSeq := curSeq + 1
			y, bErr := adapters.BuildNodeRolesYAML("system", node.Name, map[string]any{
				"id":         node.Name,
				"roles":      roleStrs,
				"update_seq": nextSeq,
			})
			if bErr != nil {
				return nil, bErr
			}
			committedSeq = nextSeq
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: p, Content: y}},
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_UPGRADE_NODE,
					BadgeLabel: "NODE ROLES",
					TargetKind: "NodeRoles",
					TargetName: node.Name,
					Summary:    fmt.Sprintf("Updated roles on %s", node.Name),
					StateLabel: "Synced",
				}},
			}, nil
		},
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	node.Roles = append([]arkv1.NodeRole(nil), req.Msg.Roles...)
	s.store.UpsertNodeRolesWithSeq(node.Name, req.Msg.Roles, committedSeq)
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, "system", []string{p})
	return connect.NewResponse(&arkv1.UpdateNodeRolesResponse{
		Node:    node,
		Receipt: &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id},
	}), nil
}

func (s *services) PlanNodeUpgrade(_ context.Context, req *connect.Request[arkv1.PlanNodeUpgradeRequest]) (*connect.Response[arkv1.PlanNodeUpgradeResponse], error) {
	if s.upgrade == nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("upgrade manager unavailable"))
	}
	plan, err := s.upgrade.PlanUpgrade(req.Msg.Name, req.Msg.TargetTalosVersion)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.PlanNodeUpgradeResponse{Plan: plan}), nil
}

func (s *services) StartNodeUpgrade(ctx context.Context, req *connect.Request[arkv1.StartNodeUpgradeRequest]) (*connect.Response[arkv1.StartNodeUpgradeResponse], error) {
	if s.upgrade == nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("upgrade manager unavailable"))
	}
	resp, err := s.upgrade.StartUpgrade(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s *services) WatchNodeUpgrade(ctx context.Context, _ *connect.Request[arkv1.WatchNodeUpgradeRequest], stream *connect.ServerStream[arkv1.WatchNodeUpgradeResponse]) error {
	ch := s.store.SubscribeNodeUpgrade(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) CreateJoinToken(_ context.Context, req *connect.Request[arkv1.CreateJoinTokenRequest]) (*connect.Response[arkv1.CreateJoinTokenResponse], error) {
	if s.joinManager == nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("cluster join manager unavailable"))
	}
	ttl := time.Duration(req.Msg.TtlSeconds) * time.Second
	resp, err := s.joinManager.CreateToken(req.Msg.Role, req.Msg.NodeNameHint, ttl)
	if err != nil {
		if errors.Is(err, clusterjoin.ErrInvalidRequest) {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) ListActivities(ctx context.Context, req *connect.Request[arkv1.ListActivitiesRequest]) (*connect.Response[arkv1.ListActivitiesResponse], error) {
	reqTenant := strings.TrimSpace(req.Msg.TenantId)
	id := auth.FromContext(ctx)
	if (s.requireAuth || id.Authenticated) &&
		(reqTenant == "" || strings.EqualFold(reqTenant, "system") || strings.EqualFold(reqTenant, "ark-system")) &&
		!hasClusterActivityReadRole(id) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("cluster-wide or system activity listing requires admin or operator role"))
	}
	var events []*arkv1.ActivityEvent
	var err error
	if strings.EqualFold(reqTenant, "system") &&
		strings.EqualFold(strings.TrimSpace(req.Msg.Query), "plugin") &&
		req.Msg.ActionFilter == arkv1.ActionType_ACTION_TYPE_UNSPECIFIED {
		events, err = s.engine.ListActivitiesFiltered("system", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, req.Msg.Limit, isPluginActivityEvent)
	} else {
		events, err = s.engine.ListActivities(reqTenant, req.Msg.Query, req.Msg.ActionFilter, req.Msg.Limit)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&arkv1.ListActivitiesResponse{Events: events}), nil
}

func (s *services) GetActivity(_ context.Context, req *connect.Request[arkv1.GetActivityRequest]) (*connect.Response[arkv1.GetActivityResponse], error) {
	ev, err := s.engine.GetActivity(req.Msg.TenantId, req.Msg.Id)
	if errors.Is(err, gitengine.ErrActivityNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&arkv1.GetActivityResponse{Event: ev}), nil
}

func (s *services) SimulateRollback(_ context.Context, req *connect.Request[arkv1.SimulateRollbackRequest]) (*connect.Response[arkv1.SimulateRollbackResponse], error) {
	impact, err := s.engine.SimulateRollback(req.Msg.ActivityId)
	if errors.Is(err, gitengine.ErrActivityNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&arkv1.SimulateRollbackResponse{Impact: impact}), nil
}

func (s *services) ExecuteRollback(ctx context.Context, req *connect.Request[arkv1.ExecuteRollbackRequest]) (*connect.Response[arkv1.ExecuteRollbackResponse], error) {
	var targetFiles map[string][]byte
	var preFiles map[string][]byte
	if s.engine != nil {
		preFiles, _ = s.engine.CurrentTreeFiles()
		tf, pErr := s.engine.PreviewRollbackFiles(req.Msg.ActivityId)
		if errors.Is(pErr, gitengine.ErrActivityNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, pErr)
		}
		if errors.Is(pErr, gitengine.ErrRootRollback) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, pErr)
		}
		if pErr != nil {
			return nil, connect.NewError(connect.CodeInternal, pErr)
		}
		targetFiles = tf
	}
	cloneHandles, cloneRes, cErr := s.reserveCloneImagesFromFiles(targetFiles)
	if cErr != nil {
		return nil, cErr
	}
	var secretReleases []func()
	rbCommitted := false
	defer func() {
		if !rbCommitted {
			for _, fn := range cloneHandles {
				fn(false)
			}
			for _, rel := range secretReleases {
				rel()
			}
		}
	}()
	if s.cloudInitMgr != nil {
		for p, raw := range targetFiles {
			if !strings.HasPrefix(p, "tenants/") || !strings.HasSuffix(p, "/manifest.yaml") {
				continue
			}
			doc, parseErr := adapters.ParseManifest(raw)
			if parseErr != nil || doc == nil || doc.Kind != "VirtualMachine" {
				continue
			}
			secName := adapters.ExtractVMCloudInitSecretName(raw)
			if secName == "" {
				continue
			}
			relSec, sErr := s.cloudInitMgr.VerifyAndReserveExistingSecret(ctx, doc.EffectiveTenant(), doc.Metadata.Name, secName)
			if sErr != nil {
				return nil, connect.NewError(connect.CodeFailedPrecondition, sErr)
			}
			secretReleases = append(secretReleases, relSec)
		}
	}

	id := auth.FromContext(ctx)
	ev, rev, files, err := s.engine.RollbackToBeforeWithHook(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg.ActivityId, func(_ string, committedFiles map[string][]byte) {
		if s.imageReg != nil {
			s.imageReg.SyncGitReferencesAndRelease(committedFiles, cloneRes)
		} else {
			for _, fn := range cloneHandles {
				fn(true)
			}
		}
		cloneHandles = nil
		for _, rel := range secretReleases {
			rel()
		}
		secretReleases = nil
	})
	if errors.Is(err, gitengine.ErrActivityNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if errors.Is(err, gitengine.ErrRootRollback) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if err := s.store.SyncFromGitTree(files, rev); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	rbCommitted = true
	tenants := make(map[string]struct{})
	for t := range adapters.ExtractGitCloudInitSecretsByTenant(preFiles) {
		tenants[t] = struct{}{}
	}
	for t := range adapters.ExtractGitCloudInitSecretsByTenant(files) {
		tenants[t] = struct{}{}
	}
	if ev != nil && strings.TrimSpace(ev.TenantId) != "" {
		tenants[adapters.NormalizeTenant(ev.TenantId)] = struct{}{}
	}
	s.gcCloudInitForTenants(ctx, tenants)
	s.store.RecordActivity(ev)
	rbPaths := make([]string, 0, len(files))
	for p := range files {
		rbPaths = append(rbPaths, p)
	}
	s.notifyPostCommit(ctx, rev.Id, ev.TenantId, rbPaths)
	return connect.NewResponse(&arkv1.ExecuteRollbackResponse{
		RollbackEvent: ev,
		Revision:      rev,
	}), nil
}

func (s *services) GetRevisionSnapshot(_ context.Context, req *connect.Request[arkv1.GetRevisionSnapshotRequest]) (*connect.Response[arkv1.GetRevisionSnapshotResponse], error) {
	meta, err := s.engine.GetRevisionSnapshotDetailed(req.Msg.TenantId, req.Msg.RevisionId)
	if errors.Is(err, gitengine.ErrRevisionNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if s.cpObserver != nil {
		s.cpObserver.OnScrubRevisionSnapshot(meta.RevisionID, meta.HeadRevisionID)
	}
	return connect.NewResponse(&arkv1.GetRevisionSnapshotResponse{
		RevisionId:     meta.RevisionID,
		Resources:      meta.Resources,
		CommittedAt:    meta.CommittedAt,
		Title:          meta.Title,
		Actor:          meta.Actor,
		HeadRevisionId: meta.HeadRevisionID,
	}), nil
}

func (s *services) WatchActivities(ctx context.Context, req *connect.Request[arkv1.WatchActivitiesRequest], stream *connect.ServerStream[arkv1.WatchActivitiesResponse]) error {
	ch := s.store.SubscribeActivities(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if req.Msg.TenantId != "" && msg.Event != nil && msg.Event.TenantId != req.Msg.TenantId {
				continue
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) ValidateTransaction(ctx context.Context, req *connect.Request[arkv1.ValidateTransactionRequest]) (*connect.Response[arkv1.ValidateTransactionResponse], error) {
	var headBeforeRead string
	if s.engine != nil {
		var hErr error
		headBeforeRead, hErr = s.engine.HeadRevision()
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
	}

	draftID, err := resolveConsistentGhostDraftID(req.Msg.GhostDraftId, req.Msg.Operations)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}

	preparedOps, err := s.resolvePartialAndPreconditions(req.Msg.Operations)
	if err != nil {
		return nil, err
	}
	preparedOps, _, _, _, err = s.enrichAndPrepareTransactionOps(preparedOps, req.Msg.Operations, false)
	if err != nil {
		return nil, err
	}
	var gitFiles map[string][]byte
	if s.engine != nil {
		var fErr error
		gitFiles, fErr = s.engine.CurrentTreeFiles()
		if fErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fErr)
		}
	}
	valid, timing, results, orderIDs := s.validator.ValidateOperationsOrderedWithGit(ctx, preparedOps, gitFiles, s.pathWasInGit)
	if _, nsFail := s.validator.ValidateTenantNamespaces(ctx, preparedOps, gitFiles); nsFail != nil {
		valid = false
		results = append(results, nsFail)
	}
	if gitFiles != nil {
		simDeletes := make(map[string]bool)
		simOwners := make(map[string]string)
		simSubnetVpcs := make(map[string]string)
		for _, op := range validator.TopologicalSortOps(preparedOps) {
			if op == nil {
				continue
			}
			specMap := map[string]any{}
			if op.Spec != nil {
				specMap = op.Spec.AsMap()
			}
			if netErr := s.validateOpClusterNetworks(op, specMap, gitFiles, simDeletes, simOwners, simSubnetVpcs, s.pathWasInGit); netErr != nil {
				valid = false
				if !hasFailedValidationResult(results, op.OperationId) {
					results = append(results, &arkv1.OperationValidationResult{
						OperationId:  op.OperationId,
						Passed:       false,
						Stage:        "preflight",
						Field:        "spec",
						ErrorCode:    clusterNetworkErrorCode(netErr),
						ErrorMessage: netErr.Error(),
					})
				}
			}
			if s.storageAdmin != nil && op.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
				for _, ref := range extractSpecStoragePools(op.Kind, specMap) {
					if _, pErr := s.storageAdmin.ResolveExplicitStoragePool(ref.pool); pErr != nil {
						valid = false
						code := storagePoolErrorCode(pErr)
						updated := false
						for _, r := range results {
							if r != nil && r.OperationId == op.OperationId {
								if r.Passed || r.ErrorCode == "UNKNOWN_POOL" || r.ErrorCode == "STORAGE_POOL_NOT_FOUND" {
									r.Passed = false
									r.Stage = "preflight"
									r.Field = "spec." + ref.field
									r.ErrorCode = code
									r.ErrorMessage = pErr.Error()
									updated = true
									break
								}
							}
						}
						if !updated && !hasFailedValidationResult(results, op.OperationId) {
							results = append(results, &arkv1.OperationValidationResult{
								OperationId:  op.OperationId,
								Passed:       false,
								Stage:        "preflight",
								Field:        "spec." + ref.field,
								ErrorCode:    code,
								ErrorMessage: pErr.Error(),
							})
						}
						break
					}
				}
			}
		}
	}
	if s.engine != nil {
		headAfterRead, hErr := s.engine.HeadRevision()
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
		if headAfterRead != headBeforeRead {
			return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("STALE_HEAD_REVISION: expected %s, got %s", headBeforeRead, headAfterRead))
		}
	}

	digest, _ := CanonicalOperationsDigest(req.Msg.Operations)
	if draftID != "" {
		if s.ghostDrafts == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("ghost draft registry unavailable"))
		}
		id := auth.FromContext(ctx)
		tenant, _ := singleGhostOpsTenant(req.Msg.Operations, "")
		revalDigest, rErr := s.ghostDrafts.Revalidate(draftID, id.Actor, tenant, headBeforeRead, req.Msg.Mode, req.Msg.Operations, valid)
		if rErr != nil {
			return nil, connect.NewError(GhostConnectCode(rErr), rErr)
		}
		digest = revalDigest
		if s.stagedObserver != nil {
			s.stagedObserver.OnRevalidateGhostDraft(draftID, headBeforeRead, req.Msg.Operations)
		}
	}

	return connect.NewResponse(&arkv1.ValidateTransactionResponse{
		Valid:             valid,
		Timing:            timing,
		Results:           results,
		ExecutionOrderIds: orderIDs,
		HeadRevisionId:    headBeforeRead,
		OperationsDigest:  digest,
		GhostDraftId:      draftID,
	}), nil
}

var (
	ErrWatchdogRequired               = errors.New("WATCHDOG_REQUIRED: staged, ghost, partial-NIC, and multi-op mutating commits require BatchWatchdog runtime IP retention")
	ErrUnsettledDeletePending         = errors.New("RESOURCE_UNSETTLED_DELETE: target resource has an unsettled delete transaction")
	ErrUnsettledTransactionPending    = errors.New("RESOURCE_UNSETTLED_TX: target resource has an unsettled transaction")
	ErrPowerTargetNotInGit            = errors.New("POWER_TARGET_NOT_IN_GIT: target workload manifest does not exist in Git")
	ErrPowerManifestInvalid           = errors.New("POWER_MANIFEST_INVALID: target workload manifest is invalid or ownership mismatch")
	ErrClusterNetworkConflict         = errors.New("CLUSTER_NETWORK_CONFLICT: cluster-scoped VPC or Subnet conflicts with another tenant")
	ErrClusterNetworkOwnerConflict    = errors.New("OWNER_CONFLICT: cross-tenant cluster network conflict")
	ErrClusterNetworkReserved         = errors.New("RESERVED_NAME: built-in cluster network cannot be modified")
	ErrClusterVpcNotFound             = errors.New("VPC_NOT_FOUND: referenced VPC does not exist")
	ErrClusterSubnetNotFound          = errors.New("SUBNET_NOT_FOUND: referenced Subnet does not exist")
	ErrClusterSubnetParentVpcNotFound = errors.New("SUBNET_PARENT_VPC_NOT_FOUND: referenced Subnet parent VPC does not exist")
)

func clusterNetworkErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrClusterNetworkReserved):
		return "RESERVED_NAME"
	case errors.Is(err, ErrClusterVpcNotFound):
		return "VPC_NOT_FOUND"
	case errors.Is(err, ErrClusterSubnetNotFound):
		return "SUBNET_NOT_FOUND"
	case errors.Is(err, ErrClusterSubnetParentVpcNotFound):
		return "SUBNET_PARENT_VPC_NOT_FOUND"
	default:
		return "OWNER_CONFLICT"
	}
}

func isClusterNetworkInvalidArgErr(err error) bool {
	return errors.Is(err, ErrClusterNetworkReserved) ||
		errors.Is(err, ErrClusterVpcNotFound) ||
		errors.Is(err, ErrClusterSubnetNotFound) ||
		errors.Is(err, ErrClusterSubnetParentVpcNotFound)
}

func hasFailedValidationResult(results []*arkv1.OperationValidationResult, opID string) bool {
	for _, r := range results {
		if r != nil && !r.Passed && r.OperationId == opID {
			return true
		}
	}
	return false
}

func (s *services) findUnsettledTargetConflict(ops []*arkv1.TransactionOperation) (string, error) {
	if s.batchWatchdog == nil || s.engine == nil {
		return "", nil
	}
	unsettled, err := s.engine.ListUnsettledPendingBatches()
	if err != nil {
		return "", err
	}
	if len(unsettled) == 0 {
		return "", nil
	}
	var txConflictTarget string
	var txConflictErr error
	recordTxConflict := func(target string) {
		if txConflictErr == nil {
			txConflictTarget = target
			txConflictErr = fmt.Errorf("%w: %s", ErrUnsettledTransactionPending, target)
		}
	}
	for _, entry := range unsettled {
		activeRec, phase, active := s.batchWatchdog.ActiveBatch(entry.BatchID)
		if active && (phase == "Done" || phase == "Reverted") {
			continue
		}
		inRollback := active && (phase == "Restoring" || phase == "RollingBackRuntime" || phase == "RollbackConflict")
		var rec watchdog.PendingBatchRecord
		if active && len(activeRec.Members) > 0 {
			rec = activeRec
		} else if len(entry.Payload) == 0 || json.Unmarshal(entry.Payload, &rec) != nil {
			continue
		}
		for _, m := range rec.Members {
			mTenant := adapters.NormalizeTenant(m.TenantID)
			memberKey := fmt.Sprintf("%s|%s|%s", mTenant, m.Kind.String(), strings.TrimSpace(m.Name))
			if m.Superseded || s.engine.IsPendingBatchMemberSuperseded(entry.BatchID, memberKey) {
				continue
			}
			for _, op := range ops {
				if op == nil {
					continue
				}
				if adapters.NormalizeTenant(op.TenantId) != mTenant || m.Kind != op.Kind || !strings.EqualFold(m.Name, op.TargetName) {
					continue
				}
				switch op.Action {
				case arkv1.OperationAction_OPERATION_ACTION_CREATE:
					if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
						return op.TargetName, fmt.Errorf("%w: %s", ErrUnsettledDeletePending, op.TargetName)
					}
					recordTxConflict(op.TargetName)
				case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
					if inRollback {
						recordTxConflict(op.TargetName)
						continue
					}
					if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
						return op.TargetName, fmt.Errorf("%w: %s", ErrUnsettledDeletePending, op.TargetName)
					}
					if m.Action != arkv1.OperationAction_OPERATION_ACTION_UPDATE {
						recordTxConflict(op.TargetName)
					}
				case arkv1.OperationAction_OPERATION_ACTION_DELETE:
					if inRollback {
						recordTxConflict(op.TargetName)
						continue
					}
					if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
						return op.TargetName, fmt.Errorf("%w: %s", ErrUnsettledDeletePending, op.TargetName)
					}
				}
			}
		}
	}
	if txConflictErr != nil {
		return txConflictTarget, txConflictErr
	}
	return "", nil
}

func requiresBatchWatchdog(mode arkv1.TransactionMode, draftID string, ops []*arkv1.TransactionOperation) bool {
	if mode == arkv1.TransactionMode_TRANSACTION_MODE_STAGED || strings.TrimSpace(draftID) != "" || len(ops) > 1 {
		return true
	}
	for _, op := range ops {
		if op == nil {
			continue
		}
		if op.PartialNicRewire || strings.TrimSpace(op.SourceGhostDraftId) != "" {
			return true
		}
	}
	return false
}

func (s *services) CommitTransaction(ctx context.Context, req *connect.Request[arkv1.CommitTransactionRequest]) (*connect.Response[arkv1.CommitTransactionResponse], error) {
	draftID, err := resolveConsistentGhostDraftID(req.Msg.GhostDraftId, req.Msg.Operations)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	if s.batchWatchdog == nil && requiresBatchWatchdog(req.Msg.Mode, draftID, req.Msg.Operations) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, ErrWatchdogRequired)
	}
	id := auth.FromContext(ctx)
	reqTenant, _ := singleGhostOpsTenant(req.Msg.Operations, "")

	if draftID == "" {
		if s.ghostDrafts != nil {
			if _, needsGate := s.ghostDrafts.RequiresGhostGate(reqTenant, req.Msg.Operations); needsGate {
				if s.stagedObserver != nil {
					s.stagedObserver.OnRejectGhostWithoutID(id.Actor, req.Msg.Operations)
				}
				return nil, connect.NewError(connect.CodeFailedPrecondition, ErrGhostBypass)
			}
		}
	} else {
		if s.ghostDrafts == nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("ghost draft registry unavailable"))
		}
		if err := s.ghostDrafts.BeginCommit(draftID, id.Actor, req.Msg.Mode, req.Msg.GhostConfirmed, strings.TrimSpace(req.Msg.ExpectedHeadRevisionId), req.Msg.Operations); err != nil {
			return nil, connect.NewError(GhostConnectCode(err), err)
		}
		if s.stagedObserver != nil {
			s.stagedObserver.OnConfirmGhostBeginCommit(draftID)
		}
	}

	ghostCompleted := false
	defer func() {
		if draftID != "" && !ghostCompleted && s.ghostDrafts != nil {
			s.ghostDrafts.AbortCommit(draftID)
		}
	}()

	resp, committed, err := s.applyTransactionCore(ctx, req.Msg.Mode, req.Msg.Comment, req.Msg.Operations, req.Msg.ExpectedHeadRevisionId, draftID)
	if err != nil {
		return nil, err
	}
	if committed && draftID != "" && s.ghostDrafts != nil {
		s.ghostDrafts.CompleteCommit(draftID)
		ghostCompleted = true
	}
	return connect.NewResponse(resp), nil
}

func resolveConsistentGhostDraftID(explicitID string, ops []*arkv1.TransactionOperation) (string, error) {
	draftID := strings.TrimSpace(explicitID)
	var srcID string
	for _, op := range ops {
		if op == nil {
			continue
		}
		s := strings.TrimSpace(op.SourceGhostDraftId)
		if s == "" {
			continue
		}
		if srcID == "" {
			srcID = s
		} else if srcID != s {
			return "", errors.New("operations reference mismatched source_ghost_draft_id values")
		}
	}
	if draftID != "" && srcID != "" && draftID != srcID {
		return "", fmt.Errorf("request ghost_draft_id %q does not match operation source_ghost_draft_id %q", draftID, srcID)
	}
	return draftID, nil
}

func (s *services) applyTransaction(
	ctx context.Context,
	mode arkv1.TransactionMode,
	comment string,
	ops []*arkv1.TransactionOperation,
) (*arkv1.CommitTransactionResponse, error) {
	return s.applyTransactionWithHead(ctx, mode, comment, ops, "")
}

func (s *services) applyTransactionWithHead(
	ctx context.Context,
	mode arkv1.TransactionMode,
	comment string,
	ops []*arkv1.TransactionOperation,
	expectedHeadRev string,
) (*arkv1.CommitTransactionResponse, error) {
	resp, _, err := s.applyTransactionCore(ctx, mode, comment, ops, expectedHeadRev, "")
	return resp, err
}

func extractRuntimeSpecIPs(spec map[string]any) map[string]struct{} {
	ips := make(map[string]struct{})
	if len(spec) == 0 {
		return ips
	}
	addIP := func(raw any) {
		if s := strings.TrimSpace(strAnyVal(raw)); s != "" {
			ips[s] = struct{}{}
		}
	}
	addIP(spec["ip_address"])
	addIP(spec["floating_ip"])
	switch nics := spec["nics"].(type) {
	case []any:
		for _, item := range nics {
			if m, ok := item.(map[string]any); ok {
				addIP(m["ip_address"])
				addIP(m["floating_ip"])
			}
		}
	case []map[string]any:
		for _, m := range nics {
			addIP(m["ip_address"])
			addIP(m["floating_ip"])
		}
	}
	return ips
}

func strAnyVal(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func ipSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func (s *services) applyTransactionCore(
	ctx context.Context,
	mode arkv1.TransactionMode,
	comment string,
	ops []*arkv1.TransactionOperation,
	expectedHeadRev string,
	ghostDraftID string,
) (*arkv1.CommitTransactionResponse, bool, error) {
	return s.applyTransactionCoreWithCloudInit(ctx, mode, comment, ops, expectedHeadRev, ghostDraftID, nil)
}

func (s *services) applyTransactionCoreWithCloudInit(
	ctx context.Context,
	mode arkv1.TransactionMode,
	comment string,
	ops []*arkv1.TransactionOperation,
	expectedHeadRev string,
	ghostDraftID string,
	cloudInitByOpID map[string]*arkv1.CloudInitInput,
) (*arkv1.CommitTransactionResponse, bool, error) {
	if len(ops) == 0 {
		return nil, false, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("at least one operation is required"))
	}

	effectiveExpectedHead := strings.TrimSpace(expectedHeadRev)
	if s.engine != nil {
		curHead, err := s.engine.HeadRevision()
		if err != nil {
			return nil, false, connect.NewError(connect.CodeInternal, err)
		}
		if effectiveExpectedHead == "" {
			effectiveExpectedHead = curHead
		} else if curHead != effectiveExpectedHead {
			return nil, false, connect.NewError(connect.CodeAborted, fmt.Errorf("STALE_HEAD_REVISION: expected %s, got %s", effectiveExpectedHead, curHead))
		}
	}

	preparedOps, err := s.resolvePartialAndPreconditions(ops)
	if err != nil {
		return nil, false, err
	}
	orderedOps := validator.TopologicalSortOps(preparedOps)
	rawOrdered := validator.TopologicalSortOps(ops)

	affectedTenants := make(map[string]struct{})
	for _, op := range orderedOps {
		if op != nil {
			affectedTenants[adapters.NormalizeTenant(op.TenantId)] = struct{}{}
		}
	}

	batchID := newRuntimeBatchID("tx")
	if ghostDraftID == "" && s.stagedObserver != nil {
		if mode == arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE {
			s.stagedObserver.OnStartImmediateOp(batchID, orderedOps, effectiveExpectedHead)
		} else {
			s.stagedObserver.OnSubmitStagedCart(batchID, orderedOps, effectiveExpectedHead)
		}
	}

	if conflictTarget, uErr := s.findUnsettledTargetConflict(orderedOps); uErr != nil {
		if s.stagedObserver != nil && conflictTarget != "" {
			s.stagedObserver.OnAbortLockConflict(batchID, conflictTarget)
		}
		return nil, false, connect.NewError(connect.CodeFailedPrecondition, uErr)
	}

	newClaims, oldRetained := s.collectBatchIPClaims(orderedOps)
	batchRes, err := s.store.ReserveBatchIPs(newClaims, oldRetained)
	if err != nil {
		if s.stagedObserver != nil {
			target := orderedOps[0].TargetName
			s.stagedObserver.OnAbortLockConflict(batchID, target)
		}
		return nil, false, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("IP_CONFLICT: %w", err))
	}
	committed := false
	var cloneHandles []func(bool)
	var cloneReservations []images.CloneReservation
	var secretHandles []func(bool)
	var retainedSecretReleases []func()
	var preGitFiles map[string][]byte
	defer func() {
		if !committed {
			for _, fn := range cloneHandles {
				if fn != nil {
					fn(false)
				}
			}
			for _, fn := range secretHandles {
				if fn != nil {
					fn(false)
				}
			}
			for _, fn := range retainedSecretReleases {
				if fn != nil {
					fn()
				}
			}
			if len(secretHandles) > 0 {
				s.gcCloudInitForTenants(context.Background(), affectedTenants)
			}
			s.store.AbortBatchReservation(batchRes)
		}
	}()
	if s.stagedObserver != nil {
		for _, op := range orderedOps {
			s.stagedObserver.OnAcquireOpLock(batchID, op.TargetName, batchRes, orderedOps)
		}
	}

	var reservedImageSnaps map[int]reservedImageSnapshot
	orderedOps, cloneHandles, cloneReservations, reservedImageSnaps, err = s.enrichAndPrepareTransactionOps(orderedOps, rawOrdered, true)
	if err != nil {
		return nil, false, err
	}

	if s.engine != nil {
		var fErr error
		preGitFiles, fErr = s.engine.CurrentTreeFiles()
		if fErr != nil {
			return nil, false, connect.NewError(connect.CodeInternal, fErr)
		}
	}
	valid, timing, results, _ := s.validator.ValidateOperationsOrderedWithGit(ctx, orderedOps, preGitFiles, s.pathWasInGit)
	if !valid {
		for _, r := range results {
			if !r.Passed {
				code := connect.CodeInvalidArgument
				switch r.ErrorCode {
				case "IP_CONFLICT", "DUPLICATE_NAME", "VLAN_COLLISION":
					code = connect.CodeAlreadyExists
				case "OWNER_CONFLICT", "NAMESPACE_DRY_RUN_REJECTED":
					code = connect.CodePermissionDenied
				case "RESOURCE_STALE":
					code = connect.CodeAborted
				case "CLOUD_INIT_SECRET_NOT_FOUND", "CLOUD_INIT_SECRET_UNAPPROVED":
					code = connect.CodeFailedPrecondition
				}
				return nil, false, connect.NewError(code, fmt.Errorf("%s: %s", r.ErrorCode, r.ErrorMessage))
			}
		}
		return nil, false, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("transaction validation failed"))
	}
	approvedNS, nsFail := s.validator.ValidateTenantNamespaces(ctx, orderedOps, preGitFiles)
	if nsFail != nil {
		return nil, false, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("%s: %s", nsFail.ErrorCode, nsFail.ErrorMessage))
	}

	id := auth.FromContext(ctx)
	sourceIP := sourceIPFromContext(ctx)

	if len(cloudInitByOpID) > 0 {
		for _, op := range orderedOps {
			if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				continue
			}
			if cloudInitByOpID[op.OperationId] != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE {
				return nil, false, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("cloud_init_input is only supported for virtual machine workloads, got %s", adapters.KindDisplayName(op.Kind)))
			}
		}
	}

	if len(cloudInitByOpID) > 0 && s.cloudInitMgr != nil {
		ciTenantSet := make(map[string]struct{})
		for _, op := range orderedOps {
			if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				continue
			}
			if cloudInitByOpID[op.OperationId] != nil {
				t := adapters.NormalizeTenant(op.TenantId)
				if images.IsForbiddenCloudInitTenant(t) {
					return nil, false, imageConnectError(fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", images.ErrCloudInitSystemNamespaceForbidden, t))
				}
				ciTenantSet[t] = struct{}{}
			}
		}
		if len(ciTenantSet) > 0 {
			ciTenants := make([]string, 0, len(ciTenantSet))
			for t := range ciTenantSet {
				ciTenants = append(ciTenants, t)
			}
			sort.Strings(ciTenants)

			prereqRev, updatedFiles, _, pErr := s.commitMissingTenantPolicies(ctx, ciTenants, approvedNS, id.Actor, sourceIP, effectiveExpectedHead)
			if pErr != nil {
				if errors.Is(pErr, gitengine.ErrStaleHeadRevision) {
					return nil, false, connect.NewError(connect.CodeAborted, pErr)
				}
				return nil, false, connect.NewError(connect.CodeInternal, pErr)
			}
			if prereqRev != nil {
				effectiveExpectedHead = prereqRev.Id
				preGitFiles = updatedFiles
			}
			for _, t := range ciTenants {
				if wErr := s.cloudInitMgr.WaitTenantReady(ctx, t); wErr != nil {
					return nil, false, imageConnectError(wErr)
				}
			}
		}
	}

	ciRefByOpID := make(map[string]map[string]any)
	enrichedByOpID := make(map[string]map[string]any)
	for i, op := range orderedOps {
		if op == nil {
			continue
		}
		specMap := map[string]any{}
		if op.Spec != nil {
			specMap = op.Spec.AsMap()
		}
		if len(cloudInitByOpID) > 0 && op.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
			if ciIn := cloudInitByOpID[op.OperationId]; ciIn != nil && s.cloudInitMgr != nil {
				ciRef, relSec, ciErr := s.cloudInitMgr.PrepareSecret(ctx, adapters.NormalizeTenant(op.TenantId), op.TargetName, ciIn, false)
				if ciErr != nil {
					return nil, false, imageConnectError(ciErr)
				}
				secretHandles = append(secretHandles, relSec)
				ciMap := cloudInitRefToMap(ciRef)
				specMap["cloud_init"] = ciMap
				ciRefByOpID[op.OperationId] = ciMap
				if st, sErr := structpb.NewStruct(specMap); sErr == nil {
					orderedOps[i].Spec = st
				}
			}
		}
		enrichedByOpID[op.OperationId] = specMap
	}

	var primaryTenant string
	for _, op := range orderedOps {
		if op != nil {
			primaryTenant = adapters.NormalizeTenant(op.TenantId)
			break
		}
	}
	title := strings.TrimSpace(comment)
	if title == "" {
		title = fmt.Sprintf("Commit %d operation(s)", len(orderedOps))
	}
	origin := "UserStaged"
	if ghostDraftID != "" {
		origin = "JevGhost"
	} else if mode == arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE {
		origin = "UserImmediate"
	}

	rawByOpID := make(map[string]*arkv1.TransactionOperation, len(rawOrdered))
	for _, rop := range rawOrdered {
		if rop != nil {
			rawByOpID[rop.OperationId] = rop
		}
	}

	var mergedOps []*arkv1.TransactionOperation
	var pendingRec watchdog.PendingBatchRecord
	var committedPaths []string
	reconcileStart := time.Now()

	var leaseUnsettledErr error
	onLeaseAcquired := func() {
		if s.stagedObserver != nil {
			s.stagedObserver.OnAcquireGitLease(batchID)
		}
		_, leaseUnsettledErr = s.findUnsettledTargetConflict(orderedOps)
	}

	ev, rev, preHead, err := s.engine.CommitWithLeaseCheck(
		ctx,
		id.Actor,
		sourceIP,
		primaryTenant,
		effectiveExpectedHead,
		title,
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		"",
		timing,
		onLeaseAcquired,
		func(curHead string, currentFiles map[string][]byte, lastCommitForPath func(string) string) (*gitengine.LeaseCommitResult, error) {
			if leaseUnsettledErr != nil {
				return nil, leaseUnsettledErr
			}
			var bundleOps []gitengine.BundleOp
			var actions []*arkv1.ActionItem
			var members []watchdog.BatchMember
			mergedOps = make([]*arkv1.TransactionOperation, 0, len(orderedOps))
			committedPaths = make([]string, 0, len(orderedOps))
			emittedNS := make(map[string]bool)
			queuedDeletes := make(map[string]bool)
			batchNetOwners := make(map[string]string)
			batchSubnetVpcs := make(map[string]string)
			leasePathWasInGit := func(p string) bool {
				return lastCommitForPath != nil && lastCommitForPath(p) != ""
			}

			for opIdx, op := range orderedOps {
				if op == nil {
					continue
				}
				opCopy := proto.Clone(op).(*arkv1.TransactionOperation)
				tenant := adapters.NormalizeTenant(opCopy.TenantId)
				manifestPath, pErr := adapters.ManifestPath(tenant, opCopy.Kind, opCopy.TargetName)
				if pErr != nil {
					return nil, pErr
				}

				if expRev := strings.TrimSpace(opCopy.ExpectedResourceRevisionId); expRev != "" {
					if pathRev := lastCommitForPath(manifestPath); pathRev != "" && pathRev != expRev {
						return nil, fmt.Errorf("%w: %s (expected %s, current %s)", gitengine.ErrResourceRevisionConflict, opCopy.TargetName, expRev, pathRev)
					}
					if opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE || opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
						if existing, ok := s.store.GetWorkload(tenant, opCopy.TargetName); ok && existing.GetRevision().GetId() != "" && existing.GetRevision().GetId() != expRev {
							return nil, fmt.Errorf("%w: %s (expected %s, current %s)", gitengine.ErrResourceRevisionConflict, opCopy.TargetName, expRev, existing.GetRevision().GetId())
						}
					}
				}

				var priorYAML []byte
				if rawCur, ok := currentFiles[manifestPath]; ok {
					priorYAML = append([]byte(nil), rawCur...)
				}
				if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE && len(priorYAML) > 0 && !queuedDeletes[manifestPath] {
					return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("DUPLICATE_NAME: %s already exists in %s", opCopy.TargetName, tenant))
				}
				var priorIPs []string
				if len(priorYAML) > 0 {
					priorIPs = extractManifestIPs(priorYAML)
				}
				ownerID := opCopy.TargetName
				if opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE || opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
					if existing, ok := s.store.GetWorkload(tenant, opCopy.TargetName); ok {
						ownerID = existing.Id
						if len(priorIPs) == 0 && existing.Spec != nil {
							for _, nic := range existing.Spec.Nics {
								if nic.IpAddress != "" {
									priorIPs = append(priorIPs, nic.IpAddress)
								}
								if nic.FloatingIp != "" {
									priorIPs = append(priorIPs, nic.FloatingIp)
								}
							}
						}
					}
				}

				specMap := map[string]any{}
				rawSpec := map[string]any{}
				if rop := rawOpForEnrichment(rawByOpID, rawOrdered, opIdx, opCopy); rop != nil && rop.Spec != nil {
					rawSpec = rop.Spec.AsMap()
					if opCopy.PartialNicRewire || opCopy.PatchUpdate {
						specMap = rop.Spec.AsMap()
					} else if opCopy.Spec != nil {
						specMap = opCopy.Spec.AsMap()
					}
				} else if opCopy.Spec != nil {
					specMap = opCopy.Spec.AsMap()
				}

				var priorSpec map[string]any
				if len(priorYAML) > 0 {
					if priorDoc, parseErr := adapters.ParseManifest(priorYAML); parseErr == nil && priorDoc.Spec != nil {
						priorSpec = priorDoc.Spec
					}
				}
				if priorSpec == nil {
					priorSpec, _ = jevbridge.CurrentResourceSpecAndRevision(s.store, tenant, opCopy.Kind, opCopy.TargetName)
				}

				if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && (opCopy.PartialNicRewire || opCopy.PatchUpdate) && priorSpec != nil {
					specMap = mergePatchSpecWithPowerOverride(priorSpec, specMap, opCopy.PartialNicRewire)
					if st, sErr := structpb.NewStruct(specMap); sErr == nil {
						opCopy.Spec = st
					}
				}
				if ciMap, hasCI := ciRefByOpID[opCopy.OperationId]; hasCI && ciMap != nil {
					specMap["cloud_init"] = ciMap
					if st, sErr := structpb.NewStruct(specMap); sErr == nil {
						opCopy.Spec = st
					}
				} else if opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && opCopy.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
					if rawCIMap, ok := specMap["cloud_init"].(map[string]any); ok {
						if reqSec := strings.TrimSpace(strFromMap(rawCIMap, "secret_name")); reqSec != "" {
							if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
								return nil, fmt.Errorf("%w: caller-supplied cloud_init.secret_name is forbidden on create", images.ErrCloudInitSecretUnapproved)
							}
							priorSec := adapters.ExtractVMCloudInitSecretName(priorYAML)
							if priorSec == "" || priorSec != reqSec {
								return nil, fmt.Errorf("%w: cloud_init.secret_name %q does not match prior manifest", images.ErrCloudInitSecretUnapproved, reqSec)
							}
							if s.cloudInitMgr != nil {
								relSec, sErr := s.cloudInitMgr.VerifyAndReserveExistingSecret(ctx, tenant, opCopy.TargetName, reqSec)
								if sErr != nil {
									return nil, sErr
								}
								retainedSecretReleases = append(retainedSecretReleases, relSec)
							}
						}
					}
				}
				if opCopy.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE && opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && len(specMap) > 0 {
					snap, hasSnap := reservedImageSnaps[opIdx]
					imgID := strings.TrimSpace(strFromMap(specMap, "image_id"))
					if hasSnap && imgID != snap.ImageID {
						return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: merged image_id %q does not match reserved %q", images.ErrImageNotReady, imgID, snap.ImageID))
					}
					if imgID != "" {
						if s.imageReg != nil {
							if !hasSnap {
								res, rel, rErr := s.imageReg.ReserveClone(imgID, tenant, opCopy.TargetName)
								if rErr != nil {
									return nil, imageConnectError(rErr)
								}
								cloneHandles = append(cloneHandles, rel)
								cloneReservations = append(cloneReservations, res)
							}
							img, ok := s.imageReg.GetImage(imgID)
							if !ok || img == nil {
								return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%w: catalog image %s unavailable", images.ErrImageNotReady, imgID))
							}
							if vErr := verifyCatalogImageForCommit(imgID, img, snap, hasSnap, priorSpec); vErr != nil {
								return nil, vErr
							}
							leaseDefaultPoolFn := func() string {
								if s.storageAdmin != nil {
									if def := storageadmin.DefaultPoolFromFiles(currentFiles, s.store); def != "" {
										return def
									}
								}
								return defaultStoragePoolFromStore(s.store)
							}
							if eErr := enrichVMImageSpec(specMap, rawSpec, img, leaseDefaultPoolFn); eErr != nil {
								return nil, eErr
							}
						} else if enriched, hasEnriched := enrichedByOpID[opCopy.OperationId]; hasEnriched {
							for _, k := range []string{"image_format", "image_source_type", "image_min_disk_gib"} {
								if v, ok := enriched[k]; ok {
									specMap[k] = v
								}
							}
							srcType := strFromMap(enriched, "image_source_type")
							imgFmt := strFromMap(enriched, "image_format")
							isOCI := srcType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI.String() || imgFmt == arkv1.ImageFormat_IMAGE_FORMAT_OCI.String()
							if isOCI {
								if ref := strings.TrimSpace(strFromMap(enriched, "image_ref")); ref != "" {
									specMap["image_ref"] = ref
								}
							} else {
								delete(specMap, "image_ref")
							}
						}
						if st, sErr := structpb.NewStruct(specMap); sErr == nil {
							opCopy.Spec = st
						}
					}
				}
				if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE &&
					opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE &&
					!hasExplicitPowerState(rawSpec) && priorSpec != nil {
					if priorRS := strings.TrimSpace(strFromMap(priorSpec, "run_strategy")); priorRS != "" {
						specMap["run_strategy"] = priorRS
						if st, sErr := structpb.NewStruct(specMap); sErr == nil {
							opCopy.Spec = st
						}
					}
				}

				if netErr := s.validateOpClusterNetworks(opCopy, specMap, currentFiles, queuedDeletes, batchNetOwners, batchSubnetVpcs, leasePathWasInGit); netErr != nil {
					return nil, netErr
				}
				if s.storageAdmin != nil {
					if poolErr := validateOpStoragePoolsAgainstGitFiles(opCopy, specMap, currentFiles); poolErr != nil {
						return nil, poolErr
					}
				}

				if s.batchWatchdog == nil && opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
					priorIPSet := extractRuntimeSpecIPs(priorSpec)
					if len(priorIPSet) == 0 && (opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE || opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD) {
						if existing, ok := s.store.GetWorkloadRaw(tenant, opCopy.TargetName); ok && existing.GetSpec() != nil {
							for _, nic := range existing.GetSpec().GetNics() {
								if ip := strings.TrimSpace(nic.GetIpAddress()); ip != "" {
									priorIPSet[ip] = struct{}{}
								}
								if fip := strings.TrimSpace(nic.GetFloatingIp()); fip != "" {
									priorIPSet[fip] = struct{}{}
								}
							}
						}
					}
					mergedIPSet := extractRuntimeSpecIPs(specMap)
					if !ipSetsEqual(priorIPSet, mergedIPSet) {
						return nil, ErrWatchdogRequired
					}
				}

				var newIPs []string
				if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
					dir, dErr := adapters.ResourceDirectory(tenant, opCopy.Kind, opCopy.TargetName)
					if dErr != nil {
						return nil, dErr
					}
					bundleOps = append(bundleOps, gitengine.BundleOp{DeleteDir: dir})
					committedPaths = append(committedPaths, dir)
				} else {
					y, bErr := adapters.BuildManifest(opCopy.Kind, tenant, opCopy.TargetName, specMap)
					if bErr != nil {
						return nil, bErr
					}
					bundleOps = append(bundleOps, gitengine.BundleOp{Path: manifestPath, Content: y})
					committedPaths = append(committedPaths, manifestPath)
					if adapters.IsNamespacedResourceKind(opCopy.Kind) {
						if nsErr := maybePrependNamespaceOp(tenant, currentFiles, approvedNS, s.store, emittedNS, &bundleOps, &committedPaths); nsErr != nil {
							return nil, nsErr
						}
					}
					newIPs = extractSpecIPs(specMap)
				}

				item := buildActionItem(opCopy, specMap)
				if mode == arkv1.TransactionMode_TRANSACTION_MODE_STAGED && len(orderedOps) > 1 {
					item.ActionType = arkv1.ActionType_ACTION_TYPE_STAGED_BATCH_COMMIT
				}
				actions = append(actions, item)
				mergedOps = append(mergedOps, opCopy)

				if opCopy.Kind == arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP && len(priorIPs) == 0 {
					if fip := strFromMap(specMap, "floating_ip"); fip != "" {
						if opCopy.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
							priorIPs = []string{fip}
							ownerID = strFromMap(specMap, "workload_id")
						} else {
							newIPs = []string{fip}
							ownerID = strFromMap(specMap, "workload_id")
						}
					}
				}

				members = append(members, watchdog.BatchMember{
					OperationID: opCopy.OperationId,
					TenantID:    tenant,
					Kind:        opCopy.Kind,
					Name:        opCopy.TargetName,
					OwnerID:     ownerID,
					Action:      opCopy.Action,
					IP:          firstStringOrEmpty(newIPs),
					IPs:         newIPs,
					PriorIP:     firstStringOrEmpty(priorIPs),
					PriorIPs:    priorIPs,
					PriorYAML:   priorYAML,
					Actor:       id.Actor,
					SourceIP:    sourceIP,
					Spec:        specMap,
				})
			}

			pendingRec = watchdog.PendingBatchRecord{
				BatchID:       batchID,
				Origin:        origin,
				Mode:          mode.String(),
				TenantID:      primaryTenant,
				Actor:         id.Actor,
				SourceIP:      sourceIP,
				PreBatchRevID: curHead,
				Members:       members,
			}
			rawPending, mErr := json.Marshal(pendingRec)
			if mErr != nil {
				return nil, mErr
			}
			return &gitengine.LeaseCommitResult{
				Ops:            bundleOps,
				Actions:        actions,
				PendingBatchID: batchID,
				PendingBatch:   rawPending,
				OnCommitted: func(_ string, committedFiles map[string][]byte) {
					if s.imageReg != nil {
						s.imageReg.SyncGitReferencesAndRelease(committedFiles, cloneReservations)
					} else {
						for _, fn := range cloneHandles {
							if fn != nil {
								fn(true)
							}
						}
					}
					cloneHandles = nil
					for _, fn := range secretHandles {
						if fn != nil {
							fn(true)
						}
					}
					secretHandles = nil
					for _, fn := range retainedSecretReleases {
						if fn != nil {
							fn()
						}
					}
					retainedSecretReleases = nil
				},
			}, nil
		},
	)
	if err != nil {
		s.store.AbortBatchReservation(batchRes)
		var connectErr *connect.Error
		if errors.As(err, &connectErr) {
			return nil, false, connectErr
		}
		if errors.Is(err, ErrImageRefConflict) {
			return nil, false, connect.NewError(connect.CodeInvalidArgument, err)
		}
		if errors.Is(err, images.ErrImageNotReady) ||
			errors.Is(err, images.ErrCloudInitSecretNotFound) ||
			errors.Is(err, images.ErrCloudInitSecretUnapproved) ||
			errors.Is(err, images.ErrCloudInitSystemNamespaceForbidden) ||
			errors.Is(err, images.ErrCloudInitTenantNotReady) {
			return nil, false, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		if errors.Is(err, ErrWatchdogRequired) || errors.Is(err, ErrUnsettledDeletePending) || errors.Is(err, ErrUnsettledTransactionPending) {
			return nil, false, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		if errors.Is(err, ErrClusterNetworkOwnerConflict) {
			return nil, false, connect.NewError(connect.CodePermissionDenied, err)
		}
		if isClusterNetworkInvalidArgErr(err) {
			return nil, false, connect.NewError(connect.CodeInvalidArgument, err)
		}
		if errors.Is(err, ErrClusterNetworkConflict) {
			return nil, false, connect.NewError(connect.CodeAlreadyExists, err)
		}
		if errors.Is(err, gitengine.ErrStaleHeadRevision) || errors.Is(err, gitengine.ErrResourceRevisionConflict) {
			if s.stagedObserver != nil {
				s.stagedObserver.OnStaleHead(batchID)
			}
			return nil, false, connect.NewError(connect.CodeAborted, err)
		}
		if s.stagedObserver != nil {
			s.stagedObserver.OnAbortGitCommitFailure(batchID)
		}
		return nil, false, connect.NewError(connect.CodeInternal, err)
	}

	timing.ReconcileMs = uint32(time.Since(reconcileStart).Milliseconds())
	if timing.ReconcileMs == 0 {
		timing.ReconcileMs = 1
	}

	pendingRec.PreBatchRevID = preHead
	pendingRec.CommitRevID = rev.Id

	if s.batchWatchdog != nil {
		s.store.MarkBatchReservationCommitted(batchRes)
	} else {
		s.store.CommitBatchReservation(batchRes)
	}
	for _, op := range mergedOps {
		s.applyOpToStore(op, rev)
	}
	s.gcCloudInitForTenants(ctx, affectedTenants)
	committed = true

	if s.stagedObserver != nil {
		s.stagedObserver.OnCommitBatchUnderLease(batchID, rev.Id, mergedOps)
	}
	if s.simulateCrashBeforeWatchdog != nil && s.simulateCrashBeforeWatchdog.Load() {
		if s.stagedObserver != nil {
			s.stagedObserver.OnPostCommitCrashBeforeWatchdog(batchID)
		}
	} else if s.batchWatchdog != nil {
		_ = s.batchWatchdog.RegisterCommittedBatch(pendingRec, batchRes)
	}

	s.publishTopologyForExtraOps(mergedOps)
	s.store.RecordActivity(ev)
	s.notifyPostCommit(ctx, rev.Id, primaryTenant, committedPaths)

	return &arkv1.CommitTransactionResponse{
		Receipt: &arkv1.MutationReceipt{
			Revision:   rev,
			Timing:     timing,
			ActivityId: ev.Id,
		},
		Activity: ev,
	}, true, nil
}

func (s *services) collectBatchIPClaims(ops []*arkv1.TransactionOperation) ([]cache.IPClaim, []cache.IPClaim) {
	var newClaims []cache.IPClaim
	var oldRetained []cache.IPClaim
	for _, op := range ops {
		if op == nil {
			continue
		}
		tenant := adapters.NormalizeTenant(op.TenantId)
		spec := map[string]any{}
		if op.Spec != nil {
			spec = op.Spec.AsMap()
		}
		switch op.Kind {
		case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
			ownerID := op.TargetName
			if existing, ok := s.store.GetWorkload(tenant, op.TargetName); ok {
				ownerID = existing.Id
				if existing.Spec != nil {
					for _, nic := range existing.Spec.Nics {
						if nic.IpAddress != "" {
							oldRetained = append(oldRetained, cache.IPClaim{IP: nic.IpAddress, OwnerID: ownerID})
						}
						if nic.FloatingIp != "" {
							oldRetained = append(oldRetained, cache.IPClaim{IP: nic.FloatingIp, OwnerID: ownerID})
						}
					}
				}
			}
			if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				continue
			}
			if rawNics, ok := spec["nics"].([]any); ok {
				for _, item := range rawNics {
					if m, ok := item.(map[string]any); ok {
						if ip := strFromMap(m, "ip_address"); ip != "" {
							newClaims = append(newClaims, cache.IPClaim{IP: ip, OwnerID: ownerID})
						}
						if fip := strFromMap(m, "floating_ip"); fip != "" {
							newClaims = append(newClaims, cache.IPClaim{IP: fip, OwnerID: ownerID})
						}
					}
				}
			}
		case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
			wid := strFromMap(spec, "workload_id")
			fip := strFromMap(spec, "floating_ip")
			if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				if fip != "" && wid != "" {
					oldRetained = append(oldRetained, cache.IPClaim{IP: fip, OwnerID: wid})
				}
				continue
			}
			if fip != "" && wid != "" {
				newClaims = append(newClaims, cache.IPClaim{IP: fip, OwnerID: wid})
			}
		}
	}
	return newClaims, oldRetained
}

func (s *services) publishTopologyForExtraOps(ops []*arkv1.TransactionOperation) {
	for _, op := range ops {
		if op == nil {
			continue
		}
		if op.Kind != arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP {
			continue
		}
		tenant := adapters.NormalizeTenant(op.TenantId)
		spec := map[string]any{}
		if op.Spec != nil {
			spec = op.Spec.AsMap()
		}
		vpcID := strFromMap(spec, "vpc_id")
		if vpcID == "" {
			if wid := strFromMap(spec, "workload_id"); wid != "" {
				if w, ok := s.store.GetWorkload(tenant, wid); ok && w.Relations != nil {
					vpcID = w.Relations.VpcId
				}
			}
		}
		if vpcID == "" {
			if sid := strFromMap(spec, "subnet_id"); sid != "" {
				if sub, ok := s.store.GetSubnet(tenant, sid); ok {
					vpcID = sub.VpcId
				}
			}
		}
		s.store.PublishTopology(tenant, vpcID)
	}
}

func (s *services) applyOpToStore(op *arkv1.TransactionOperation, rev *arkv1.RevisionRef) {
	tenant := adapters.NormalizeTenant(op.TenantId)
	spec := map[string]any{}
	if op.Spec != nil {
		spec = op.Spec.AsMap()
	}

	switch op.Kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		existing, ok := s.store.GetWorkload(tenant, op.TargetName)
		if ok && existing != nil && s.engine != nil && rev != nil && strings.TrimSpace(rev.Id) != "" {
			existingRev := strings.TrimSpace(existing.GetRevision().GetId())
			targetRev := strings.TrimSpace(rev.Id)
			if existingRev != "" && existingRev != targetRev {
				if newer, err := s.engine.RevisionContainsCommit(existingRev, targetRev, nil); err == nil && newer {
					return
				}
			}
		}
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			existingID := ""
			if ok && existing != nil {
				existingID = existing.Id
			}
			s.store.MarkWorkloadDeleting(tenant, op.TargetName, existingID)
			return
		}
		if s.engine != nil && rev != nil && strings.TrimSpace(rev.Id) != "" {
			targetRev := strings.TrimSpace(rev.Id)
			if curHead, hErr := s.engine.HeadRevision(); hErr == nil && curHead != "" && curHead != targetRev {
				if newer, cErr := s.engine.RevisionContainsCommit(curHead, targetRev, nil); cErr == nil && newer {
					if manifestPath, pErr := adapters.ManifestPath(tenant, op.Kind, op.TargetName); pErr == nil {
						if files, fErr := s.engine.CurrentTreeFiles(); fErr == nil {
							if _, exists := files[manifestPath]; !exists {
								return
							}
						}
					}
				}
			}
		}
		kind := arkv1.WorkloadKind_WORKLOAD_KIND_VM
		if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
			kind = arkv1.WorkloadKind_WORKLOAD_KIND_POD
		}
		w := buildWorkloadFromSpec(tenant, op.TargetName, kind, spec, rev)
		if w.Relations != nil && w.Relations.SubnetId != "" && strFromMap(spec, "vpc_id") == "" {
			if sub, ok := s.store.GetSubnet(tenant, w.Relations.SubnetId); ok && sub.VpcId != "" {
				w.Relations.VpcId = sub.VpcId
			}
		}
		if existing, ok := s.store.GetWorkload(tenant, op.TargetName); ok {
			w.Id = existing.Id
			w.CreatedAt = existing.CreatedAt
		}
		if w.Spec != nil {
			for _, nic := range w.Spec.Nics {
				_ = s.store.ReserveIP(nic.IpAddress, w.Id)
				if nic.FloatingIp != "" {
					_ = s.store.ReserveIP(nic.FloatingIp, w.Id)
				}
			}
		}
		s.store.UpsertWorkload(w)

	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			if existing, ok := s.store.GetVpc(tenant, op.TargetName); ok {
				s.store.DeleteVpc(existing.Id)
			}
			return
		}
		s.store.UpsertVpcWithManaged(&arkv1.Vpc{
			Id:         op.TargetName,
			TenantId:   tenant,
			Name:       op.TargetName,
			CidrBlock:  strFromMap(spec, "cidr_block"),
			RouterName: strFromMap(spec, "router_name"),
			Vni:        uint32(intFromMap(spec, "vni")),
			Mtu:        uint32(intFromMap(spec, "mtu")),
			Synced:     true,
		}, true)

	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			if existing, ok := s.store.GetSubnet(tenant, op.TargetName); ok {
				s.store.DeleteSubnet(existing.Id)
			}
			return
		}
		nat, _ := spec["nat_outgoing"].(bool)
		vpcID := strFromMap(spec, "vpc_id")
		s.store.UpsertSubnetWithManaged(&arkv1.Subnet{
			Id:          op.TargetName,
			TenantId:    tenant,
			VpcId:       vpcID,
			Name:        op.TargetName,
			CidrBlock:   strFromMap(spec, "cidr_block"),
			GatewayIp:   strFromMap(spec, "gateway_ip"),
			VlanId:      uint32(intFromMap(spec, "vlan_id")),
			Mtu:         uint32(intFromMap(spec, "mtu")),
			NatOutgoing: nat,
			TotalIps:    253,
			Synced:      true,
			Relations:   &arkv1.ResourceRelations{VpcId: vpcID, SubnetId: op.TargetName},
		}, true)

	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		wid := strFromMap(spec, "workload_id")
		nicName := strFromMap(spec, "nic_name")
		fip := strFromMap(spec, "floating_ip")
		if fip == "" {
			fip = op.TargetName
		}
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			s.store.ReleaseIP(fip, wid)
			if w, ok := s.store.GetWorkload(tenant, wid); ok && w.Spec != nil {
				for _, nic := range w.Spec.Nics {
					if nicName == "" || nic.NicName == nicName {
						nic.FloatingIp = ""
					}
				}
				s.store.UpsertWorkload(w)
			}
			return
		}
		_ = s.store.ReserveIP(fip, wid)
		if w, ok := s.store.GetWorkload(tenant, wid); ok && w.Spec != nil {
			for _, nic := range w.Spec.Nics {
				if nicName == "" || nic.NicName == nicName {
					nic.FloatingIp = fip
				}
			}
			s.store.UpsertWorkload(w)
		}

	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			if existing, ok := s.store.GetVolume(tenant, op.TargetName); ok {
				s.store.DeleteVolume(existing.Id)
			}
			return
		}
		accessMode := arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO
		if strings.EqualFold(strFromMap(spec, "access_mode"), "RWX") {
			accessMode = arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX
		}
		s.store.UpsertVolume(&arkv1.Volume{
			Id:                op.TargetName,
			TenantId:          tenant,
			Name:              op.TargetName,
			PoolName:          strFromMap(spec, "pool_name"),
			SizeGib:           uint64(intFromMap(spec, "size_gib")),
			AccessMode:        accessMode,
			Status:            arkv1.VolumeStatus_VOLUME_STATUS_BOUND,
			ImportProgressPct: 100,
			CreatedAt:         timestamppb.Now(),
			Relations:         &arkv1.ResourceRelations{NodeId: "", VolumeIds: []string{op.TargetName}},
		})
	}
}

func mergePatchSpecWithPowerOverride(base, patch map[string]any, partialNicRewire bool) map[string]any {
	baseCopy := make(map[string]any, len(base))
	for k, v := range base {
		baseCopy[k] = v
	}
	if patch != nil {
		patchHasStrategy := strings.TrimSpace(strFromMap(patch, "run_strategy")) != "" || strings.TrimSpace(strFromMap(patch, "runStrategy")) != ""
		_, patchHasRunning := patch["running"]
		if patchHasRunning && patch["running"] != nil && !patchHasStrategy {
			delete(baseCopy, "run_strategy")
			delete(baseCopy, "runStrategy")
		}
		if patchHasStrategy && !patchHasRunning {
			delete(baseCopy, "running")
		}
	}
	return jevbridge.MergeSpecPatch(baseCopy, patch, partialNicRewire)
}

func hasExplicitPowerState(spec map[string]any) bool {
	if len(spec) == 0 {
		return false
	}
	if strings.TrimSpace(strFromMap(spec, "run_strategy")) != "" || strings.TrimSpace(strFromMap(spec, "runStrategy")) != "" {
		return true
	}
	rawRunning, hasRunning := spec["running"]
	return hasRunning && rawRunning != nil
}

func lookupClusterNetworkInFiles(
	currentFiles map[string][]byte,
	queuedDeletes map[string]bool,
	kind arkv1.ResourceKind,
	tenant, targetName string,
) (string, bool, *adapters.ManifestDocument, bool) {
	kdir, err := adapters.KindDir(kind)
	if err != nil {
		return "", false, nil, false
	}
	trimmedTarget := strings.TrimSpace(targetName)
	if trimmedTarget == "" {
		return "", false, nil, false
	}
	segment := "/" + kdir + "/"
	paths := make([]string, 0, len(currentFiles))
	for p := range currentFiles {
		if queuedDeletes[p] || !strings.HasPrefix(p, "tenants/") || !strings.HasSuffix(p, "/manifest.yaml") || !strings.Contains(p, segment) {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	normTenant := adapters.NormalizeTenant(tenant)
	var ownedDoc *adapters.ManifestDocument
	var ownedFound bool
	for _, p := range paths {
		trimmed := strings.TrimPrefix(p, "tenants/")
		parts := strings.Split(trimmed, "/")
		if len(parts) != 4 || parts[1] != kdir || parts[3] != "manifest.yaml" {
			continue
		}
		dirTenant := parts[0]
		dirName := parts[2]
		doc, parseErr := adapters.ParseManifest(currentFiles[p])
		matchesName := dirName == trimmedTarget
		if !matchesName && parseErr == nil && doc != nil && strings.TrimSpace(doc.Metadata.Name) == trimmedTarget {
			matchesName = true
		}
		if !matchesName {
			continue
		}
		if adapters.NormalizeTenant(dirTenant) != normTenant {
			return dirTenant, true, nil, false
		}
		if parseErr == nil && doc != nil && doc.EffectiveTenant() != normTenant {
			return doc.EffectiveTenant(), true, nil, false
		}
		validOwned := false
		if parseErr == nil && doc != nil && strings.TrimSpace(doc.Metadata.Name) == dirName {
			if _, ownErr := doc.ResolveOwnedTenantForKind(dirTenant, kind); ownErr == nil {
				validOwned = true
			}
		}
		if validOwned && !ownedFound {
			ownedDoc = doc
			ownedFound = true
		}
	}
	return "", false, ownedDoc, ownedFound
}

func (s *services) pathWasInGit(filePath string) bool {
	if s.engine == nil || strings.TrimSpace(filePath) == "" {
		return false
	}
	rev, err := s.engine.LastCommitForPath(filePath)
	return err == nil && rev != ""
}

func isStaleDeletedGitNetwork(
	kind arkv1.ResourceKind,
	obsTenant, refName, existingID, existingName string,
	currentFiles map[string][]byte,
	queuedDeletes map[string]bool,
	pathWasInGit func(string) bool,
	store *cache.Store,
) bool {
	seen := make(map[string]bool, 3)
	for _, cand := range []string{refName, existingName, existingID} {
		trimmed := strings.TrimSpace(cand)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		obsPath, err := adapters.ManifestPath(obsTenant, kind, trimmed)
		if err != nil {
			continue
		}
		if queuedDeletes != nil && queuedDeletes[obsPath] {
			return true
		}
		if currentFiles != nil {
			if _, existsInGit := currentFiles[obsPath]; existsInGit {
				return true
			}
			if pathWasInGit != nil && pathWasInGit(obsPath) {
				return true
			}
		}
	}
	if currentFiles != nil && store != nil {
		if kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && store.IsArkManagedVpc(existingID) {
			return true
		}
		if kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && store.IsArkManagedSubnet(existingID) {
			return true
		}
	}
	return false
}

func checkClusterNetworkConflictInFiles(
	currentFiles map[string][]byte,
	queuedDeletes map[string]bool,
	kind arkv1.ResourceKind,
	tenant, targetName string,
) (string, bool) {
	ownerTenant, conflict, _, _ := lookupClusterNetworkInFiles(currentFiles, queuedDeletes, kind, tenant, targetName)
	return ownerTenant, conflict
}

func extractSpecNetworkRefs(kind arkv1.ResourceKind, spec map[string]any) ([]string, []string) {
	if len(spec) == 0 {
		return nil, nil
	}
	var vpcs []string
	var subs []string
	addUnique := func(dst *[]string, val string) {
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return
		}
		for _, existing := range *dst {
			if existing == trimmed {
				return
			}
		}
		*dst = append(*dst, trimmed)
	}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		addUnique(&vpcs, strFromMap(spec, "vpc_id"))
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		addUnique(&vpcs, strFromMap(spec, "vpc_id"))
		addUnique(&subs, strFromMap(spec, "subnet_id"))
		switch rawNics := spec["nics"].(type) {
		case []any:
			for _, item := range rawNics {
				if m, ok := item.(map[string]any); ok {
					addUnique(&subs, strFromMap(m, "subnet_id"))
				}
			}
		case []map[string]any:
			for _, m := range rawNics {
				addUnique(&subs, strFromMap(m, "subnet_id"))
			}
		}
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		addUnique(&vpcs, strFromMap(spec, "vpc_id"))
		addUnique(&subs, strFromMap(spec, "subnet_id"))
	}
	return vpcs, subs
}

func (s *services) validateNetworkRefUnderLease(
	kind arkv1.ResourceKind,
	netName string,
	tenant string,
	currentFiles map[string][]byte,
	queuedDeletes map[string]bool,
	batchNetOwners map[string]string,
	batchSubnetVpcs map[string]string,
	pathWasInGit func(string) bool,
) error {
	trimmed := strings.TrimSpace(netName)
	if trimmed == "" {
		return nil
	}
	if kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && adapters.IsSharedVpcName(trimmed) {
		return nil
	}
	if kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && adapters.IsSharedSubnetName(trimmed) {
		return nil
	}
	normTenant := adapters.NormalizeTenant(tenant)
	kdir, _ := adapters.KindDir(kind)
	if kind == arkv1.ResourceKind_RESOURCE_KIND_VPC {
		if batchNetOwners != nil {
			if owner, taken := batchNetOwners[kdir+"/"+trimmed]; taken {
				if owner != normTenant {
					return fmt.Errorf("%w: vpc %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, owner)
				}
				return nil
			}
		}
		if ownerTenant, conflict, _, ownedFound := lookupClusterNetworkInFiles(currentFiles, queuedDeletes, kind, normTenant, trimmed); conflict {
			return fmt.Errorf("%w: vpc %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, ownerTenant)
		} else if ownedFound {
			return nil
		}
		if s.store != nil {
			if existing, ok := s.store.GetVpc("", trimmed); ok {
				obsTenant := adapters.NormalizeTenant(existing.TenantId)
				if !isStaleDeletedGitNetwork(kind, obsTenant, trimmed, existing.Id, existing.Name, currentFiles, queuedDeletes, pathWasInGit, s.store) {
					if obsTenant != normTenant {
						return fmt.Errorf("%w: vpc %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, obsTenant)
					}
					return nil
				}
			}
		}
		return fmt.Errorf("%w: vpc %s not found", ErrClusterVpcNotFound, trimmed)
	}

	validateParentVPC := func(vpcID string) error {
		if err := s.validateNetworkRefUnderLease(arkv1.ResourceKind_RESOURCE_KIND_VPC, vpcID, normTenant, currentFiles, queuedDeletes, batchNetOwners, batchSubnetVpcs, pathWasInGit); err != nil {
			if errors.Is(err, ErrClusterVpcNotFound) {
				return fmt.Errorf("%w: subnet %s references missing parent vpc %s", ErrClusterSubnetParentVpcNotFound, trimmed, vpcID)
			}
			return err
		}
		return nil
	}

	if batchNetOwners != nil {
		if owner, taken := batchNetOwners[kdir+"/"+trimmed]; taken {
			if owner != normTenant {
				return fmt.Errorf("%w: subnet %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, owner)
			}
			return validateParentVPC(batchSubnetVpcs[trimmed])
		}
	}
	if ownerTenant, conflict, ownedDoc, ownedFound := lookupClusterNetworkInFiles(currentFiles, queuedDeletes, kind, normTenant, trimmed); conflict {
		return fmt.Errorf("%w: subnet %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, ownerTenant)
	} else if ownedFound {
		parentVPC := ""
		if ownedDoc != nil && ownedDoc.Spec != nil {
			parentVPC = strings.TrimSpace(strFromMap(ownedDoc.Spec, "vpc_id"))
		}
		return validateParentVPC(parentVPC)
	}
	if s.store != nil {
		if existing, ok := s.store.GetSubnet("", trimmed); ok {
			obsTenant := adapters.NormalizeTenant(existing.TenantId)
			if !isStaleDeletedGitNetwork(kind, obsTenant, trimmed, existing.Id, existing.Name, currentFiles, queuedDeletes, pathWasInGit, s.store) {
				if obsTenant != normTenant {
					return fmt.Errorf("%w: subnet %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, trimmed, obsTenant)
				}
				return validateParentVPC(existing.VpcId)
			}
		}
	}
	return fmt.Errorf("%w: subnet %s not found", ErrClusterSubnetNotFound, trimmed)
}

func (s *services) validateOpClusterNetworks(
	op *arkv1.TransactionOperation,
	specMap map[string]any,
	currentFiles map[string][]byte,
	queuedDeletes map[string]bool,
	batchNetOwners map[string]string,
	batchSubnetVpcs map[string]string,
	pathWasInGit func(string) bool,
) error {
	if op == nil {
		return nil
	}
	tenant := adapters.NormalizeTenant(op.TenantId)
	if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VPC || op.Kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET {
		if (op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && adapters.IsBuiltInVpcName(op.TargetName)) ||
			(op.Kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && adapters.IsBuiltInSubnetName(op.TargetName)) {
			return fmt.Errorf("%w: %s %s is a built-in cluster network", ErrClusterNetworkReserved, adapters.KindDisplayName(op.Kind), op.TargetName)
		}
		if ownerTenant, conflict := checkClusterNetworkConflictInFiles(currentFiles, queuedDeletes, op.Kind, tenant, op.TargetName); conflict {
			return fmt.Errorf("%w: %s %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, adapters.KindDisplayName(op.Kind), op.TargetName, ownerTenant)
		}
		kdir, _ := adapters.KindDir(op.Kind)
		netKey := kdir + "/" + strings.TrimSpace(op.TargetName)
		if batchNetOwners != nil {
			if prevOwner, taken := batchNetOwners[netKey]; taken && prevOwner != tenant {
				return fmt.Errorf("%w: %s %s conflicts with tenant %s in batch", ErrClusterNetworkOwnerConflict, adapters.KindDisplayName(op.Kind), op.TargetName, prevOwner)
			}
		}
		if s.store != nil {
			var obsTenant string
			var found bool
			if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VPC {
				if existing, ok := s.store.GetVpc("", op.TargetName); ok {
					obsTenant = adapters.NormalizeTenant(existing.TenantId)
					found = true
				}
			} else {
				if existing, ok := s.store.GetSubnet("", op.TargetName); ok {
					obsTenant = adapters.NormalizeTenant(existing.TenantId)
					found = true
				}
			}
			if found && obsTenant != tenant {
				if obsPath, pErr := adapters.ManifestPath(obsTenant, op.Kind, op.TargetName); pErr != nil || !queuedDeletes[obsPath] {
					return fmt.Errorf("%w: %s %s is owned by tenant %s", ErrClusterNetworkOwnerConflict, adapters.KindDisplayName(op.Kind), op.TargetName, obsTenant)
				}
			}
		}
		if manifestPath, pErr := adapters.ManifestPath(tenant, op.Kind, op.TargetName); pErr == nil {
			if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				if queuedDeletes != nil {
					queuedDeletes[manifestPath] = true
				}
				if batchNetOwners != nil {
					delete(batchNetOwners, netKey)
				}
				if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && batchSubnetVpcs != nil {
					delete(batchSubnetVpcs, strings.TrimSpace(op.TargetName))
				}
			} else {
				if batchNetOwners != nil {
					batchNetOwners[netKey] = tenant
				}
				if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && batchSubnetVpcs != nil {
					batchSubnetVpcs[strings.TrimSpace(op.TargetName)] = strings.TrimSpace(strFromMap(specMap, "vpc_id"))
				}
			}
		}
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		return nil
	}
	vpcIDs, subIDs := extractSpecNetworkRefs(op.Kind, specMap)
	for _, vpcID := range vpcIDs {
		if err := s.validateNetworkRefUnderLease(arkv1.ResourceKind_RESOURCE_KIND_VPC, vpcID, tenant, currentFiles, queuedDeletes, batchNetOwners, batchSubnetVpcs, pathWasInGit); err != nil {
			return err
		}
	}
	for _, subID := range subIDs {
		if err := s.validateNetworkRefUnderLease(arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subID, tenant, currentFiles, queuedDeletes, batchNetOwners, batchSubnetVpcs, pathWasInGit); err != nil {
			return err
		}
	}
	return nil
}

var errNoTenantPrereqChanges = errors.New("no tenant prerequisite changes")

func (s *services) commitMissingTenantPolicies(
	ctx context.Context,
	tenants []string,
	approvedNS map[string]bool,
	actor string,
	sourceIP string,
	expectedHead string,
) (*arkv1.RevisionRef, map[string][]byte, []string, error) {
	if s.engine == nil || len(tenants) == 0 {
		return nil, nil, nil, nil
	}
	sortedTenants := make([]string, 0, len(tenants))
	seen := make(map[string]bool, len(tenants))
	for _, raw := range tenants {
		t := adapters.NormalizeTenant(raw)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		sortedTenants = append(sortedTenants, t)
	}
	if len(sortedTenants) == 0 {
		return nil, nil, nil, nil
	}
	sort.Strings(sortedTenants)

	primaryTenant := sortedTenants[0]
	var committedPaths []string
	var updatedFiles map[string][]byte
	ev, rev, _, err := s.engine.CommitWithLeaseCheck(
		ctx,
		actor,
		sourceIP,
		primaryTenant,
		expectedHead,
		fmt.Sprintf("Bootstrap tenant cloud-init RBAC and importer policy (%s)", strings.Join(sortedTenants, ", ")),
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
		nil,
		func(_ string, currentFiles map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			var bundleOps []gitengine.BundleOp
			committedPaths = nil
			emittedNS := make(map[string]bool)
			for _, t := range sortedTenants {
				if nsErr := maybePrependNamespaceOp(t, currentFiles, approvedNS, s.store, emittedNS, &bundleOps, &committedPaths); nsErr != nil {
					return nil, nsErr
				}
			}
			if len(bundleOps) == 0 {
				updatedFiles = currentFiles
				return nil, errNoTenantPrereqChanges
			}
			return &gitengine.LeaseCommitResult{
				Ops: bundleOps,
				OnCommitted: func(_ string, postFiles map[string][]byte) {
					updatedFiles = postFiles
				},
			}, nil
		},
	)
	if errors.Is(err, errNoTenantPrereqChanges) {
		return nil, updatedFiles, nil, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if updatedFiles == nil {
		updatedFiles, _ = s.engine.CurrentTreeFiles()
	}
	if s.store != nil && ev != nil {
		s.store.RecordActivity(ev)
	}
	s.notifyPostCommit(ctx, rev.Id, primaryTenant, committedPaths)
	return rev, updatedFiles, committedPaths, nil
}

func maybePrependNamespaceOp(
	tenant string,
	currentFiles map[string][]byte,
	approvedNS map[string]bool,
	store *cache.Store,
	emittedNS map[string]bool,
	bundleOps *[]gitengine.BundleOp,
	committedPaths *[]string,
) error {
	if adapters.IsAutoManagedNamespaceExcluded(tenant) {
		return nil
	}
	if store != nil && store.IsExternalNamespace(tenant) {
		return nil
	}
	nsPath := adapters.NamespaceManifestPath(tenant)
	_, nsInGit := currentFiles[nsPath]
	managedApproved := approvedNS == nil || approvedNS[tenant]
	if !managedApproved && !nsInGit {
		return nil
	}
	if !emittedNS[nsPath] {
		emittedNS[nsPath] = true
		if !nsInGit {
			nsBytes, err := adapters.BuildNamespaceYAML(tenant)
			if err != nil {
				return err
			}
			*bundleOps = append([]gitengine.BundleOp{{Path: nsPath, Content: nsBytes}}, *bundleOps...)
			*committedPaths = append([]string{nsPath}, *committedPaths...)
		}
	}
	rbacPath := adapters.TenantCloudInitRBACPath(tenant)
	if !emittedNS[rbacPath] {
		emittedNS[rbacPath] = true
		if _, exists := currentFiles[rbacPath]; !exists {
			rbacBytes, err := adapters.BuildTenantCloudInitRoleBindingYAML(tenant)
			if err != nil {
				return err
			}
			*bundleOps = append(*bundleOps, gitengine.BundleOp{Path: rbacPath, Content: rbacBytes})
			*committedPaths = append(*committedPaths, rbacPath)
		}
	}
	netPolPath := adapters.TenantCDIImporterDenyEgressPath(tenant)
	if !emittedNS[netPolPath] {
		emittedNS[netPolPath] = true
		if _, exists := currentFiles[netPolPath]; !exists {
			netPolBytes, err := adapters.BuildTenantCDIImporterDenyEgressYAML(tenant)
			if err != nil {
				return err
			}
			*bundleOps = append(*bundleOps, gitengine.BundleOp{Path: netPolPath, Content: netPolBytes})
			*committedPaths = append(*committedPaths, netPolPath)
		}
	}
	cloneRBACPath := adapters.TenantCDICloneRBACPath(tenant)
	if !emittedNS[cloneRBACPath] {
		emittedNS[cloneRBACPath] = true
		if _, exists := currentFiles[cloneRBACPath]; !exists {
			cloneRBACBytes, err := adapters.BuildTenantCDICloneRoleBindingYAML(tenant)
			if err != nil {
				return err
			}
			*bundleOps = append(*bundleOps, gitengine.BundleOp{Path: cloneRBACPath, Content: cloneRBACBytes})
			*committedPaths = append(*committedPaths, cloneRBACPath)
		}
	}
	return nil
}

func buildWorkloadFromSpec(tenant, name string, kind arkv1.WorkloadKind, spec map[string]any, rev *arkv1.RevisionRef) *arkv1.Workload {
	nodeName := strFromMap(spec, "node_name")
	var nics []*arkv1.NetworkAttachment
	var subnetID string
	if rawNics, ok := spec["nics"].([]any); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				sid := strFromMap(m, "subnet_id")
				if subnetID == "" {
					subnetID = sid
				}
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:    strFromMap(m, "nic_name"),
					SubnetId:   sid,
					IpAddress:  strFromMap(m, "ip_address"),
					MacAddress: strFromMap(m, "mac_address"),
					FloatingIp: strFromMap(m, "floating_ip"),
					VlanId:     uint32(intFromMap(m, "vlan_id")),
				})
			}
		}
	}
	var vols []*arkv1.VolumeAttachment
	var volIDs []string
	if rawVols, ok := spec["volumes"].([]any); ok {
		for _, item := range rawVols {
			if m, ok := item.(map[string]any); ok {
				vid := strFromMap(m, "volume_id")
				if vid != "" {
					volIDs = append(volIDs, vid)
				}
				bootable, _ := m["bootable"].(bool)
				vols = append(vols, &arkv1.VolumeAttachment{
					VolumeId:    vid,
					StoragePool: strFromMap(m, "storage_pool"),
					SizeGib:     uint64(intFromMap(m, "size_gib")),
					MountPath:   strFromMap(m, "mount_path"),
					Bootable:    bootable,
				})
			}
		}
	}
	vpcID := strFromMap(spec, "vpc_id")
	if subnetID == "" {
		subnetID = strFromMap(spec, "subnet_id")
	}
	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		resKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	vcpu := uint32(intFromMap(spec, "vcpu"))
	memMiB := uint64(intFromMap(spec, "memory_mib"))
	status := arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
	statusDetail := "Healthy"
	if norm, err := adapters.NormalizeWorkloadSpec(resKind, spec); err == nil {
		vcpu = uint32(norm.VCPU)
		memMiB = norm.MemoryMiB
		if norm.Stopped {
			status = arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED
			statusDetail = "Stopped"
		}
	} else if strings.EqualFold(strFromMap(spec, "run_strategy"), "Halted") {
		status = arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED
		statusDetail = "Stopped"
	}
	if paused, ok := spec["paused"].(bool); ok && paused {
		status = arkv1.WorkloadStatus_WORKLOAD_STATUS_PAUSED
		statusDetail = "Paused"
	}
	return &arkv1.Workload{
		Id:           name,
		TenantId:     tenant,
		Name:         name,
		Kind:         kind,
		Status:       status,
		StatusDetail: statusDetail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:            vcpu,
			MemoryMib:       memMiB,
			ImageRef:        strFromMap(spec, "image_ref"),
			GpuProfile:      strFromMap(spec, "gpu_profile"),
			Nics:            nics,
			Volumes:         vols,
			ImageId:         strFromMap(spec, "image_id"),
			BootDiskGib:     uint64(intFromMap(spec, "boot_disk_gib")),
			BootStoragePool: strFromMap(spec, "boot_storage_pool"),
			CloudInit:       cloudInitRefFromMap(spec),
		},
		Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 5.0, MemoryUsedMib: 512},
		Revision:  rev,
		CreatedAt: timestamppb.Now(),
		Relations: &arkv1.ResourceRelations{
			VpcId:     vpcID,
			SubnetId:  subnetID,
			NodeId:    nodeName,
			VolumeIds: volIDs,
		},
	}
}

func workloadSpecToMap(name, targetNode string, spec *arkv1.WorkloadSpec) map[string]any {
	targetNode = strings.TrimSpace(targetNode)
	if spec == nil {
		out := map[string]any{"id": name}
		if targetNode != "" {
			out["node_name"] = targetNode
		}
		return out
	}
	nics := make([]any, 0, len(spec.Nics))
	for _, n := range spec.Nics {
		nics = append(nics, map[string]any{
			"nic_name":    n.NicName,
			"subnet_id":   n.SubnetId,
			"ip_address":  n.IpAddress,
			"mac_address": n.MacAddress,
			"floating_ip": n.FloatingIp,
			"vlan_id":     n.VlanId,
		})
	}
	vols := make([]any, 0, len(spec.Volumes))
	for _, v := range spec.Volumes {
		vols = append(vols, map[string]any{
			"volume_id":    v.VolumeId,
			"storage_pool": v.StoragePool,
			"size_gib":     v.SizeGib,
			"mount_path":   v.MountPath,
			"bootable":     v.Bootable,
		})
	}
	out := map[string]any{
		"id":          name,
		"vcpu":        spec.Vcpu,
		"memory_mib":  spec.MemoryMib,
		"image_ref":   spec.ImageRef,
		"gpu_profile": spec.GpuProfile,
		"nics":        nics,
		"volumes":     vols,
	}
	if imgID := strings.TrimSpace(spec.ImageId); imgID != "" {
		out["image_id"] = imgID
	}
	if spec.BootDiskGib > 0 {
		out["boot_disk_gib"] = spec.BootDiskGib
	}
	if bootPool := strings.TrimSpace(spec.BootStoragePool); bootPool != "" {
		out["boot_storage_pool"] = bootPool
	}
	if ciMap := cloudInitRefToMap(spec.CloudInit); ciMap != nil &&
		(strFromMap(ciMap, "secret_name") != "" || strFromMap(ciMap, "username") != "" || len(spec.CloudInit.GetSshAuthorizedKeys()) > 0 || spec.CloudInit.GetPasswordConfigured()) {
		out["cloud_init"] = ciMap
	}
	if targetNode != "" {
		out["node_name"] = targetNode
	}
	return out
}

func buildActionItem(op *arkv1.TransactionOperation, spec map[string]any) *arkv1.ActionItem {
	actType := arkv1.ActionType_ACTION_TYPE_CREATE_VM
	badge := "CREATE"
	switch op.Action {
	case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
		actType = arkv1.ActionType_ACTION_TYPE_UPDATE_VM
		badge = "UPDATE"
	case arkv1.OperationAction_OPERATION_ACTION_DELETE:
		actType = arkv1.ActionType_ACTION_TYPE_DELETE_VM
		badge = "DELETE"
	}
	switch op.Kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VPC, arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			actType = arkv1.ActionType_ACTION_TYPE_DELETE_NETWORK
		} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			actType = arkv1.ActionType_ACTION_TYPE_UPDATE_NETWORK
		} else {
			actType = arkv1.ActionType_ACTION_TYPE_CREATE_NETWORK
		}
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			actType = arkv1.ActionType_ACTION_TYPE_RELEASE_FLOATING_IP
			badge = "RELEASE FIP"
		} else {
			actType = arkv1.ActionType_ACTION_TYPE_ATTACH_FLOATING_IP
			badge = "ATTACH FIP"
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		actType = arkv1.ActionType_ACTION_TYPE_CREATE_VOLUME
	}
	kindName := adapters.KindDisplayName(op.Kind)
	summary := fmt.Sprintf("%s %s %s", badge, kindName, op.TargetName)
	if cidr := strFromMap(spec, "cidr_block"); cidr != "" {
		summary = fmt.Sprintf("%s (%s)", summary, cidr)
	}
	return &arkv1.ActionItem{
		ActionType: actType,
		BadgeLabel: badge + " " + strings.ToUpper(kindName),
		TargetKind: kindName,
		TargetName: op.TargetName,
		Summary:    summary,
		StateLabel: "Applied",
	}
}

func (s *services) resolvePartialAndPreconditions(ops []*arkv1.TransactionOperation) ([]*arkv1.TransactionOperation, error) {
	resolved := make([]*arkv1.TransactionOperation, len(ops))
	for i, op := range ops {
		if op == nil {
			continue
		}
		cloned := proto.Clone(op).(*arkv1.TransactionOperation)
		tenant := adapters.NormalizeTenant(cloned.TenantId)
		isPartial := cloned.PartialNicRewire || cloned.PatchUpdate
		if isPartial && strings.TrimSpace(cloned.ExpectedResourceRevisionId) == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("MISSING_EXPECTED_RESOURCE_REVISION: expected_resource_revision_id is required for partial update on %s", cloned.TargetName))
		}
		if cloned.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			if expRev := strings.TrimSpace(cloned.ExpectedResourceRevisionId); expRev != "" {
				if cloned.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE || cloned.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
					if existing, ok := s.store.GetWorkload(tenant, cloned.TargetName); ok && existing.GetRevision().GetId() != "" {
						if existing.GetRevision().GetId() != expRev {
							return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("RESOURCE_STALE: workload %s modified concurrently (expected %s, current %s)", cloned.TargetName, expRev, existing.GetRevision().GetId()))
						}
					}
				}
				if s.engine != nil {
					if mp, mErr := adapters.ManifestPath(tenant, cloned.Kind, cloned.TargetName); mErr == nil {
						if pathRev, _ := s.engine.LastCommitForPath(mp); pathRev != "" && pathRev != expRev {
							return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("RESOURCE_STALE: %s modified concurrently (expected %s, current %s)", cloned.TargetName, expRev, pathRev))
						}
					}
				}
			}
			if isPartial {
				baseSpec, _ := jevbridge.CurrentResourceSpecAndRevision(s.store, tenant, cloned.Kind, cloned.TargetName)
				if baseSpec != nil {
					patch := map[string]any{}
					if cloned.Spec != nil {
						patch = cloned.Spec.AsMap()
					}
					merged := mergePatchSpecWithPowerOverride(baseSpec, patch, cloned.PartialNicRewire)
					if st, err := structpb.NewStruct(merged); err == nil {
						cloned.Spec = st
					}
				}
			}
			if cloned.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && s.engine != nil {
				curSpec := map[string]any{}
				if cloned.Spec != nil {
					curSpec = cloned.Spec.AsMap()
				}
				if !hasExplicitPowerState(curSpec) {
					if mp, mErr := adapters.ManifestPath(tenant, cloned.Kind, cloned.TargetName); mErr == nil {
						if files, fErr := s.engine.CurrentTreeFiles(); fErr == nil {
							if raw, ok := files[mp]; ok {
								if doc, pErr := adapters.ParseManifest(raw); pErr == nil && doc != nil && doc.Spec != nil {
									if rs := strings.TrimSpace(strFromMap(doc.Spec, "run_strategy")); rs != "" {
										curSpec["run_strategy"] = rs
										if st, sErr := structpb.NewStruct(curSpec); sErr == nil {
											cloned.Spec = st
										}
									}
								}
							}
						}
					}
				}
			}
		}
		resolved[i] = cloned
	}
	return resolved, nil
}

func newRuntimeBatchID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func extractClaimIPList(claims []cache.IPClaim) []string {
	var out []string
	for _, c := range claims {
		if c.IP != "" {
			out = append(out, c.IP)
		}
	}
	return out
}

func firstStringOrEmpty(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func firstStringOrNone(vals []string) string {
	if len(vals) == 0 || vals[0] == "" {
		return "None"
	}
	return vals[0]
}

func extractManifestIPs(raw []byte) []string {
	doc, err := adapters.ParseManifest(raw)
	if err != nil || doc == nil || doc.Spec == nil {
		return nil
	}
	return extractSpecIPs(doc.Spec)
}

func extractSpecIPs(spec map[string]any) []string {
	if spec == nil {
		return nil
	}
	var out []string
	if rawNics, ok := spec["nics"].([]any); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				if ip := strFromMap(m, "ip_address"); ip != "" {
					out = append(out, ip)
				}
				if fip := strFromMap(m, "floating_ip"); fip != "" {
					out = append(out, fip)
				}
			}
		}
	}
	return out
}

func strFromMap(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func intFromMap(m map[string]any, key string) int64 {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}
