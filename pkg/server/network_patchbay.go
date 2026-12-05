package server

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/nettrace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func (s *services) TracePacket(ctx context.Context, req *connect.Request[arkv1.TracePacketRequest]) (*connect.Response[arkv1.TracePacketResponse], error) {
	tracer := s.tracer
	if tracer == nil {
		tracer = nettrace.NewStandaloneSimulator(s.store)
	}
	resp, err := tracer.Trace(ctx, req.Msg)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) RewireWorkloadNic(ctx context.Context, req *connect.Request[arkv1.RewireWorkloadNicRequest]) (*connect.Response[arkv1.RewireWorkloadNicResponse], error) {
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	existing, ok := s.store.GetWorkload(tenant, req.Msg.WorkloadId)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("workload %s not found", req.Msg.WorkloadId))
	}
	targetSub, ok := s.store.GetSubnet(tenant, req.Msg.TargetSubnetId)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("target subnet %s not found", req.Msg.TargetSubnetId))
	}

	nicName := strings.TrimSpace(req.Msg.NicName)
	if nicName == "" {
		nicName = "eth0"
	}
	ipAddr := strings.TrimSpace(req.Msg.IpAddress)
	if ipAddr == "" {
		allocated, err := s.pickFreeSubnetIP(targetSub, existing.Id)
		if err != nil {
			return nil, connect.NewError(connect.CodeResourceExhausted, err)
		}
		ipAddr = allocated
	}

	cloned := proto.Clone(existing).(*arkv1.Workload)
	if cloned.Spec == nil {
		cloned.Spec = &arkv1.WorkloadSpec{}
	}
	replaced := false
	for _, nic := range cloned.Spec.Nics {
		if nic.NicName == nicName {
			nic.SubnetId = targetSub.Id
			nic.IpAddress = ipAddr
			nic.VlanId = targetSub.VlanId
			replaced = true
			break
		}
	}
	if !replaced {
		cloned.Spec.Nics = append(cloned.Spec.Nics, &arkv1.NetworkAttachment{
			NicName:   nicName,
			SubnetId:  targetSub.Id,
			IpAddress: ipAddr,
			VlanId:    targetSub.VlanId,
		})
	}

	resKind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if cloned.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		resKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	specMap := workloadSpecToMap(cloned.Name, cloned.NodeName, cloned.Spec)
	specMap["vpc_id"] = targetSub.VpcId
	specMap["subnet_id"] = targetSub.Id
	specStruct, err := structpb.NewStruct(specMap)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	op := &arkv1.TransactionOperation{
		OperationId:                fmt.Sprintf("op-rewire-%s-%s", cloned.Name, nicName),
		Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:                       resKind,
		TenantId:                   tenant,
		TargetName:                 cloned.Name,
		Spec:                       specStruct,
		ExpectedResourceRevisionId: existing.GetRevision().GetId(),
		PartialNicRewire:           true,
	}

	valid, timing, results, orderIDs := s.validator.ValidateOperationsOrdered(ctx, []*arkv1.TransactionOperation{op})
	headRev, _ := s.engine.HeadRevision()
	valResp := &arkv1.ValidateTransactionResponse{
		Valid:             valid,
		Timing:            timing,
		Results:           results,
		ExecutionOrderIds: orderIDs,
		HeadRevisionId:    headRev,
	}

	if req.Msg.DryRunOnly || req.Msg.Mode == arkv1.TransactionMode_TRANSACTION_MODE_STAGED {
		return connect.NewResponse(&arkv1.RewireWorkloadNicResponse{
			Workload:        cloned,
			AllocatedIp:     ipAddr,
			StagedOperation: op,
			Validation:      valResp,
		}), nil
	}

	if !valid {
		for _, r := range results {
			if !r.Passed {
				code := connect.CodeInvalidArgument
				if r.ErrorCode == "IP_CONFLICT" {
					code = connect.CodeAlreadyExists
				}
				return nil, connect.NewError(code, fmt.Errorf("%s: %s", r.ErrorCode, r.ErrorMessage))
			}
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("nic rewire validation failed"))
	}

	comment := fmt.Sprintf("Rewire NIC %s on %s to subnet %s (%s)", nicName, cloned.Name, targetSub.Name, ipAddr)
	resp, err := s.applyTransactionWithHead(ctx, arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE, comment, []*arkv1.TransactionOperation{op}, "")
	if err != nil {
		return nil, err
	}
	if resp.Activity != nil && len(resp.Activity.Actions) > 0 {
		resp.Activity.Actions[0].ActionType = arkv1.ActionType_ACTION_TYPE_REWIRE_NIC
		resp.Activity.Actions[0].BadgeLabel = "REWIRE NIC"
	}
	updated, _ := s.store.GetWorkload(tenant, cloned.Name)
	return connect.NewResponse(&arkv1.RewireWorkloadNicResponse{
		Workload:        updated,
		AllocatedIp:     ipAddr,
		StagedOperation: op,
		Validation:      valResp,
		Receipt:         resp.Receipt,
	}), nil
}

func (s *services) pickFreeSubnetIP(sub *arkv1.Subnet, ownerID string) (string, error) {
	prefix, err := netip.ParsePrefix(sub.CidrBlock)
	if err != nil {
		return "", fmt.Errorf("invalid subnet CIDR %q: %w", sub.CidrBlock, err)
	}
	netAddr := prefix.Masked().Addr()
	cur := netAddr.Next()
	for i := 0; i < 4096 && cur.IsValid() && prefix.Contains(cur); i++ {
		if prefix.Addr().Is4() && prefix.Bits() < 31 && !prefix.Contains(cur.Next()) {
			break
		}
		ipStr := cur.String()
		if ipStr != sub.GatewayIp {
			if owner, taken := s.store.HasIP(ipStr); !taken || owner == ownerID {
				return ipStr, nil
			}
		}
		cur = cur.Next()
	}
	return "", fmt.Errorf("no free IPv4 address available in %s", sub.CidrBlock)
}
