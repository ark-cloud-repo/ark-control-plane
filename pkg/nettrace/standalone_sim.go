package nettrace

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type StandaloneSimulator struct {
	store *cache.Store
}

func NewStandaloneSimulator(store *cache.Store) *StandaloneSimulator {
	return &StandaloneSimulator{store: store}
}

func (s *StandaloneSimulator) Trace(_ context.Context, req *arkv1.TracePacketRequest) (*arkv1.TracePacketResponse, error) {
	start := time.Now()
	proto, port, err := ValidateTraceRequest(req)
	if err != nil {
		return nil, err
	}
	tenant := adapters.NormalizeTenant(req.TenantId)

	srcWL, ok := s.store.GetWorkload(tenant, req.SourceWorkloadId)
	if !ok {
		return nil, fmt.Errorf("source workload %q not found in tenant %s", req.SourceWorkloadId, tenant)
	}
	srcNIC := selectNIC(srcWL, req.SourceNicName)
	if srcNIC == nil {
		return nil, fmt.Errorf("workload %s has no network attachment", srcWL.Name)
	}
	srcSub, ok := s.store.GetSubnet(tenant, srcNIC.SubnetId)
	if !ok {
		return nil, fmt.Errorf("source subnet %s not found", srcNIC.SubnetId)
	}

	var dstWL *arkv1.Workload
	var dstNIC *arkv1.NetworkAttachment
	var dstSub *arkv1.Subnet
	dstIP := strings.TrimSpace(req.DestinationIp)
	if strings.TrimSpace(req.DestinationWorkloadId) != "" {
		w, found := s.store.GetWorkload(tenant, req.DestinationWorkloadId)
		if !found {
			return nil, fmt.Errorf("destination workload %q not found in tenant %s", req.DestinationWorkloadId, tenant)
		}
		dstWL = w
		dstNIC = selectNIC(dstWL, "")
		if dstNIC != nil {
			if dstIP == "" {
				dstIP = dstNIC.IpAddress
			}
			dstSub, _ = s.store.GetSubnet(tenant, dstNIC.SubnetId)
		}
	} else if dstIP != "" {
		for _, w := range s.store.ListWorkloads(tenant, arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
			if w.Spec == nil {
				continue
			}
			for _, nic := range w.Spec.Nics {
				if nic.IpAddress == dstIP || nic.FloatingIp == dstIP {
					dstWL = w
					dstNIC = nic
					dstSub, _ = s.store.GetSubnet(tenant, nic.SubnetId)
					break
				}
			}
			if dstWL != nil {
				break
			}
		}
	}

	hops := make([]*arkv1.TraceHop, 0, 6)
	srcUp := srcWL.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
	srcVerdict := arkv1.TraceVerdict_TRACE_VERDICT_ALLOW
	srcDetail := fmt.Sprintf("Port %s.%s (%s) active", srcWL.Name, srcNIC.NicName, srcNIC.IpAddress)
	if !srcUp {
		srcVerdict = arkv1.TraceVerdict_TRACE_VERDICT_DROP
		srcDetail = fmt.Sprintf("Source workload %s is %s", srcWL.Name, srcWL.Status.String())
	}
	hops = append(hops, &arkv1.TraceHop{
		Index:              1,
		Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_SOURCE_PORT,
		DatapathName:       srcSub.Name,
		NodeId:             srcWL.Id,
		Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
		MatchedFlow:        fmt.Sprintf("inport==%q && ip4.src==%s", srcWL.Id+"."+srcNIC.NicName, srcNIC.IpAddress),
		Verdict:            srcVerdict,
		SimulatedLatencyUs: 35,
		Detail:             srcDetail,
	})
	if srcVerdict != arkv1.TraceVerdict_TRACE_VERDICT_ALLOW {
		return finalizeTraceResponse(srcVerdict, srcDetail, hops, start), nil
	}

	hops = append(hops, &arkv1.TraceHop{
		Index:              2,
		Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_SWITCH,
		DatapathName:       "ls-" + srcSub.Name,
		NodeId:             srcSub.Id,
		Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
		MatchedFlow:        fmt.Sprintf("ls_in_l2_lkup(vlan=%d, cidr=%s)", srcSub.VlanId, srcSub.CidrBlock),
		Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
		SimulatedLatencyUs: 60,
		Detail:             fmt.Sprintf("Entered logical switch %s (%s)", srcSub.Name, srcSub.CidrBlock),
	})

	if rule, matched := MatchSecurityRule(srcSub.SecurityRules, arkv1.RuleDirection_RULE_DIRECTION_EGRESS, proto, port, dstIP); matched {
		verdict := verdictFromRule(rule.Verdict)
		hop := &arkv1.TraceHop{
			Index:              3,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
			DatapathName:       "acl-egress-" + srcSub.Name,
			NodeId:             srcSub.Id,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
			MatchedRuleId:      rule.Id,
			MatchedFlow:        fmt.Sprintf("%s port=%s cidr=%s", rule.Protocol, rule.PortRange, rule.Cidr),
			Verdict:            verdict,
			SimulatedLatencyUs: 45,
			Detail:             fmt.Sprintf("Egress ACL %s matched: %s", rule.Id, rule.Description),
		}
		hops = append(hops, hop)
		if verdict != arkv1.TraceVerdict_TRACE_VERDICT_ALLOW {
			return finalizeTraceResponse(verdict, hop.Detail, hops, start), nil
		}
	} else {
		hops = append(hops, &arkv1.TraceHop{
			Index:              3,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
			DatapathName:       "acl-egress-" + srcSub.Name,
			NodeId:             srcSub.Id,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
			MatchedRuleId:      "default-egress-allow",
			MatchedFlow:        fmt.Sprintf("%s dst=%s:%d", proto, dstIP, port),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
			SimulatedLatencyUs: 30,
			Detail:             "No blocking egress rule matched",
		})
	}

	if dstSub == nil {
		if !srcSub.NatOutgoing {
			hops = append(hops, &arkv1.TraceHop{
				Index:              4,
				Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_NAT_GATEWAY,
				DatapathName:       srcSub.VpcId + "-router",
				NodeId:             srcSub.VpcId,
				Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
				MatchedFlow:        fmt.Sprintf("ip4.dst==%s && nat_outgoing==false", dstIP),
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_DROP,
				SimulatedLatencyUs: 90,
				Detail:             fmt.Sprintf("Subnet %s has nat_outgoing disabled for external IP %s", srcSub.Name, dstIP),
			})
			return finalizeTraceResponse(arkv1.TraceVerdict_TRACE_VERDICT_DROP, "Blocked at NAT gateway (nat_outgoing disabled)", hops, start), nil
		}
		snatIP := srcNIC.FloatingIp
		if snatIP == "" {
			snatIP = srcSub.GatewayIp
		}
		hops = append(hops, &arkv1.TraceHop{
			Index:              4,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_NAT_GATEWAY,
			DatapathName:       srcSub.VpcId + "-router",
			NodeId:             srcSub.VpcId,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
			MatchedFlow:        fmt.Sprintf("ct_snat(%s) -> external(%s:%d)", snatIP, dstIP, port),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_REDIRECT_SNAT,
			SimulatedLatencyUs: 140,
			Detail:             fmt.Sprintf("SNAT via %s to external destination %s:%d", snatIP, dstIP, port),
		})
		return finalizeTraceResponse(arkv1.TraceVerdict_TRACE_VERDICT_REDIRECT_SNAT, fmt.Sprintf("SNAT allowed via %s", snatIP), hops, start), nil
	}

	if dstSub.VpcId != srcSub.VpcId {
		hops = append(hops, &arkv1.TraceHop{
			Index:              4,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_ROUTER,
			DatapathName:       srcSub.VpcId + "-router",
			NodeId:             srcSub.VpcId,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
			MatchedFlow:        fmt.Sprintf("lr_in_ip_routing: %s -> %s (cross-vpc)", srcSub.VpcId, dstSub.VpcId),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_UNREACHABLE,
			SimulatedLatencyUs: 80,
			Detail:             fmt.Sprintf("Isolated VPC boundary: %s cannot reach %s without peering", srcSub.VpcId, dstSub.VpcId),
		})
		return finalizeTraceResponse(arkv1.TraceVerdict_TRACE_VERDICT_UNREACHABLE, "Cross-VPC route unreachable", hops, start), nil
	}

	if dstSub.Id != srcSub.Id {
		hops = append(hops, &arkv1.TraceHop{
			Index:              4,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_ROUTER,
			DatapathName:       srcSub.VpcId + "-router",
			NodeId:             srcSub.VpcId,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
			MatchedFlow:        fmt.Sprintf("lr_in_ip_routing(%s -> %s)", srcSub.CidrBlock, dstSub.CidrBlock),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
			SimulatedLatencyUs: 110,
			Detail:             fmt.Sprintf("Routed across VPC %s (%s -> %s)", srcSub.VpcId, srcSub.Name, dstSub.Name),
		})
	} else {
		hops = append(hops, &arkv1.TraceHop{
			Index:              4,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_SWITCH,
			DatapathName:       "ls-" + dstSub.Name,
			NodeId:             dstSub.Id,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
			MatchedFlow:        fmt.Sprintf("l2_direct(%s -> %s)", srcNIC.IpAddress, dstIP),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
			SimulatedLatencyUs: 40,
			Detail:             fmt.Sprintf("Same-subnet L2 switching within %s", dstSub.Name),
		})
	}

	if rule, matched := MatchSecurityRule(dstSub.SecurityRules, arkv1.RuleDirection_RULE_DIRECTION_INGRESS, proto, port, srcNIC.IpAddress); matched {
		verdict := verdictFromRule(rule.Verdict)
		hop := &arkv1.TraceHop{
			Index:              5,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
			DatapathName:       "acl-ingress-" + dstSub.Name,
			NodeId:             dstSub.Id,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
			MatchedRuleId:      rule.Id,
			MatchedFlow:        fmt.Sprintf("%s port=%s src=%s", rule.Protocol, rule.PortRange, rule.Cidr),
			Verdict:            verdict,
			SimulatedLatencyUs: 45,
			Detail:             fmt.Sprintf("Ingress ACL %s matched: %s", rule.Id, rule.Description),
		}
		hops = append(hops, hop)
		if verdict != arkv1.TraceVerdict_TRACE_VERDICT_ALLOW {
			return finalizeTraceResponse(verdict, hop.Detail, hops, start), nil
		}
	} else {
		hops = append(hops, &arkv1.TraceHop{
			Index:              5,
			Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
			DatapathName:       "acl-ingress-" + dstSub.Name,
			NodeId:             dstSub.Id,
			Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
			MatchedRuleId:      "default-ingress-allow",
			MatchedFlow:        fmt.Sprintf("%s src=%s -> %s:%d", proto, srcNIC.IpAddress, dstIP, port),
			Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
			SimulatedLatencyUs: 30,
			Detail:             "No blocking ingress rule matched",
		})
	}

	dstVerdict := arkv1.TraceVerdict_TRACE_VERDICT_ALLOW
	dstDetail := fmt.Sprintf("Delivered to %s", dstIP)
	dstNodeID := dstSub.Id
	dstPortExpr := fmt.Sprintf("ip4.dst==%s", dstIP)
	if dstWL != nil {
		dstNodeID = dstWL.Id
		nicName := "eth0"
		if dstNIC != nil && dstNIC.NicName != "" {
			nicName = dstNIC.NicName
		}
		dstPortExpr = fmt.Sprintf("outport==%q && ip4.dst==%s", dstWL.Id+"."+nicName, dstIP)
		if dstWL.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING {
			dstVerdict = arkv1.TraceVerdict_TRACE_VERDICT_DROP
			dstDetail = fmt.Sprintf("Destination workload %s is %s", dstWL.Name, dstWL.Status.String())
		} else {
			dstDetail = fmt.Sprintf("Delivered to %s.%s (%s)", dstWL.Name, nicName, dstIP)
		}
	}
	hops = append(hops, &arkv1.TraceHop{
		Index:              6,
		Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_DESTINATION_PORT,
		DatapathName:       dstSub.Name,
		NodeId:             dstNodeID,
		Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
		MatchedFlow:        dstPortExpr,
		Verdict:            dstVerdict,
		SimulatedLatencyUs: 35,
		Detail:             dstDetail,
	})

	return finalizeTraceResponse(dstVerdict, dstDetail, hops, start), nil
}

func selectNIC(w *arkv1.Workload, requested string) *arkv1.NetworkAttachment {
	if w == nil || w.Spec == nil || len(w.Spec.Nics) == 0 {
		return nil
	}
	if strings.TrimSpace(requested) == "" {
		return w.Spec.Nics[0]
	}
	for _, n := range w.Spec.Nics {
		if n.NicName == requested {
			return n
		}
	}
	return w.Spec.Nics[0]
}

func verdictFromRule(rv arkv1.RuleVerdict) arkv1.TraceVerdict {
	if rv == arkv1.RuleVerdict_RULE_VERDICT_DENY {
		return arkv1.TraceVerdict_TRACE_VERDICT_DROP
	}
	return arkv1.TraceVerdict_TRACE_VERDICT_ALLOW
}

func finalizeTraceResponse(verdict arkv1.TraceVerdict, summary string, hops []*arkv1.TraceHop, start time.Time) *arkv1.TracePacketResponse {
	ms := uint32(time.Since(start).Milliseconds())
	if ms == 0 {
		ms = 1
	}
	return &arkv1.TracePacketResponse{
		FinalVerdict: verdict,
		Summary:      summary,
		Hops:         hops,
		EngineMode:   "standalone-sim",
		DurationMs:   ms,
	}
}
