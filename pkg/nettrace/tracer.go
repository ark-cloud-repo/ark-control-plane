package nettrace

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type PacketTracer interface {
	Trace(ctx context.Context, req *arkv1.TracePacketRequest) (*arkv1.TracePacketResponse, error)
}

var rePortName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,127}$`)

func ValidateTraceRequest(req *arkv1.TracePacketRequest) (string, uint32, error) {
	if req == nil {
		return "", 0, fmt.Errorf("trace request is required")
	}
	if strings.TrimSpace(req.SourceWorkloadId) == "" {
		return "", 0, fmt.Errorf("source_workload_id is required")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	switch proto {
	case "tcp", "udp", "icmp":
	default:
		return "", 0, fmt.Errorf("unsupported protocol %q: must be tcp, udp, or icmp", req.Protocol)
	}
	port := req.DestinationPort
	if proto == "icmp" {
		port = 0
	} else {
		if port == 0 {
			port = 443
		}
		if port > 65535 {
			return "", 0, fmt.Errorf("destination_port %d out of range 1..65535", port)
		}
	}
	if strings.TrimSpace(req.DestinationWorkloadId) == "" && strings.TrimSpace(req.DestinationIp) == "" {
		return "", 0, fmt.Errorf("destination_workload_id or destination_ip is required")
	}
	if ip := strings.TrimSpace(req.DestinationIp); ip != "" {
		if _, err := netip.ParseAddr(ip); err != nil {
			return "", 0, fmt.Errorf("invalid destination_ip %q: %w", ip, err)
		}
	}
	return proto, port, nil
}

func MatchSecurityRule(
	rules []*arkv1.SecurityRule,
	direction arkv1.RuleDirection,
	protocol string,
	port uint32,
	peerIP string,
) (*arkv1.SecurityRule, bool) {
	addr, addrErr := netip.ParseAddr(strings.TrimSpace(peerIP))
	for _, r := range rules {
		if r == nil || r.Direction != direction {
			continue
		}
		if !matchRuleProtocol(r.Protocol, protocol) {
			continue
		}
		if !matchRulePort(r.PortRange, port, protocol) {
			continue
		}
		if strings.TrimSpace(r.Cidr) != "" {
			if addrErr != nil {
				continue
			}
			prefix, err := netip.ParsePrefix(strings.TrimSpace(r.Cidr))
			if err != nil || !prefix.Contains(addr) {
				continue
			}
		}
		return r, true
	}
	return nil, false
}

func matchRuleProtocol(ruleProto, reqProto string) bool {
	rp := strings.ToLower(strings.TrimSpace(ruleProto))
	if rp == "" || rp == "any" || rp == "*" || rp == "all" {
		return true
	}
	return rp == strings.ToLower(strings.TrimSpace(reqProto))
}

func matchRulePort(portRange string, port uint32, protocol string) bool {
	pr := strings.TrimSpace(portRange)
	if pr == "" || pr == "*" || pr == "any" || strings.EqualFold(pr, "all") {
		return true
	}
	if protocol == "icmp" {
		return false
	}
	if strings.Contains(pr, "-") {
		parts := strings.SplitN(pr, "-", 2)
		lo, errLo := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 32)
		hi, errHi := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		if errLo != nil || errHi != nil {
			return false
		}
		return port >= uint32(lo) && port <= uint32(hi)
	}
	exact, err := strconv.ParseUint(pr, 10, 32)
	if err != nil {
		return false
	}
	return port == uint32(exact)
}
