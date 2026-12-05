package nettrace

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

type PodExecutor interface {
	FindReadyPod(ctx context.Context, namespace, labelSelector string) (string, error)
	Exec(ctx context.Context, namespace, pod, container string, argv []string) (string, error)
}

type K8sPodExecutor struct {
	clientset kubernetes.Interface
	restCfg   *rest.Config
}

func NewK8sPodExecutor(clientset kubernetes.Interface, restCfg *rest.Config) *K8sPodExecutor {
	return &K8sPodExecutor{clientset: clientset, restCfg: restCfg}
}

func (e *K8sPodExecutor) FindReadyPod(ctx context.Context, namespace, labelSelector string) (string, error) {
	if e.clientset == nil {
		return "", fmt.Errorf("kubernetes client not initialized")
	}
	pods, err := e.clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		return "", err
	}
	for _, p := range pods.Items {
		if p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				return p.Name, nil
			}
		}
	}
	return "", fmt.Errorf("no ready pod matching %q in %s", labelSelector, namespace)
}

func (e *K8sPodExecutor) Exec(ctx context.Context, namespace, pod, container string, argv []string) (string, error) {
	if e.clientset == nil || e.restCfg == nil {
		return "", fmt.Errorf("kubernetes executor not configured")
	}
	req := e.clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod).
		Namespace(namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   argv,
			Stdout:    true,
			Stderr:    true,
		}, scheme.ParameterCodec)

	exec, err := remotecommand.NewSPDYExecutor(e.restCfg, "POST", req.URL())
	if err != nil {
		return "", err
	}
	var stdout, stderr bytes.Buffer
	if err := exec.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	}); err != nil {
		return "", fmt.Errorf("exec %v failed: %w (%s)", argv, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

type KubeOVNTracer struct {
	store    *cache.Store
	exec     PodExecutor
	fallback *StandaloneSimulator
}

func NewKubeOVNTracer(store *cache.Store, exec PodExecutor) *KubeOVNTracer {
	return &KubeOVNTracer{
		store:    store,
		exec:     exec,
		fallback: NewStandaloneSimulator(store),
	}
}

func BuildOvnTraceArgv(logicalSwitch, inport, srcIP, dstIP, protocol string, dstPort uint32) ([]string, error) {
	ls := strings.TrimSpace(logicalSwitch)
	ipPort := strings.TrimSpace(inport)
	if !rePortName.MatchString(ls) {
		return nil, fmt.Errorf("invalid logical switch name %q", logicalSwitch)
	}
	if !rePortName.MatchString(ipPort) {
		return nil, fmt.Errorf("invalid inport name %q", inport)
	}
	srcAddr, err := netip.ParseAddr(strings.TrimSpace(srcIP))
	if err != nil {
		return nil, fmt.Errorf("invalid source IP %q: %w", srcIP, err)
	}
	dstAddr, err := netip.ParseAddr(strings.TrimSpace(dstIP))
	if err != nil {
		return nil, fmt.Errorf("invalid destination IP %q: %w", dstIP, err)
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	var protoExpr string
	switch proto {
	case "tcp":
		if dstPort == 0 || dstPort > 65535 {
			return nil, fmt.Errorf("invalid tcp port %d", dstPort)
		}
		protoExpr = fmt.Sprintf("tcp && tcp.dst==%d", dstPort)
	case "udp":
		if dstPort == 0 || dstPort > 65535 {
			return nil, fmt.Errorf("invalid udp port %d", dstPort)
		}
		protoExpr = fmt.Sprintf("udp && udp.dst==%d", dstPort)
	case "icmp":
		protoExpr = "icmp4"
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}

	microflow := fmt.Sprintf(`inport==%q && ip4.src==%s && ip4.dst==%s && %s`, ipPort, srcAddr.String(), dstAddr.String(), protoExpr)
	return []string{"ovn-trace", "--minimal", ls, microflow}, nil
}

func (k *KubeOVNTracer) Trace(ctx context.Context, req *arkv1.TracePacketRequest) (*arkv1.TracePacketResponse, error) {
	start := time.Now()
	proto, port, err := ValidateTraceRequest(req)
	if err != nil {
		return nil, err
	}
	tenant := adapters.NormalizeTenant(req.TenantId)
	srcWL, ok := k.store.GetWorkload(tenant, req.SourceWorkloadId)
	if !ok {
		return nil, fmt.Errorf("source workload %q not found", req.SourceWorkloadId)
	}
	srcNIC := selectNIC(srcWL, req.SourceNicName)
	if srcNIC == nil {
		return nil, fmt.Errorf("workload %s has no NIC", srcWL.Name)
	}
	dstIP := strings.TrimSpace(req.DestinationIp)
	dstID := req.DestinationWorkloadId
	if dstIP == "" && dstID != "" {
		if dstWL, found := k.store.GetWorkload(tenant, dstID); found {
			if nic := selectNIC(dstWL, ""); nic != nil {
				dstIP = nic.IpAddress
			}
		}
	}
	inport := fmt.Sprintf("%s.%s", srcWL.Name, tenant)
	argv, err := BuildOvnTraceArgv(srcNIC.SubnetId, inport, srcNIC.IpAddress, dstIP, proto, port)
	if err != nil {
		return nil, err
	}

	traceCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	podName, err := k.exec.FindReadyPod(traceCtx, "kube-system", "app=ovn-central")
	if err != nil {
		return nil, err
	}
	rawOut, err := k.exec.Exec(traceCtx, "kube-system", podName, "ovn-central", argv)
	if err != nil {
		return nil, err
	}

	verdict, hops := ParseOvnTraceOutput(rawOut, srcWL.Id, dstID, srcNIC.SubnetId)
	ms := uint32(time.Since(start).Milliseconds())
	if ms == 0 {
		ms = 1
	}
	return &arkv1.TracePacketResponse{
		FinalVerdict: verdict,
		Summary:      fmt.Sprintf("Kube-OVN trace %s (%d hops)", verdict.String(), len(hops)),
		Hops:         hops,
		EngineMode:   "kube-ovn-trace",
		DurationMs:   ms,
	}, nil
}

var reDatapath = regexp.MustCompile(`dp="([^"]+)"`)

func ParseOvnTraceOutput(raw, srcNodeID, dstNodeID, defaultSubnetID string) (arkv1.TraceVerdict, []*arkv1.TraceHop) {
	lines := strings.Split(raw, "\n")
	var hops []*arkv1.TraceHop
	sawDrop := false
	sawReject := false
	sawSNAT := false
	sawOutput := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		dp := defaultSubnetID
		if m := reDatapath.FindStringSubmatch(trimmed); len(m) == 2 {
			dp = m[1]
		}
		idx := uint32(len(hops) + 1)
		lower := strings.ToLower(trimmed)

		switch {
		case strings.Contains(lower, "drop"):
			sawDrop = true
			hops = append(hops, &arkv1.TraceHop{
				Index:              idx,
				Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
				DatapathName:       dp,
				NodeId:             dp,
				Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
				MatchedFlow:        trimmed,
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_DROP,
				SimulatedLatencyUs: 50,
				Detail:             "Dropped by OVN pipeline: " + trimmed,
			})
		case strings.Contains(lower, "reject(") || strings.HasPrefix(lower, "reject"):
			sawReject = true
			hops = append(hops, &arkv1.TraceHop{
				Index:              idx,
				Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_ACL,
				DatapathName:       dp,
				NodeId:             dp,
				Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
				MatchedFlow:        trimmed,
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_REJECT,
				SimulatedLatencyUs: 50,
				Detail:             "Rejected by OVN pipeline: " + trimmed,
			})
		case strings.Contains(lower, "ct_snat"):
			sawSNAT = true
			hops = append(hops, &arkv1.TraceHop{
				Index:              idx,
				Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_NAT_GATEWAY,
				DatapathName:       dp,
				NodeId:             dp,
				Direction:          arkv1.RuleDirection_RULE_DIRECTION_EGRESS,
				MatchedFlow:        trimmed,
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_REDIRECT_SNAT,
				SimulatedLatencyUs: 80,
				Detail:             "SNAT translation applied",
			})
		case strings.HasPrefix(lower, "ingress(") || strings.HasPrefix(lower, "egress("):
			kind := arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_SWITCH
			nodeID := dp
			dir := arkv1.RuleDirection_RULE_DIRECTION_EGRESS
			if strings.HasPrefix(lower, "egress(") {
				dir = arkv1.RuleDirection_RULE_DIRECTION_INGRESS
			}
			if strings.Contains(dp, "router") || strings.Contains(dp, "lr") {
				kind = arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_ROUTER
			} else if len(hops) == 0 && srcNodeID != "" {
				kind = arkv1.TraceHopKind_TRACE_HOP_KIND_SOURCE_PORT
				nodeID = srcNodeID
			}
			hops = append(hops, &arkv1.TraceHop{
				Index:              idx,
				Kind:               kind,
				DatapathName:       dp,
				NodeId:             nodeID,
				Direction:          dir,
				MatchedFlow:        trimmed,
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_UNSPECIFIED,
				SimulatedLatencyUs: 40,
				Detail:             trimmed,
			})
		case strings.HasPrefix(lower, "output(") || strings.HasPrefix(lower, "output;"):
			sawOutput = true
			nodeID := dp
			if dstNodeID != "" {
				nodeID = dstNodeID
			}
			hops = append(hops, &arkv1.TraceHop{
				Index:              idx,
				Kind:               arkv1.TraceHopKind_TRACE_HOP_KIND_DESTINATION_PORT,
				DatapathName:       dp,
				NodeId:             nodeID,
				Direction:          arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
				MatchedFlow:        trimmed,
				Verdict:            arkv1.TraceVerdict_TRACE_VERDICT_ALLOW,
				SimulatedLatencyUs: 35,
				Detail:             "Delivered at output port: " + trimmed,
			})
		}
	}

	verdict := arkv1.TraceVerdict_TRACE_VERDICT_UNREACHABLE
	switch {
	case sawDrop:
		verdict = arkv1.TraceVerdict_TRACE_VERDICT_DROP
	case sawReject:
		verdict = arkv1.TraceVerdict_TRACE_VERDICT_REJECT
	case sawOutput && sawSNAT:
		verdict = arkv1.TraceVerdict_TRACE_VERDICT_REDIRECT_SNAT
	case sawOutput:
		verdict = arkv1.TraceVerdict_TRACE_VERDICT_ALLOW
	}

	if len(hops) == 0 {
		hops = append(hops, &arkv1.TraceHop{
			Index:        1,
			Kind:         arkv1.TraceHopKind_TRACE_HOP_KIND_LOGICAL_SWITCH,
			DatapathName: defaultSubnetID,
			NodeId:       defaultSubnetID,
			Verdict:      arkv1.TraceVerdict_TRACE_VERDICT_UNREACHABLE,
			Detail:       "No matching OVN flow output",
		})
	}
	return verdict, hops
}
