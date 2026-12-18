package storageadmin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	PoolFencePrefix           = "ark-pvc-fence-"
	LabelPoolFence            = "ark.cloud/pool-fence"
	LabelPoolCreateReserve    = "ark.cloud/pool-create-reservation"
	LabelPoolTombstone        = "ark.cloud/pool-tombstone"
	LabelManagedByArk         = "ark.cloudos.io/managed"
	AnnotationFluxPrune       = "kustomize.toolkit.fluxcd.io/prune"
	AnnotationStorageDraining = "ark.cloud/draining"
	AnnotationStorageBackend  = "ark.cloud/backend-id"
	AnnotationFluxSSA         = "kustomize.toolkit.fluxcd.io/ssa"
	DefaultFencePollTimeout   = 15 * time.Second
	DefaultFencePropTimeout   = 10 * time.Second
)

var (
	ErrPoolQuiescenceUnsupported      = errors.New("POOL_QUIESCENCE_VERIFICATION_UNSUPPORTED")
	ErrAPIServerPVCWriteIndeterminate = errors.New("APISERVER_PVC_WRITE_INDETERMINATE")
	ErrAPIServerFencePropagation      = errors.New("APISERVER_FENCE_PROPAGATION_FAILED")
	ErrAPIServerInFlightNotDrained    = errors.New("APISERVER_INFLIGHT_PVC_NOT_DRAINED")
	ErrInvalidPoolName                = errors.New("INVALID_POOL_NAME")

	rePoolName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

func ValidatePoolName(name string) error {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) == 0 || len(trimmed) > 45 || !rePoolName.MatchString(trimmed) {
		return fmt.Errorf("%w: pool name %q must be an RFC-1123 label <= 45 chars", ErrInvalidPoolName, name)
	}
	return nil
}

func PoolFenceName(poolName string) string {
	return PoolFencePrefix + poolName
}

func BuildPoolFenceObjects(poolName string, isTombstone bool) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
	failPolicy := admissionv1.Fail
	namespacedScope := admissionv1.NamespacedScope
	fenceName := PoolFenceName(poolName)

	labels := map[string]string{
		LabelManagedByArk: "true",
		LabelPoolFence:    poolName,
	}
	if isTombstone {
		labels[LabelPoolTombstone] = poolName
	} else {
		labels[LabelPoolCreateReserve] = poolName
	}

	expr := fmt.Sprintf(
		"!((request.operation == 'CREATE' && has(object.spec.storageClassName) && object.spec.storageClassName == '%s') || (request.operation == 'UPDATE' && (!has(oldObject.spec.storageClassName) || oldObject.spec.storageClassName != '%s') && has(object.spec.storageClassName) && object.spec.storageClassName == '%s'))",
		poolName, poolName, poolName,
	)

	vap := &admissionv1.ValidatingAdmissionPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        fenceName,
			Labels:      labels,
			Annotations: map[string]string{AnnotationFluxPrune: "disabled"},
		},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &failPolicy,
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{
					{
						RuleWithOperations: admissionv1.RuleWithOperations{
							Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
							Rule: admissionv1.Rule{
								APIGroups:   []string{""},
								APIVersions: []string{"v1"},
								Resources:   []string{"persistentvolumeclaims"},
								Scope:       &namespacedScope,
							},
						},
					},
				},
			},
			Validations: []admissionv1.Validation{
				{
					Expression: expr,
					Message:    fmt.Sprintf("StoragePool '%s' is fenced by Ark admission guard; creating PVCs targeting storageClassName '%s' is forbidden.", poolName, poolName),
					Reason:     ptrStatusReason(metav1.StatusReasonForbidden),
				},
			},
		},
	}

	binding := &admissionv1.ValidatingAdmissionPolicyBinding{
		TypeMeta: metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"},
		ObjectMeta: metav1.ObjectMeta{
			Name: fenceName,
			Labels: map[string]string{
				LabelManagedByArk: "true",
				LabelPoolFence:    poolName,
			},
			Annotations: map[string]string{AnnotationFluxPrune: "disabled"},
		},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        fenceName,
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
		},
	}
	return vap, binding
}

func ptrStatusReason(r metav1.StatusReason) *metav1.StatusReason {
	return &r
}

type APIServerEndpointBaseline struct {
	Address                 string
	NodeIP                  string
	PodUID                  string
	RestartCount            int32
	ProcessStartTimeSeconds float64
	IndeterminateTotal      float64
}

type QuiescenceScopeBaseline struct {
	Endpoints []APIServerEndpointBaseline
}

type EndpointScrape struct {
	Address      string
	PodUID       string
	RestartCount int32
	Metrics      *APIServerMetricsSnapshot
}

type PVCStatusSummary struct {
	Namespace        string
	Name             string
	StorageClassName string
	Phase            corev1.PersistentVolumeClaimPhase
	Terminating      bool
}

type StorageClassSummary struct {
	Name        string
	Default     bool
	Annotations map[string]string
}

type FenceObjectSummary struct {
	PoolName    string
	IsTombstone bool
	IsReserved  bool
}

type VerifiedProbePod struct {
	PodName  string
	PodUID   string
	PodIP    string
	NodeName string
}

type FenceClusterClient interface {
	VerifyQuiescenceScopeAndCaptureBaseline(ctx context.Context) (*QuiescenceScopeBaseline, error)
	InstallPoolFence(ctx context.Context, poolName string, isTombstone bool) error
	DeletePoolFence(ctx context.Context, poolName string) error
	DryRunFenceAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline, poolName string) error
	ScrapeAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline) ([]EndpointScrape, error)
	UncachedListPVCs(ctx context.Context) ([]PVCStatusSummary, error)
	LiveStorageClassExists(ctx context.Context, poolName string) (bool, *StorageClassSummary, error)
	DeleteLiveStorageClass(ctx context.Context, poolName string) error
	ListPoolFences(ctx context.Context) ([]FenceObjectSummary, error)
	UpsertSecret(ctx context.Context, namespace, name string, data map[string][]byte) error
	DeleteSecret(ctx context.Context, namespace, name string) error
	VerifyProbeTokenAndPod(ctx context.Context, bearerToken, reqNodeName string) (*VerifiedProbePod, error)
}

type QuiescenceCallbacks struct {
	OnFencePartial     func()
	OnAllEnforced      func()
	OnInFlightZero     func()
	OnQuiesced         func()
	OnWaitTimerExpired func()
}

func ActivateAndVerifyPoolFenceQuiescence(
	ctx context.Context,
	client FenceClusterClient,
	poolName string,
	pollTimeout time.Duration,
	isTombstone bool,
	cb QuiescenceCallbacks,
) error {
	if client == nil {
		return fmt.Errorf("%w: Kubernetes fence client unavailable", ErrPoolQuiescenceUnsupported)
	}
	if pollTimeout <= 0 {
		pollTimeout = DefaultFencePollTimeout
	}

	baseline, err := client.VerifyQuiescenceScopeAndCaptureBaseline(ctx)
	if err != nil {
		return err
	}
	if err := client.InstallPoolFence(ctx, poolName, isTombstone); err != nil {
		return err
	}
	if cb.OnFencePartial != nil {
		cb.OnFencePartial()
	}
	if err := client.DryRunFenceAllEndpoints(ctx, baseline, poolName); err != nil {
		return fmt.Errorf("%w: %v", ErrAPIServerFencePropagation, err)
	}
	if cb.OnAllEnforced != nil {
		cb.OnAllEnforced()
	}

	if err := observeFenceInFlightZero(ctx, client, baseline, pollTimeout, cb); err != nil {
		return err
	}
	if cb.OnInFlightZero != nil {
		cb.OnInFlightZero()
	}

	if err := verifyFenceQuiesced(ctx, client, baseline); err != nil {
		return err
	}
	if cb.OnQuiesced != nil {
		cb.OnQuiesced()
	}
	return nil
}

func observeFenceInFlightZero(
	ctx context.Context,
	client FenceClusterClient,
	baseline *QuiescenceScopeBaseline,
	pollTimeout time.Duration,
	cb QuiescenceCallbacks,
) error {
	deadline := time.Now().Add(pollTimeout)
	for {
		scrapes, err := client.ScrapeAllEndpoints(ctx, baseline)
		if err == nil && allEndpointsInFlightZero(baseline, scrapes) {
			return nil
		}
		if time.Now().After(deadline) {
			if cb.OnWaitTimerExpired != nil {
				cb.OnWaitTimerExpired()
			}
			if err != nil {
				return fmt.Errorf("%w: /metrics poll failed before quiescence: %v", ErrAPIServerInFlightNotDrained, err)
			}
			return fmt.Errorf("%w: pre-fence admitted PVC requests still executing across kube-apiserver endpoints", ErrAPIServerInFlightNotDrained)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func allEndpointsInFlightZero(baseline *QuiescenceScopeBaseline, scrapes []EndpointScrape) bool {
	if len(scrapes) != len(baseline.Endpoints) {
		return false
	}
	byAddr := make(map[string]EndpointScrape, len(scrapes))
	for _, sc := range scrapes {
		if sc.Metrics == nil || !sc.Metrics.HasRequiredFamilies() {
			return false
		}
		if sc.Metrics.ExecutingArkPVCCreate > 0 || sc.Metrics.ExecutingExempt > 0 {
			return false
		}
		byAddr[sc.Address] = sc
	}
	for _, ep := range baseline.Endpoints {
		if _, ok := byAddr[ep.Address]; !ok {
			return false
		}
	}
	return true
}

func verifyFenceQuiesced(
	ctx context.Context,
	client FenceClusterClient,
	baseline *QuiescenceScopeBaseline,
) error {
	scrapes, err := client.ScrapeAllEndpoints(ctx, baseline)
	if err != nil {
		return fmt.Errorf("%w: Pass-2 /metrics scrape failed: %v", ErrAPIServerPVCWriteIndeterminate, err)
	}
	if len(scrapes) != len(baseline.Endpoints) {
		return fmt.Errorf("%w: Pass-2 endpoint count %d != baseline %d", ErrAPIServerPVCWriteIndeterminate, len(scrapes), len(baseline.Endpoints))
	}
	byAddr := make(map[string]EndpointScrape, len(scrapes))
	for _, sc := range scrapes {
		byAddr[sc.Address] = sc
	}
	for _, b := range baseline.Endpoints {
		sc, ok := byAddr[b.Address]
		if !ok || sc.Metrics == nil || !sc.Metrics.HasRequiredFamilies() {
			return fmt.Errorf("%w: missing Pass-2 metrics for endpoint %s", ErrAPIServerPVCWriteIndeterminate, b.Address)
		}
		if sc.PodUID != b.PodUID || sc.RestartCount != b.RestartCount {
			return fmt.Errorf("%w: kube-apiserver pod continuity broken on %s", ErrAPIServerPVCWriteIndeterminate, b.Address)
		}
		if math.Abs(sc.Metrics.ProcessStartTimeSeconds-b.ProcessStartTimeSeconds) > 1e-6 {
			return fmt.Errorf("%w: process_start_time_seconds changed on %s", ErrAPIServerPVCWriteIndeterminate, b.Address)
		}
		if sc.Metrics.IndeterminatePVCWriteTotal > b.IndeterminateTotal || sc.Metrics.IndeterminatePVCWriteTotal > 0 {
			return fmt.Errorf("%w: indeterminate POST/PATCH/APPLY PVC write counter increased on %s (%.0f)", ErrAPIServerPVCWriteIndeterminate, b.Address, sc.Metrics.IndeterminatePVCWriteTotal)
		}
	}
	return nil
}

type KubeFenceClusterClient struct {
	kube       kubernetes.Interface
	restConfig *rest.Config
	propWindow time.Duration
}

func NewKubeFenceClusterClient(kube kubernetes.Interface, restConfig *rest.Config) *KubeFenceClusterClient {
	return &KubeFenceClusterClient{
		kube:       kube,
		restConfig: restConfig,
		propWindow: DefaultFencePropTimeout,
	}
}

func (k *KubeFenceClusterClient) VerifyQuiescenceScopeAndCaptureBaseline(ctx context.Context) (*QuiescenceScopeBaseline, error) {
	if k.kube == nil || k.restConfig == nil {
		return nil, fmt.Errorf("%w: Kubernetes restConfig unavailable", ErrPoolQuiescenceUnsupported)
	}
	if err := k.verifyFlowSchema(ctx); err != nil {
		return nil, err
	}

	nodes, err := k.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: ""})
	if err != nil {
		return nil, fmt.Errorf("%w: list nodes: %v", ErrPoolQuiescenceUnsupported, err)
	}
	cpNodeIPs := make(map[string]bool)
	for _, n := range nodes.Items {
		if _, isCP := n.Labels["node-role.kubernetes.io/control-plane"]; !isCP {
			continue
		}
		if !isNodeReady(&n) {
			return nil, fmt.Errorf("%w: control-plane node %s not Ready", ErrPoolQuiescenceUnsupported, n.Name)
		}
		ip := nodeInternalIP(&n)
		if ip == "" {
			return nil, fmt.Errorf("%w: control-plane node %s missing InternalIP", ErrPoolQuiescenceUnsupported, n.Name)
		}
		cpNodeIPs[ip] = true
	}
	if len(cpNodeIPs) == 0 {
		return nil, fmt.Errorf("%w: zero Ready control-plane nodes", ErrPoolQuiescenceUnsupported)
	}

	epSlices, err := k.kube.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
		LabelSelector:   "kubernetes.io/service-name=kubernetes",
		ResourceVersion: "",
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list kubernetes EndpointSlices: %v", ErrPoolQuiescenceUnsupported, err)
	}
	sliceAddrs := make(map[string]string)
	for _, sl := range epSlices.Items {
		var port int32 = 6443
		for _, p := range sl.Ports {
			if p.Port != nil && *p.Port > 0 && (p.Name == nil || *p.Name == "https") {
				port = *p.Port
				break
			}
		}
		for _, ep := range sl.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, addr := range ep.Addresses {
				sliceAddrs[net.JoinHostPort(addr, strconv.Itoa(int(port)))] = addr
			}
		}
	}

	epObj, err := k.kube.CoreV1().Endpoints("default").Get(ctx, "kubernetes", metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return nil, fmt.Errorf("%w: get default/kubernetes Endpoints: %v", ErrPoolQuiescenceUnsupported, err)
	}
	epAddrs := make(map[string]string)
	for _, sub := range epObj.Subsets {
		var port int32 = 6443
		for _, p := range sub.Ports {
			if p.Port > 0 && (p.Name == "" || p.Name == "https") {
				port = p.Port
				break
			}
		}
		for _, addr := range sub.Addresses {
			epAddrs[net.JoinHostPort(addr.IP, strconv.Itoa(int(port)))] = addr.IP
		}
	}

	if len(sliceAddrs) == 0 || len(sliceAddrs) != len(epAddrs) || len(sliceAddrs) != len(cpNodeIPs) {
		return nil, fmt.Errorf("%w: EndpointSlice (%d), Endpoints (%d), and control-plane Nodes (%d) mismatch", ErrPoolQuiescenceUnsupported, len(sliceAddrs), len(epAddrs), len(cpNodeIPs))
	}
	for addr, ip := range sliceAddrs {
		if _, ok := epAddrs[addr]; !ok || !cpNodeIPs[ip] {
			return nil, fmt.Errorf("%w: endpoint %s not 1:1 with Ready control-plane nodes", ErrPoolQuiescenceUnsupported, addr)
		}
	}

	podByIP, err := k.listAPIServerMirrorPods(ctx)
	if err != nil {
		return nil, err
	}
	if len(podByIP) != len(cpNodeIPs) {
		return nil, fmt.Errorf("%w: kube-apiserver mirror pods (%d) != control-plane nodes (%d)", ErrPoolQuiescenceUnsupported, len(podByIP), len(cpNodeIPs))
	}

	var addrs []string
	for addr := range sliceAddrs {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	baseline := &QuiescenceScopeBaseline{Endpoints: make([]APIServerEndpointBaseline, 0, len(addrs))}
	for _, addr := range addrs {
		ip := sliceAddrs[addr]
		pod, ok := podByIP[ip]
		if !ok {
			return nil, fmt.Errorf("%w: missing Ready kube-apiserver pod on %s", ErrPoolQuiescenceUnsupported, ip)
		}
		if err := checkAPIServerRestartContinuity(ctx, k.kube, len(cpNodeIPs), pod); err != nil {
			return nil, err
		}
		metricsSnap, err := k.scrapeSingleEndpointMetrics(ctx, addr)
		if err != nil {
			return nil, fmt.Errorf("%w: scrape %s/metrics: %v", ErrPoolQuiescenceUnsupported, addr, err)
		}
		if !metricsSnap.HasRequiredFamilies() {
			return nil, fmt.Errorf("%w: endpoint %s missing required APF/request metrics", ErrPoolQuiescenceUnsupported, addr)
		}
		if metricsSnap.IndeterminatePVCWriteTotal > 0 {
			return nil, fmt.Errorf("%w: historical indeterminate POST/PATCH/APPLY PVC writes (%.0f) on %s", ErrAPIServerPVCWriteIndeterminate, metricsSnap.IndeterminatePVCWriteTotal, addr)
		}
		baseline.Endpoints = append(baseline.Endpoints, APIServerEndpointBaseline{
			Address:                 addr,
			NodeIP:                  ip,
			PodUID:                  string(pod.UID),
			RestartCount:            apiServerRestartCount(pod),
			ProcessStartTimeSeconds: metricsSnap.ProcessStartTimeSeconds,
			IndeterminateTotal:      metricsSnap.IndeterminatePVCWriteTotal,
		})
	}
	return baseline, nil
}

func (k *KubeFenceClusterClient) verifyFlowSchema(ctx context.Context) error {
	fsList, err := k.kube.FlowcontrolV1().FlowSchemas().List(ctx, metav1.ListOptions{ResourceVersion: ""})
	if err != nil {
		return fmt.Errorf("%w: list FlowSchemas: %v", ErrPoolQuiescenceUnsupported, err)
	}
	var target *flowcontrolv1.FlowSchema
	for i := range fsList.Items {
		fs := &fsList.Items[i]
		if fs.Name == "ark-pvc-create" {
			target = fs
			continue
		}
		if fs.Spec.MatchingPrecedence <= 3 && fs.Name != "exempt" && fs.Name != "probes" {
			for _, rule := range fs.Spec.Rules {
				if len(rule.ResourceRules) > 0 {
					return fmt.Errorf("%w: competing FlowSchema %s at matchingPrecedence %d", ErrPoolQuiescenceUnsupported, fs.Name, fs.Spec.MatchingPrecedence)
				}
			}
		}
	}
	if target == nil || target.Spec.MatchingPrecedence != 3 {
		return fmt.Errorf("%w: FlowSchema/ark-pvc-create missing or matchingPrecedence != 3", ErrPoolQuiescenceUnsupported)
	}
	for _, cond := range target.Status.Conditions {
		if cond.Type == flowcontrolv1.FlowSchemaConditionDangling && cond.Status == flowcontrolv1.ConditionTrue {
			return fmt.Errorf("%w: FlowSchema/ark-pvc-create is Dangling", ErrPoolQuiescenceUnsupported)
		}
	}
	hasCreate, hasPatch := false, false
	for _, rule := range target.Spec.Rules {
		for _, rr := range rule.ResourceRules {
			if !containsString(rr.Resources, "persistentvolumeclaims") && !containsString(rr.Resources, "*") {
				continue
			}
			for _, v := range rr.Verbs {
				if v == "create" || v == "*" {
					hasCreate = true
				}
				if v == "patch" || v == "*" {
					hasPatch = true
				}
			}
		}
	}
	if !hasCreate || !hasPatch {
		return fmt.Errorf("%w: FlowSchema/ark-pvc-create must match both create and patch verbs", ErrPoolQuiescenceUnsupported)
	}
	return nil
}

func (k *KubeFenceClusterClient) listAPIServerMirrorPods(ctx context.Context) (map[string]*corev1.Pod, error) {
	pods, err := k.kube.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{
		LabelSelector:   "component=kube-apiserver",
		ResourceVersion: "",
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list kube-apiserver pods: %v", ErrPoolQuiescenceUnsupported, err)
	}
	out := make(map[string]*corev1.Pod)
	for i := range pods.Items {
		p := &pods.Items[i]
		if !isPodReady(p) || p.Status.HostIP == "" {
			return nil, fmt.Errorf("%w: kube-apiserver pod %s is not Ready", ErrPoolQuiescenceUnsupported, p.Name)
		}
		out[p.Status.HostIP] = p
	}
	return out, nil
}

func checkAPIServerRestartContinuity(ctx context.Context, kube kubernetes.Interface, cpCount int, pod *corev1.Pod) error {
	restarts := apiServerRestartCount(pod)
	if restarts == 0 {
		return nil
	}
	if cpCount > 1 {
		return fmt.Errorf("%w: HA kube-apiserver %s restarted (%d times)", ErrAPIServerPVCWriteIndeterminate, pod.Name, restarts)
	}
	var finishedAt time.Time
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.LastTerminationState.Terminated != nil {
			finishedAt = cs.LastTerminationState.Terminated.FinishedAt.Time
		}
	}
	if finishedAt.IsZero() {
		return fmt.Errorf("%w: single-node kube-apiserver %s restarted with unknown termination timestamp", ErrAPIServerPVCWriteIndeterminate, pod.Name)
	}
	cmPods, err := kube.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{LabelSelector: "component=kube-controller-manager", ResourceVersion: ""})
	if err != nil || len(cmPods.Items) == 0 {
		return fmt.Errorf("%w: cannot verify full reboot against kube-controller-manager", ErrAPIServerPVCWriteIndeterminate)
	}
	schedPods, err := kube.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{LabelSelector: "component=kube-scheduler", ResourceVersion: ""})
	if err != nil || len(schedPods.Items) == 0 {
		return fmt.Errorf("%w: cannot verify full reboot against kube-scheduler", ErrAPIServerPVCWriteIndeterminate)
	}
	cmStart := containerRunningStart(&cmPods.Items[0])
	schedStart := containerRunningStart(&schedPods.Items[0])
	if cmStart.IsZero() || schedStart.IsZero() || finishedAt.After(cmStart) || finishedAt.After(schedStart) {
		return fmt.Errorf("%w: standalone kube-apiserver restart detected while etcd remained up", ErrAPIServerPVCWriteIndeterminate)
	}
	return nil
}

func (k *KubeFenceClusterClient) InstallPoolFence(ctx context.Context, poolName string, isTombstone bool) error {
	vap, binding := BuildPoolFenceObjects(poolName, isTombstone)
	vapClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	if existing, err := vapClient.Get(ctx, vap.Name, metav1.GetOptions{}); err == nil {
		vap.ResourceVersion = existing.ResourceVersion
		if _, err := vapClient.Update(ctx, vap, metav1.UpdateOptions{}); err != nil {
			return err
		}
	} else if apierrors.IsNotFound(err) {
		if _, err := vapClient.Create(ctx, vap, metav1.CreateOptions{}); err != nil {
			return err
		}
	} else {
		return err
	}

	bindClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()
	if existing, err := bindClient.Get(ctx, binding.Name, metav1.GetOptions{}); err == nil {
		binding.ResourceVersion = existing.ResourceVersion
		if _, err := bindClient.Update(ctx, binding, metav1.UpdateOptions{}); err != nil {
			return err
		}
	} else if apierrors.IsNotFound(err) {
		if _, err := bindClient.Create(ctx, binding, metav1.CreateOptions{}); err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (k *KubeFenceClusterClient) DeletePoolFence(ctx context.Context, poolName string) error {
	fenceName := PoolFenceName(poolName)
	errB := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, fenceName, metav1.DeleteOptions{})
	if errB != nil && !apierrors.IsNotFound(errB) {
		return errB
	}
	errP := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, fenceName, metav1.DeleteOptions{})
	if errP != nil && !apierrors.IsNotFound(errP) {
		return errP
	}
	return nil
}

func (k *KubeFenceClusterClient) DryRunFenceAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline, poolName string) error {
	deadline := time.Now().Add(k.propWindow)
	for _, ep := range baseline.Endpoints {
		client, bearer, err := k.directEndpointHTTPClient(ep.Address)
		if err != nil {
			return err
		}
		if err := k.waitEndpointRejectsBothVerbs(ctx, client, bearer, ep.Address, poolName, deadline); err != nil {
			return err
		}
	}
	return nil
}

func (k *KubeFenceClusterClient) waitEndpointRejectsBothVerbs(ctx context.Context, client *http.Client, bearer, addr, poolName string, deadline time.Time) error {
	backoff := 25 * time.Millisecond
	fenceName := PoolFenceName(poolName)
	for {
		errCreate := probeDryRunPVC(ctx, client, bearer, addr, poolName, fenceName, false)
		errApply := probeDryRunPVC(ctx, client, bearer, addr, poolName, fenceName, true)
		if errCreate == nil && errApply == nil {
			return nil
		}
		if time.Now().After(deadline) {
			if errCreate != nil {
				return errCreate
			}
			return errApply
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 500*time.Millisecond {
			backoff *= 2
			if backoff > 500*time.Millisecond {
				backoff = 500 * time.Millisecond
			}
		}
	}
}

func probeDryRunPVC(ctx context.Context, client *http.Client, bearer, addr, poolName, fenceName string, ssa bool) error {
	pvcBody, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      "ark-fence-probe-" + poolName,
			"namespace": "ark-images",
		},
		"spec": map[string]any{
			"accessModes":      []string{"ReadWriteOnce"},
			"storageClassName": poolName,
			"resources":        map[string]any{"requests": map[string]any{"storage": "1Gi"}},
		},
	})
	method := http.MethodPost
	rawURL := "https://" + addr + "/api/v1/namespaces/ark-images/persistentvolumeclaims?dryRun=All"
	contentType := "application/json"
	if ssa {
		method = http.MethodPatch
		rawURL = "https://" + addr + "/api/v1/namespaces/ark-images/persistentvolumeclaims/ark-fence-probe-" + poolName + "?dryRun=All&fieldManager=ark-fence-probe"
		contentType = "application/apply-patch+yaml"
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(pvcBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode == http.StatusForbidden && strings.Contains(string(raw), fenceName) {
		return nil
	}
	return fmt.Errorf("endpoint %s %s probe returned HTTP %d: %s", addr, method, resp.StatusCode, strings.TrimSpace(string(raw)))
}

func (k *KubeFenceClusterClient) ScrapeAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline) ([]EndpointScrape, error) {
	podByIP, err := k.listAPIServerMirrorPods(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]EndpointScrape, 0, len(baseline.Endpoints))
	for _, ep := range baseline.Endpoints {
		pod, ok := podByIP[ep.NodeIP]
		if !ok {
			return nil, fmt.Errorf("kube-apiserver pod missing on %s", ep.NodeIP)
		}
		snap, err := k.scrapeSingleEndpointMetrics(ctx, ep.Address)
		if err != nil {
			return nil, err
		}
		out = append(out, EndpointScrape{
			Address:      ep.Address,
			PodUID:       string(pod.UID),
			RestartCount: apiServerRestartCount(pod),
			Metrics:      snap,
		})
	}
	return out, nil
}

func (k *KubeFenceClusterClient) scrapeSingleEndpointMetrics(ctx context.Context, addr string) (*APIServerMetricsSnapshot, error) {
	client, bearer, err := k.directEndpointHTTPClient(addr)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics HTTP %d", resp.StatusCode)
	}
	return ParseAPIServerMetrics(io.LimitReader(resp.Body, 16*1024*1024))
}

func (k *KubeFenceClusterClient) directEndpointHTTPClient(addr string) (*http.Client, string, error) {
	cfg := k.restConfig
	var caPool *x509.CertPool
	if len(cfg.CAData) > 0 || cfg.CAFile != "" {
		caPool = x509.NewCertPool()
		caBytes := cfg.CAData
		if len(caBytes) == 0 && cfg.CAFile != "" {
			var err error
			caBytes, err = os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, "", err
			}
		}
		caPool.AppendCertsFromPEM(caBytes)
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            caPool,
		ServerName:         "kubernetes.default.svc",
		InsecureSkipVerify: cfg.Insecure,
	}
	if len(cfg.CertData) > 0 && len(cfg.KeyData) > 0 {
		cert, err := tls.X509KeyPair(cfg.CertData, cfg.KeyData)
		if err == nil {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}
	bearer := cfg.BearerToken
	if bearer == "" && cfg.BearerTokenFile != "" {
		if b, err := os.ReadFile(cfg.BearerTokenFile); err == nil {
			bearer = strings.TrimSpace(string(b))
		}
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}, bearer, nil
}

func (k *KubeFenceClusterClient) UncachedListPVCs(ctx context.Context) ([]PVCStatusSummary, error) {
	list, err := k.kube.CoreV1().PersistentVolumeClaims("").List(ctx, metav1.ListOptions{ResourceVersion: ""})
	if err != nil {
		return nil, err
	}
	out := make([]PVCStatusSummary, 0, len(list.Items))
	for _, pvc := range list.Items {
		sc := ""
		if pvc.Spec.StorageClassName != nil {
			sc = *pvc.Spec.StorageClassName
		}
		out = append(out, PVCStatusSummary{
			Namespace:        pvc.Namespace,
			Name:             pvc.Name,
			StorageClassName: sc,
			Phase:            pvc.Status.Phase,
			Terminating:      pvc.DeletionTimestamp != nil,
		})
	}
	return out, nil
}

func (k *KubeFenceClusterClient) LiveStorageClassExists(ctx context.Context, poolName string) (bool, *StorageClassSummary, error) {
	sc, err := k.kube.StorageV1().StorageClasses().Get(ctx, poolName, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil, nil
		}
		return false, nil, err
	}
	isDef := sc.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
		sc.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true"
	return true, &StorageClassSummary{
		Name:        sc.Name,
		Default:     isDef,
		Annotations: sc.Annotations,
	}, nil
}

func (k *KubeFenceClusterClient) DeleteLiveStorageClass(ctx context.Context, poolName string) error {
	err := k.kube.StorageV1().StorageClasses().Delete(ctx, poolName, metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (k *KubeFenceClusterClient) ListPoolFences(ctx context.Context) ([]FenceObjectSummary, error) {
	list, err := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{
		LabelSelector:   LabelPoolFence,
		ResourceVersion: "",
	})
	if err != nil {
		return nil, err
	}
	out := make([]FenceObjectSummary, 0, len(list.Items))
	for _, vap := range list.Items {
		pool := vap.Labels[LabelPoolFence]
		if pool == "" {
			continue
		}
		_, isTomb := vap.Labels[LabelPoolTombstone]
		_, isRes := vap.Labels[LabelPoolCreateReserve]
		out = append(out, FenceObjectSummary{
			PoolName:    pool,
			IsTombstone: isTomb,
			IsReserved:  isRes,
		})
	}
	return out, nil
}

func (k *KubeFenceClusterClient) UpsertSecret(ctx context.Context, namespace, name string, data map[string][]byte) error {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Labels:      map[string]string{LabelManagedByArk: "true"},
			Annotations: map[string]string{AnnotationFluxPrune: "disabled"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	client := k.kube.CoreV1().Secrets(namespace)
	if existing, err := client.Get(ctx, name, metav1.GetOptions{}); err == nil {
		sec.ResourceVersion = existing.ResourceVersion
		_, err = client.Update(ctx, sec, metav1.UpdateOptions{})
		return err
	} else if apierrors.IsNotFound(err) {
		_, err = client.Create(ctx, sec, metav1.CreateOptions{})
		return err
	} else {
		return err
	}
}

func (k *KubeFenceClusterClient) DeleteSecret(ctx context.Context, namespace, name string) error {
	err := k.kube.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (k *KubeFenceClusterClient) VerifyProbeTokenAndPod(ctx context.Context, bearerToken, reqNodeName string) (*VerifiedProbePod, error) {
	if k.kube == nil {
		return nil, errors.New("kubernetes client unavailable for TokenReview")
	}
	tr, err := k.kube.AuthenticationV1().TokenReviews().Create(ctx, &authnv1.TokenReview{
		Spec: authnv1.TokenReviewSpec{
			Token:     strings.TrimSpace(bearerToken),
			Audiences: []string{"ark-disk-probe"},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	if !tr.Status.Authenticated {
		return nil, errors.New("unauthenticated probe token")
	}
	podNames := tr.Status.User.Extra["authentication.kubernetes.io/pod-name"]
	podUIDs := tr.Status.User.Extra["authentication.kubernetes.io/pod-uid"]
	if len(podNames) == 0 || len(podUIDs) == 0 {
		return nil, errors.New("probe token missing pod identity claims")
	}
	podName := podNames[0]
	tokenPodUID := podUIDs[0]

	pod, err := k.kube.CoreV1().Pods("ark-system").Get(ctx, podName, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return nil, err
	}
	if pod.UID != types.UID(tokenPodUID) {
		return nil, errors.New("probe pod UID mismatch")
	}
	if pod.Spec.ServiceAccountName != "ark-disk-probe" {
		return nil, errors.New("probe pod ServiceAccountName mismatch")
	}
	if pod.DeletionTimestamp != nil {
		return nil, errors.New("probe pod is terminating")
	}
	if pod.Spec.NodeName != reqNodeName {
		return nil, fmt.Errorf("probe pod node %q does not match reported node %q", pod.Spec.NodeName, reqNodeName)
	}
	return &VerifiedProbePod{
		PodName:  pod.Name,
		PodUID:   string(pod.UID),
		PodIP:    pod.Status.PodIP,
		NodeName: pod.Spec.NodeName,
	}, nil
}

func isNodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func nodeInternalIP(n *corev1.Node) string {
	for _, a := range n.Status.Addresses {
		if a.Type == corev1.NodeInternalIP && a.Address != "" {
			return a.Address
		}
	}
	return ""
}

func isPodReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func apiServerRestartCount(p *corev1.Pod) int32 {
	var total int32
	for _, cs := range p.Status.ContainerStatuses {
		total += cs.RestartCount
	}
	return total
}

func containerRunningStart(p *corev1.Pod) time.Time {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Running != nil {
			return cs.State.Running.StartedAt.Time
		}
	}
	return time.Time{}
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
