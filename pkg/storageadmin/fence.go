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
	"path"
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
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	PoolFencePrefix           = "ark-pvc-fence-"
	LabelPoolFence            = "ark.cloud/pool-fence"
	LabelPoolCreateReserve    = "ark.cloud/pool-create-reservation"
	LabelPoolTombstone        = "ark.cloud/pool-tombstone"
	LabelFenceOwner           = "ark.cloud/fence-owner"
	LabelSecretPool           = "ark.cloud/storage-pool"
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

	rePoolName              = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	maxMetricsResponseBytes = int64(16 * 1024 * 1024)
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

func BuildPoolFenceObjects(poolName string, isTombstone bool, ownerToken string) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
	failPolicy := admissionv1.Fail
	namespacedScope := admissionv1.NamespacedScope
	fenceName := PoolFenceName(poolName)

	labels := map[string]string{
		LabelManagedByArk: "true",
		LabelPoolFence:    poolName,
	}
	bindLabels := map[string]string{
		LabelManagedByArk: "true",
		LabelPoolFence:    poolName,
	}
	if isTombstone {
		labels[LabelPoolTombstone] = poolName
		bindLabels[LabelPoolTombstone] = poolName
	} else {
		labels[LabelPoolCreateReserve] = poolName
		bindLabels[LabelPoolCreateReserve] = poolName
		if trimmed := strings.TrimSpace(ownerToken); trimmed != "" {
			labels[LabelFenceOwner] = trimmed
			bindLabels[LabelFenceOwner] = trimmed
		}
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
			Name:        fenceName,
			Labels:      bindLabels,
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
	Provisioner      string
	Phase            corev1.PersistentVolumeClaimPhase
	Terminating      bool
}

type StorageClassSummary struct {
	Name            string
	UID             types.UID
	ResourceVersion string
	Provisioner     string
	Default         bool
	Labels          map[string]string
	Annotations     map[string]string
}

type PoolFenceRef struct {
	PolicyUID   types.UID
	BindingUID  types.UID
	IsTombstone bool
	Owner       string
}

func (r PoolFenceRef) HasPolicyUID() bool {
	return r.PolicyUID != ""
}

func (r PoolFenceRef) Valid() bool {
	return r.PolicyUID != "" && r.BindingUID != ""
}

type FenceObjectSummary struct {
	PoolName          string
	IsTombstone       bool
	IsReserved        bool
	UID               types.UID
	BindingUID        types.UID
	Owner             string
	CreationTimestamp time.Time
}

type VerifiedProbePod struct {
	PodName  string
	PodUID   string
	PodIP    string
	NodeName string
}

type FenceClusterClient interface {
	VerifyQuiescenceScopeAndCaptureBaseline(ctx context.Context) (*QuiescenceScopeBaseline, error)
	InstallPoolFence(ctx context.Context, poolName string, isTombstone bool, ownerToken string) (PoolFenceRef, error)
	DeletePoolFenceIfUID(ctx context.Context, poolName string, expected PoolFenceRef) error
	VerifyPoolFence(ctx context.Context, poolName string, expected PoolFenceRef) error
	DryRunFenceAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline, poolName string) error
	ScrapeAllEndpoints(ctx context.Context, baseline *QuiescenceScopeBaseline) ([]EndpointScrape, error)
	UncachedListPVCs(ctx context.Context) ([]PVCStatusSummary, error)
	LiveStorageClassExists(ctx context.Context, poolName string) (bool, *StorageClassSummary, error)
	DeleteLiveStorageClass(ctx context.Context, poolName string, expectedUID types.UID, expectedResourceVersion string) error
	ListPoolFences(ctx context.Context) ([]FenceObjectSummary, error)
	CreateManagedSecret(ctx context.Context, namespace, name, poolName string, data map[string][]byte) (types.UID, error)
	DeleteManagedSecretByUID(ctx context.Context, namespace, name, poolName string, expectedUID types.UID) error
	DeleteCurrentPoolManagedSecret(ctx context.Context, namespace, name, poolName string) error
	VerifyProbeTokenAndPod(ctx context.Context, bearerToken, reqNodeName string) (*VerifiedProbePod, error)
	VerifyBackendWorkloadReady(ctx context.Context, backendID string) error
}

type FluxStorageInfraConvergence struct {
	Ready                bool
	Suspended            bool
	Generation           int64
	ObservedGeneration   int64
	GitRevisionSHA       string
	AppliedRevisionSHA   string
	AttemptedRevisionSHA string
}

type HelmReleaseUninstallManager interface {
	PreflightHelmReleaseUninstall(ctx context.Context, spec BackendSpec) error
	HasLiveHelmRelease(ctx context.Context, spec BackendSpec) (bool, error)
	ReadFluxStorageInfraConvergence(ctx context.Context) (*FluxStorageInfraConvergence, error)
	CleanupOrphanedDisabledHelmRelease(ctx context.Context, spec BackendSpec) error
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
	ownerToken string,
	cb QuiescenceCallbacks,
) (PoolFenceRef, error) {
	if client == nil {
		return PoolFenceRef{}, fmt.Errorf("%w: Kubernetes fence client unavailable", ErrPoolQuiescenceUnsupported)
	}
	baseline, err := client.VerifyQuiescenceScopeAndCaptureBaseline(ctx)
	if err != nil {
		return PoolFenceRef{}, err
	}
	return activateAndVerifyPoolFenceWithBaseline(ctx, client, baseline, poolName, pollTimeout, isTombstone, ownerToken, cb)
}

func activateAndVerifyPoolFenceWithBaseline(
	ctx context.Context,
	client FenceClusterClient,
	baseline *QuiescenceScopeBaseline,
	poolName string,
	pollTimeout time.Duration,
	isTombstone bool,
	ownerToken string,
	cb QuiescenceCallbacks,
) (PoolFenceRef, error) {
	if client == nil || baseline == nil {
		return PoolFenceRef{}, fmt.Errorf("%w: Kubernetes fence client or baseline unavailable", ErrPoolQuiescenceUnsupported)
	}
	if pollTimeout <= 0 {
		pollTimeout = DefaultFencePollTimeout
	}
	fenceRef, err := client.InstallPoolFence(ctx, poolName, isTombstone, ownerToken)
	if err != nil {
		return PoolFenceRef{}, err
	}
	if cb.OnFencePartial != nil {
		cb.OnFencePartial()
	}
	if err := client.DryRunFenceAllEndpoints(ctx, baseline, poolName); err != nil {
		return fenceRef, fmt.Errorf("%w: %v", ErrAPIServerFencePropagation, err)
	}
	if cb.OnAllEnforced != nil {
		cb.OnAllEnforced()
	}

	if err := observeFenceInFlightZero(ctx, client, baseline, pollTimeout, cb); err != nil {
		return fenceRef, err
	}
	if cb.OnInFlightZero != nil {
		cb.OnInFlightZero()
	}

	if err := verifyFenceQuiesced(ctx, client, baseline); err != nil {
		return fenceRef, err
	}
	if cb.OnQuiesced != nil {
		cb.OnQuiesced()
	}
	return fenceRef, nil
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
	kube               kubernetes.Interface
	dyn                dynamic.Interface
	restConfig         *rest.Config
	propWindow         time.Duration
	fluxNamespace      string
	fluxSourceName     string
	storageInfraKSName string
}

func (k *KubeFenceClusterClient) WithFluxConvergenceTarget(fluxNamespace, sourceName, storageInfraKSName string) *KubeFenceClusterClient {
	if k == nil {
		return nil
	}
	if v := strings.TrimSpace(fluxNamespace); v != "" {
		k.fluxNamespace = v
	}
	if v := strings.TrimSpace(sourceName); v != "" {
		k.fluxSourceName = v
	}
	if v := strings.TrimSpace(storageInfraKSName); v != "" {
		k.storageInfraKSName = v
	}
	return k
}

func (k *KubeFenceClusterClient) fluxNamespaceOrDefault() string {
	if k != nil && strings.TrimSpace(k.fluxNamespace) != "" {
		return strings.TrimSpace(k.fluxNamespace)
	}
	return defaultFluxNamespace
}

func (k *KubeFenceClusterClient) fluxSourceNameOrDefault() string {
	if k != nil && strings.TrimSpace(k.fluxSourceName) != "" {
		return strings.TrimSpace(k.fluxSourceName)
	}
	return defaultFluxSourceName
}

func (k *KubeFenceClusterClient) storageInfraKSNameOrDefault() string {
	if k != nil && strings.TrimSpace(k.storageInfraKSName) != "" {
		return strings.TrimSpace(k.storageInfraKSName)
	}
	return defaultFluxStorageInfraKSName
}

func NewKubeFenceClusterClient(kube kubernetes.Interface, restConfig *rest.Config) *KubeFenceClusterClient {
	return &KubeFenceClusterClient{
		kube:       kube,
		restConfig: restConfig,
		propWindow: DefaultFencePropTimeout,
	}
}

func NewKubeFenceClusterClientWithDynamic(kube kubernetes.Interface, dyn dynamic.Interface, restConfig *rest.Config) *KubeFenceClusterClient {
	return &KubeFenceClusterClient{
		kube:       kube,
		dyn:        dyn,
		restConfig: restConfig,
		propWindow: DefaultFencePropTimeout,
	}
}

func (k *KubeFenceClusterClient) discoverControlPlaneEndpoints(ctx context.Context) (map[string]string, map[string]*corev1.Pod, error) {
	nodes, err := k.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: ""})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: list nodes: %v", ErrPoolQuiescenceUnsupported, err)
	}
	cpNodeIPs := make(map[string]bool)
	for _, n := range nodes.Items {
		if _, isCP := n.Labels["node-role.kubernetes.io/control-plane"]; !isCP {
			continue
		}
		if !isNodeReady(&n) {
			return nil, nil, fmt.Errorf("%w: control-plane node %s not Ready", ErrPoolQuiescenceUnsupported, n.Name)
		}
		ip := nodeInternalIP(&n)
		if ip == "" {
			return nil, nil, fmt.Errorf("%w: control-plane node %s missing InternalIP", ErrPoolQuiescenceUnsupported, n.Name)
		}
		cpNodeIPs[ip] = true
	}
	if len(cpNodeIPs) == 0 {
		return nil, nil, fmt.Errorf("%w: zero Ready control-plane nodes", ErrPoolQuiescenceUnsupported)
	}

	epSlices, err := k.kube.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
		LabelSelector:   "kubernetes.io/service-name=kubernetes",
		ResourceVersion: "",
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: list kubernetes EndpointSlices: %v", ErrPoolQuiescenceUnsupported, err)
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
			if (ep.Conditions.Ready != nil && !*ep.Conditions.Ready) ||
				(ep.Conditions.Terminating != nil && *ep.Conditions.Terminating) {
				return nil, nil, fmt.Errorf("%w: non-ready or terminating kubernetes EndpointSlice endpoint", ErrPoolQuiescenceUnsupported)
			}
			for _, addr := range ep.Addresses {
				sliceAddrs[net.JoinHostPort(addr, strconv.Itoa(int(port)))] = addr
			}
		}
	}

	epObj, err := k.kube.CoreV1().Endpoints("default").Get(ctx, "kubernetes", metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: get default/kubernetes Endpoints: %v", ErrPoolQuiescenceUnsupported, err)
	}
	epAddrs := make(map[string]string)
	for _, sub := range epObj.Subsets {
		if len(sub.NotReadyAddresses) > 0 {
			return nil, nil, fmt.Errorf("%w: default/kubernetes Endpoints has %d not-ready addresses", ErrPoolQuiescenceUnsupported, len(sub.NotReadyAddresses))
		}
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
		return nil, nil, fmt.Errorf("%w: EndpointSlice (%d), Endpoints (%d), and control-plane Nodes (%d) mismatch", ErrPoolQuiescenceUnsupported, len(sliceAddrs), len(epAddrs), len(cpNodeIPs))
	}
	for addr, ip := range sliceAddrs {
		if _, ok := epAddrs[addr]; !ok || !cpNodeIPs[ip] {
			return nil, nil, fmt.Errorf("%w: endpoint %s not 1:1 with Ready control-plane nodes", ErrPoolQuiescenceUnsupported, addr)
		}
	}

	podByIP, err := k.listAPIServerMirrorPods(ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(podByIP) != len(cpNodeIPs) {
		return nil, nil, fmt.Errorf("%w: kube-apiserver mirror pods (%d) != control-plane nodes (%d)", ErrPoolQuiescenceUnsupported, len(podByIP), len(cpNodeIPs))
	}
	for ip := range cpNodeIPs {
		if _, ok := podByIP[ip]; !ok {
			return nil, nil, fmt.Errorf("%w: missing Ready kube-apiserver pod on %s", ErrPoolQuiescenceUnsupported, ip)
		}
	}
	return sliceAddrs, podByIP, nil
}

func (k *KubeFenceClusterClient) VerifyQuiescenceScopeAndCaptureBaseline(ctx context.Context) (*QuiescenceScopeBaseline, error) {
	if k.kube == nil || k.restConfig == nil {
		return nil, fmt.Errorf("%w: Kubernetes restConfig unavailable", ErrPoolQuiescenceUnsupported)
	}
	if err := k.verifyFlowSchema(ctx); err != nil {
		return nil, err
	}

	sliceAddrs, podByIP, err := k.discoverControlPlaneEndpoints(ctx)
	if err != nil {
		return nil, err
	}

	var addrs []string
	for addr := range sliceAddrs {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	baseline := &QuiescenceScopeBaseline{Endpoints: make([]APIServerEndpointBaseline, 0, len(addrs))}
	for _, addr := range addrs {
		ip := sliceAddrs[addr]
		pod := podByIP[ip]
		if err := checkAPIServerRestartContinuity(ctx, k.kube, len(podByIP), pod); err != nil {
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
	plc, err := k.kube.FlowcontrolV1().PriorityLevelConfigurations().Get(ctx, "ark-pvc-create", metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return fmt.Errorf("%w: get PriorityLevelConfiguration/ark-pvc-create: %v", ErrPoolQuiescenceUnsupported, err)
	}
	if plc.Spec.Type != flowcontrolv1.PriorityLevelEnablementLimited || plc.Spec.Limited == nil {
		return fmt.Errorf("%w: PriorityLevelConfiguration/ark-pvc-create must use Limited priority level", ErrPoolQuiescenceUnsupported)
	}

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
		if fs.Name == "exempt" {
			if fs.Spec.PriorityLevelConfiguration.Name != "exempt" {
				return fmt.Errorf("%w: exempt FlowSchema targets unexpected priority level %q", ErrPoolQuiescenceUnsupported, fs.Spec.PriorityLevelConfiguration.Name)
			}
			for _, cond := range fs.Status.Conditions {
				if cond.Type == flowcontrolv1.FlowSchemaConditionDangling && cond.Status == flowcontrolv1.ConditionTrue {
					return fmt.Errorf("%w: exempt FlowSchema is Dangling", ErrPoolQuiescenceUnsupported)
				}
			}
			continue
		}
		if fs.Spec.MatchingPrecedence <= 3 {
			for _, rule := range fs.Spec.Rules {
				if resourceRulesMayMatchPVCWrite(rule.ResourceRules) {
					return fmt.Errorf("%w: competing FlowSchema %s at matchingPrecedence %d matches PVC writes", ErrPoolQuiescenceUnsupported, fs.Name, fs.Spec.MatchingPrecedence)
				}
			}
		}
	}
	if target == nil || target.Spec.MatchingPrecedence != 3 {
		return fmt.Errorf("%w: FlowSchema/ark-pvc-create missing or matchingPrecedence != 3", ErrPoolQuiescenceUnsupported)
	}
	if target.Spec.PriorityLevelConfiguration.Name != "ark-pvc-create" {
		return fmt.Errorf("%w: FlowSchema/ark-pvc-create must target PriorityLevelConfiguration/ark-pvc-create, got %q", ErrPoolQuiescenceUnsupported, target.Spec.PriorityLevelConfiguration.Name)
	}
	for _, cond := range target.Status.Conditions {
		if cond.Type == flowcontrolv1.FlowSchemaConditionDangling && cond.Status == flowcontrolv1.ConditionTrue {
			return fmt.Errorf("%w: FlowSchema/ark-pvc-create is Dangling", ErrPoolQuiescenceUnsupported)
		}
	}
	for _, rule := range target.Spec.Rules {
		if flowSchemaRuleCoversAllSubjects(rule.Subjects) && flowSchemaRuleCoversPVCCreateAndPatch(rule.ResourceRules) {
			return nil
		}
	}
	return fmt.Errorf("%w: FlowSchema/ark-pvc-create must match all authenticated+unauthenticated subjects, all namespaces, and persistentvolumeclaims create+patch", ErrPoolQuiescenceUnsupported)
}

func flowSchemaRuleCoversAllSubjects(subjects []flowcontrolv1.Subject) bool {
	hasAuth, hasUnauth := false, false
	for _, sub := range subjects {
		if sub.Kind != flowcontrolv1.SubjectKindGroup || sub.Group == nil {
			continue
		}
		switch sub.Group.Name {
		case "system:authenticated":
			hasAuth = true
		case "system:unauthenticated":
			hasUnauth = true
		case "*":
			return true
		}
	}
	return hasAuth && hasUnauth
}

func resourceRulesMayMatchPVCWrite(rules []flowcontrolv1.ResourcePolicyRule) bool {
	for _, rr := range rules {
		if rr.ClusterScope && len(rr.Namespaces) == 0 {
			continue
		}
		groupMatch := containsString(rr.APIGroups, "") || containsString(rr.APIGroups, "*")
		resMatch := containsString(rr.Resources, "persistentvolumeclaims") || containsString(rr.Resources, "*")
		verbMatch := containsString(rr.Verbs, "create") || containsString(rr.Verbs, "patch") || containsString(rr.Verbs, "*")
		if groupMatch && resMatch && verbMatch {
			return true
		}
	}
	return false
}

func flowSchemaRuleCoversPVCCreateAndPatch(resourceRules []flowcontrolv1.ResourcePolicyRule) bool {
	hasCreate, hasPatch := false, false
	for _, rr := range resourceRules {
		if rr.ClusterScope {
			continue
		}
		if !containsString(rr.APIGroups, "") && !containsString(rr.APIGroups, "*") {
			continue
		}
		if !containsString(rr.Resources, "persistentvolumeclaims") && !containsString(rr.Resources, "*") {
			continue
		}
		if !containsString(rr.Namespaces, "*") {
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
	return hasCreate && hasPatch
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

func (k *KubeFenceClusterClient) InstallPoolFence(ctx context.Context, poolName string, isTombstone bool, ownerToken string) (PoolFenceRef, error) {
	vap, binding := BuildPoolFenceObjects(poolName, isTombstone, ownerToken)
	vapClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	bindClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()

	createdVAP, err := vapClient.Create(ctx, vap, metav1.CreateOptions{})
	if err != nil {
		return PoolFenceRef{}, err
	}
	if createdVAP.UID == "" {
		return PoolFenceRef{}, errors.New("created pool fence missing UID")
	}
	createdBind, err := bindClient.Create(ctx, binding, metav1.CreateOptions{})
	if err != nil {
		uid := createdVAP.UID
		_ = vapClient.Delete(context.Background(), createdVAP.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid},
		})
		return PoolFenceRef{}, err
	}
	if createdBind.UID == "" {
		uid := createdVAP.UID
		_ = vapClient.Delete(context.Background(), createdVAP.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid},
		})
		return PoolFenceRef{}, errors.New("created pool fence binding missing UID")
	}
	return PoolFenceRef{
		PolicyUID:   createdVAP.UID,
		BindingUID:  createdBind.UID,
		IsTombstone: isTombstone,
		Owner:       strings.TrimSpace(ownerToken),
	}, nil
}

func isEmptyLabelSelector(sel *metav1.LabelSelector) bool {
	return sel == nil || (len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0)
}

func verifyFenceOwnershipLabels(got map[string]string, poolName string, want map[string]string) error {
	if got[LabelManagedByArk] != "true" || got[LabelPoolFence] != poolName {
		return fmt.Errorf("fence %s missing ark ownership labels", poolName)
	}
	if got[LabelPoolTombstone] != want[LabelPoolTombstone] || got[LabelPoolCreateReserve] != want[LabelPoolCreateReserve] {
		return fmt.Errorf("fence %s lifecycle label mismatch", poolName)
	}
	if wantOwner := want[LabelFenceOwner]; wantOwner != "" && got[LabelFenceOwner] != wantOwner {
		return fmt.Errorf("fence %s owner mismatch (%q != %q)", poolName, got[LabelFenceOwner], wantOwner)
	}
	return nil
}

func hasExactCreateAndUpdateOps(ops []admissionv1.OperationType) bool {
	if len(ops) != 2 {
		return false
	}
	hasCreate, hasUpdate := false, false
	for _, op := range ops {
		switch op {
		case admissionv1.Create:
			hasCreate = true
		case admissionv1.Update:
			hasUpdate = true
		}
	}
	return hasCreate && hasUpdate
}

func verifyFencePolicySpec(vap, wantVAP *admissionv1.ValidatingAdmissionPolicy, fenceName string) error {
	if vap.Spec.FailurePolicy == nil || *vap.Spec.FailurePolicy != admissionv1.Fail {
		return fmt.Errorf("fence policy %s failurePolicy must be Fail", fenceName)
	}
	if vap.Spec.ParamKind != nil || len(vap.Spec.MatchConditions) != 0 {
		return fmt.Errorf("fence policy %s unexpected paramKind or matchConditions", fenceName)
	}
	mc := vap.Spec.MatchConstraints
	if mc == nil {
		return fmt.Errorf("fence policy %s missing matchConstraints", fenceName)
	}
	if !isEmptyLabelSelector(mc.NamespaceSelector) || !isEmptyLabelSelector(mc.ObjectSelector) || len(mc.ExcludeResourceRules) != 0 {
		return fmt.Errorf("fence policy %s matchConstraints scope narrowed", fenceName)
	}
	if mc.MatchPolicy != nil && *mc.MatchPolicy != admissionv1.Equivalent {
		return fmt.Errorf("fence policy %s matchPolicy must be Equivalent", fenceName)
	}
	if len(mc.ResourceRules) != 1 {
		return fmt.Errorf("fence policy %s resourceRules count %d != 1", fenceName, len(mc.ResourceRules))
	}
	rule := mc.ResourceRules[0]
	if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" ||
		len(rule.APIVersions) != 1 || rule.APIVersions[0] != "v1" ||
		len(rule.Resources) != 1 || rule.Resources[0] != "persistentvolumeclaims" ||
		rule.Scope == nil || *rule.Scope != admissionv1.NamespacedScope ||
		len(rule.ResourceNames) != 0 ||
		!hasExactCreateAndUpdateOps(rule.Operations) {
		return fmt.Errorf("fence policy %s resourceRule modified", fenceName)
	}
	if len(vap.Spec.Validations) != 1 || vap.Spec.Validations[0].Expression != wantVAP.Spec.Validations[0].Expression {
		return fmt.Errorf("fence policy %s validation expression modified", fenceName)
	}
	return nil
}

func verifyFenceBindingSpec(binding *admissionv1.ValidatingAdmissionPolicyBinding, fenceName string) error {
	if binding.Spec.PolicyName != fenceName {
		return fmt.Errorf("fence binding %s policyName mismatch (%q != %q)", fenceName, binding.Spec.PolicyName, fenceName)
	}
	if binding.Spec.ParamRef != nil {
		return fmt.Errorf("fence binding %s unexpected paramRef", fenceName)
	}
	if len(binding.Spec.ValidationActions) != 1 || binding.Spec.ValidationActions[0] != admissionv1.Deny {
		return fmt.Errorf("fence binding %s validationActions must be [Deny]", fenceName)
	}
	if mr := binding.Spec.MatchResources; mr != nil {
		if !isEmptyLabelSelector(mr.NamespaceSelector) ||
			!isEmptyLabelSelector(mr.ObjectSelector) ||
			len(mr.ResourceRules) != 0 ||
			len(mr.ExcludeResourceRules) != 0 ||
			(mr.MatchPolicy != nil && *mr.MatchPolicy != admissionv1.Equivalent) {
			return fmt.Errorf("fence binding %s matchResources scope narrowed", fenceName)
		}
	}
	return nil
}

func (k *KubeFenceClusterClient) VerifyPoolFence(ctx context.Context, poolName string, expected PoolFenceRef) error {
	if !expected.Valid() {
		return errors.New("expected fence policy and binding UIDs are required")
	}
	fenceName := PoolFenceName(poolName)
	wantVAP, wantBind := BuildPoolFenceObjects(poolName, expected.IsTombstone, expected.Owner)

	vap, err := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, fenceName, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return err
	}
	if vap.UID != expected.PolicyUID || vap.DeletionTimestamp != nil {
		return fmt.Errorf("fence %s policy UID mismatch or terminating (%s != %s)", fenceName, vap.UID, expected.PolicyUID)
	}
	if err := verifyFenceOwnershipLabels(vap.Labels, poolName, wantVAP.Labels); err != nil {
		return err
	}
	if err := verifyFencePolicySpec(vap, wantVAP, fenceName); err != nil {
		return err
	}

	binding, err := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, fenceName, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		return err
	}
	if binding.UID != expected.BindingUID || binding.DeletionTimestamp != nil {
		return fmt.Errorf("fence %s binding UID mismatch or terminating (%s != %s)", fenceName, binding.UID, expected.BindingUID)
	}
	if err := verifyFenceOwnershipLabels(binding.Labels, poolName, wantBind.Labels); err != nil {
		return err
	}
	return verifyFenceBindingSpec(binding, fenceName)
}

func (k *KubeFenceClusterClient) DeletePoolFenceIfUID(ctx context.Context, poolName string, expected PoolFenceRef) error {
	if !expected.HasPolicyUID() {
		return errors.New("fence policy UID is required for deletion")
	}
	fenceName := PoolFenceName(poolName)
	wantVAP, wantBind := BuildPoolFenceObjects(poolName, expected.IsTombstone, expected.Owner)
	vapClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	bindClient := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()

	var bindErr error
	b, bGetErr := bindClient.Get(ctx, fenceName, metav1.GetOptions{ResourceVersion: ""})
	if bGetErr == nil {
		if expected.BindingUID != "" &&
			b.UID == expected.BindingUID &&
			b.Spec.PolicyName == fenceName &&
			verifyFenceOwnershipLabels(b.Labels, poolName, wantBind.Labels) == nil {
			bUID := expected.BindingUID
			if dErr := bindClient.Delete(ctx, fenceName, metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{UID: &bUID},
			}); dErr != nil && !apierrors.IsNotFound(dErr) {
				bindErr = dErr
			}
		} else {
			bindErr = fmt.Errorf("refusing to delete fence binding %s: UID or ownership mismatch (%s != %s)", fenceName, b.UID, expected.BindingUID)
		}
	} else if !apierrors.IsNotFound(bGetErr) {
		bindErr = bGetErr
	}

	existing, err := vapClient.Get(ctx, fenceName, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}
		return bindErr
	}
	if existing.UID != expected.PolicyUID {
		return fmt.Errorf("refusing to delete fence %s: UID mismatch (%s != %s)", fenceName, existing.UID, expected.PolicyUID)
	}
	if err := verifyFenceOwnershipLabels(existing.Labels, poolName, wantVAP.Labels); err != nil {
		return fmt.Errorf("refusing to delete fence %s: %v", fenceName, err)
	}
	pUID := expected.PolicyUID
	if err := vapClient.Delete(ctx, fenceName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &pUID},
	}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return bindErr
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
	if err := k.verifyFlowSchema(ctx); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAPIServerPVCWriteIndeterminate, err)
	}
	sliceAddrs, podByIP, err := k.discoverControlPlaneEndpoints(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAPIServerPVCWriteIndeterminate, err)
	}
	if len(sliceAddrs) != len(baseline.Endpoints) {
		return nil, fmt.Errorf("%w: control-plane endpoint set changed (%d != %d)", ErrAPIServerPVCWriteIndeterminate, len(sliceAddrs), len(baseline.Endpoints))
	}
	out := make([]EndpointScrape, 0, len(baseline.Endpoints))
	for _, ep := range baseline.Endpoints {
		if ip, ok := sliceAddrs[ep.Address]; !ok || ip != ep.NodeIP {
			return nil, fmt.Errorf("%w: baseline endpoint %s missing or moved", ErrAPIServerPVCWriteIndeterminate, ep.Address)
		}
		pod, ok := podByIP[ep.NodeIP]
		if !ok {
			return nil, fmt.Errorf("%w: kube-apiserver pod missing on %s", ErrAPIServerPVCWriteIndeterminate, ep.NodeIP)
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetricsResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxMetricsResponseBytes {
		return nil, fmt.Errorf("%w: /metrics response exceeded %d bytes", ErrAPIServerPVCWriteIndeterminate, maxMetricsResponseBytes)
	}
	return ParseAPIServerMetrics(bytes.NewReader(raw))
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
		prov := strings.TrimSpace(pvc.Annotations["volume.kubernetes.io/storage-provisioner"])
		if prov == "" {
			prov = strings.TrimSpace(pvc.Annotations["volume.beta.kubernetes.io/storage-provisioner"])
		}
		out = append(out, PVCStatusSummary{
			Namespace:        pvc.Namespace,
			Name:             pvc.Name,
			StorageClassName: sc,
			Provisioner:      prov,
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
		Name:            sc.Name,
		UID:             sc.UID,
		ResourceVersion: sc.ResourceVersion,
		Provisioner:     sc.Provisioner,
		Default:         isDef,
		Labels:          sc.Labels,
		Annotations:     sc.Annotations,
	}, nil
}

func (k *KubeFenceClusterClient) DeleteLiveStorageClass(ctx context.Context, poolName string, expectedUID types.UID, expectedResourceVersion string) error {
	trimmedRV := strings.TrimSpace(expectedResourceVersion)
	if expectedUID == "" || trimmedRV == "" {
		return fmt.Errorf("%w: StorageClass %q UID and resourceVersion preconditions are required for deletion", ErrInvalidStorageArg, poolName)
	}
	uid := expectedUID
	rv := trimmedRV
	return k.kube.StorageV1().StorageClasses().Delete(ctx, poolName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{
			UID:             &uid,
			ResourceVersion: &rv,
		},
	})
}

func (k *KubeFenceClusterClient) ListPoolFences(ctx context.Context) ([]FenceObjectSummary, error) {
	list, err := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{
		LabelSelector:   LabelPoolFence,
		ResourceVersion: "",
	})
	if err != nil {
		return nil, err
	}
	bindList, err := k.kube.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().List(ctx, metav1.ListOptions{
		LabelSelector:   LabelPoolFence,
		ResourceVersion: "",
	})
	if err != nil {
		return nil, err
	}
	bindByName := make(map[string]*admissionv1.ValidatingAdmissionPolicyBinding, len(bindList.Items))
	for i := range bindList.Items {
		b := &bindList.Items[i]
		bindByName[b.Name] = b
	}
	out := make([]FenceObjectSummary, 0, len(list.Items))
	for _, vap := range list.Items {
		pool := vap.Labels[LabelPoolFence]
		if pool == "" {
			continue
		}
		_, isTomb := vap.Labels[LabelPoolTombstone]
		_, isRes := vap.Labels[LabelPoolCreateReserve]
		var bindUID types.UID
		if b, ok := bindByName[vap.Name]; ok &&
			b.Labels[LabelManagedByArk] == "true" &&
			b.Labels[LabelPoolFence] == pool &&
			b.Spec.PolicyName == vap.Name &&
			(vap.Labels[LabelFenceOwner] == "" || b.Labels[LabelFenceOwner] == vap.Labels[LabelFenceOwner]) {
			bindUID = b.UID
		}
		out = append(out, FenceObjectSummary{
			PoolName:          pool,
			IsTombstone:       isTomb,
			IsReserved:        isRes,
			UID:               vap.UID,
			BindingUID:        bindUID,
			Owner:             vap.Labels[LabelFenceOwner],
			CreationTimestamp: vap.CreationTimestamp.Time,
		})
	}
	return out, nil
}

func (k *KubeFenceClusterClient) CreateManagedSecret(ctx context.Context, namespace, name, poolName string, data map[string][]byte) (types.UID, error) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				LabelManagedByArk: "true",
				LabelSecretPool:   poolName,
			},
			Annotations: map[string]string{AnnotationFluxPrune: "disabled"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	created, err := k.kube.CoreV1().Secrets(namespace).Create(ctx, sec, metav1.CreateOptions{})
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			return "", fmt.Errorf("%w: secret %s/%s already exists", ErrPoolAlreadyExists, namespace, name)
		}
		return "", err
	}
	if created.UID == "" {
		return "", errors.New("created managed secret missing UID")
	}
	return created.UID, nil
}

func (k *KubeFenceClusterClient) DeleteManagedSecretByUID(ctx context.Context, namespace, name, poolName string, expectedUID types.UID) error {
	if strings.TrimSpace(string(expectedUID)) == "" {
		return fmt.Errorf("refusing to delete secret %s/%s: expected UID is required", namespace, name)
	}
	client := k.kube.CoreV1().Secrets(namespace)
	existing, err := client.Get(ctx, name, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if existing.Labels[LabelManagedByArk] != "true" || existing.Labels[LabelSecretPool] != poolName {
		return fmt.Errorf("refusing to delete unmanaged secret %s/%s", namespace, name)
	}
	if existing.UID == "" {
		return fmt.Errorf("refusing to delete secret %s/%s: existing secret missing UID", namespace, name)
	}
	if existing.UID != expectedUID {
		return fmt.Errorf("refusing to delete secret %s/%s: UID mismatch (%s != %s)", namespace, name, existing.UID, expectedUID)
	}
	uid := expectedUID
	err = client.Delete(ctx, name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (k *KubeFenceClusterClient) DeleteCurrentPoolManagedSecret(ctx context.Context, namespace, name, poolName string) error {
	client := k.kube.CoreV1().Secrets(namespace)
	existing, err := client.Get(ctx, name, metav1.GetOptions{ResourceVersion: ""})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if existing.Labels[LabelManagedByArk] != "true" || existing.Labels[LabelSecretPool] != poolName {
		return fmt.Errorf("refusing to delete unmanaged secret %s/%s", namespace, name)
	}
	uid := existing.UID
	if uid == "" {
		return fmt.Errorf("refusing to delete secret %s/%s: existing secret missing UID", namespace, name)
	}
	err = client.Delete(ctx, name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (k *KubeFenceClusterClient) dynamicClient() (dynamic.Interface, error) {
	if k.dyn != nil {
		return k.dyn, nil
	}
	if k.restConfig != nil && k.restConfig.Host != "" {
		return dynamic.NewForConfig(k.restConfig)
	}
	return nil, errors.New("dynamic Kubernetes client unavailable")
}

func (k *KubeFenceClusterClient) VerifyBackendWorkloadReady(ctx context.Context, backendID string) error {
	switch backendID {
	case "longhorn":
		dyn, err := k.dynamicClient()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBackendNotReady, err)
		}
		list, err := dyn.Resource(schema.GroupVersionResource{
			Group: "longhorn.io", Version: "v1beta2", Resource: "nodes",
		}).Namespace("longhorn-system").List(ctx, metav1.ListOptions{ResourceVersion: ""})
		if err != nil {
			return fmt.Errorf("%w: query Longhorn nodes: %v", ErrBackendNotReady, err)
		}
		for _, item := range list.Items {
			specMap, _ := item.Object["spec"].(map[string]any)
			specDisks, _ := specMap["disks"].(map[string]any)
			statusMap, _ := item.Object["status"].(map[string]any)
			diskStatuses, _ := statusMap["diskStatus"].(map[string]any)
			for diskName, rawCfg := range specDisks {
				cfg, _ := rawCfg.(map[string]any)
				allow, _ := cfg["allowScheduling"].(bool)
				if !allow {
					continue
				}
				st, _ := diskStatuses[diskName].(map[string]any)
				if longhornDiskReady(st) {
					return nil
				}
			}
		}
		return fmt.Errorf("%w: zero ready schedulable Longhorn disks", ErrBackendNotReady)
	case "rook-ceph":
		dyn, err := k.dynamicClient()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBackendNotReady, err)
		}
		obj, err := dyn.Resource(schema.GroupVersionResource{
			Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters",
		}).Namespace("rook-ceph").Get(ctx, "rook-ceph", metav1.GetOptions{ResourceVersion: ""})
		if err != nil {
			return fmt.Errorf("%w: query CephCluster/rook-ceph: %v", ErrBackendNotReady, err)
		}
		if obj.GetDeletionTimestamp() != nil {
			return fmt.Errorf("%w: CephCluster/rook-ceph is terminating", ErrBackendNotReady)
		}
		if !cephClusterHasDevices(obj.Object) || !cephClusterReady(obj.Object) {
			return fmt.Errorf("%w: CephCluster/rook-ceph is not Ready with storage devices", ErrBackendNotReady)
		}
		if k.kube == nil {
			return fmt.Errorf("%w: Kubernetes client unavailable to verify rook-ceph RBD CSI pods", ErrBackendNotReady)
		}
		pods, err := k.kube.CoreV1().Pods("rook-ceph").List(ctx, metav1.ListOptions{ResourceVersion: ""})
		if err != nil {
			return fmt.Errorf("%w: list rook-ceph pods: %v", ErrBackendNotReady, err)
		}
		var readyOperator, readyProvisioner, readyNode, unreadyMatched int
		for i := range pods.Items {
			p := &pods.Items[i]
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			app := p.Labels["app"]
			switch {
			case app == "rook-ceph-operator" && podHasOwnerKind(p, "ReplicaSet"):
				if podIsReady(p) {
					readyOperator++
				} else {
					unreadyMatched++
				}
			case app == "csi-rbdplugin-provisioner" && podHasOwnerKind(p, "ReplicaSet"):
				if podIsReady(p) {
					readyProvisioner++
				} else {
					unreadyMatched++
				}
			case app == "csi-rbdplugin" && podHasOwnerKind(p, "DaemonSet"):
				if podIsReady(p) {
					readyNode++
				} else {
					unreadyMatched++
				}
			}
		}
		if readyOperator == 0 || readyProvisioner == 0 || readyNode == 0 || unreadyMatched > 0 {
			return fmt.Errorf("%w: rook-ceph RBD CSI driver pods not ready (operator=%d provisioner=%d node=%d unready=%d)", ErrBackendNotReady, readyOperator, readyProvisioner, readyNode, unreadyMatched)
		}
		return nil
	default:
		return nil
	}
}

func podHasOwnerKind(p *corev1.Pod, kind string) bool {
	if p == nil {
		return false
	}
	for _, ref := range p.OwnerReferences {
		if ref.Kind == kind {
			return true
		}
	}
	return false
}

func podIsReady(p *corev1.Pod) bool {
	if p == nil || p.DeletionTimestamp != nil {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func longhornDiskReady(st map[string]any) bool {
	if st == nil {
		return false
	}
	conds, _ := st["conditions"].([]any)
	hasReady, hasSched := false, false
	for _, raw := range conds {
		c, _ := raw.(map[string]any)
		t, _ := c["type"].(string)
		s, _ := c["status"].(string)
		if t == "Ready" && s == "True" {
			hasReady = true
		}
		if t == "Schedulable" && s == "True" {
			hasSched = true
		}
	}
	return hasReady && hasSched
}

func cephClusterHasDevices(obj map[string]any) bool {
	spec, _ := obj["spec"].(map[string]any)
	storage, _ := spec["storage"].(map[string]any)
	nodes, _ := storage["nodes"].([]any)
	for _, nRaw := range nodes {
		nm, _ := nRaw.(map[string]any)
		if devs, _ := nm["devices"].([]any); len(devs) > 0 {
			return true
		}
	}
	return false
}

func cephClusterReady(obj map[string]any) bool {
	status, _ := obj["status"].(map[string]any)
	phase, _ := status["phase"].(string)
	state, _ := status["state"].(string)
	return strings.EqualFold(phase, "Ready") || strings.EqualFold(state, "Created")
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

func (k *KubeFenceClusterClient) StampLegacyStoragePruneDisabled(ctx context.Context) error {
	if k == nil || (k.kube == nil && k.dyn == nil) {
		return errors.New("kubernetes client unavailable for legacy prune stamp")
	}
	patchPayload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				AnnotationFluxPrune: "disabled",
			},
		},
	})
	if err != nil {
		return err
	}
	if k.kube != nil {
		if _, pErr := k.kube.StorageV1().StorageClasses().Patch(
			ctx, "local-path", types.MergePatchType, patchPayload, metav1.PatchOptions{},
		); pErr != nil && !apierrors.IsNotFound(pErr) {
			return fmt.Errorf("stamp prune=disabled on StorageClass/local-path: %w", pErr)
		}
		if _, pErr := k.kube.CoreV1().ConfigMaps("local-path-storage").Patch(
			ctx, "local-path-config", types.MergePatchType, patchPayload, metav1.PatchOptions{},
		); pErr != nil && !apierrors.IsNotFound(pErr) {
			return fmt.Errorf("stamp prune=disabled on ConfigMap/local-path-storage/local-path-config: %w", pErr)
		}
	}
	if k.dyn != nil {
		hrGVR := schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
		targets := []struct {
			ns   string
			name string
		}{
			{ns: "csi-nfs", name: "csi-driver-nfs"},
			{ns: "democratic-csi", name: "democratic-csi"},
			{ns: "longhorn-system", name: "longhorn"},
			{ns: "rook-ceph", name: "rook-ceph"},
		}
		for _, t := range targets {
			if _, pErr := k.dyn.Resource(hrGVR).Namespace(t.ns).Patch(
				ctx, t.name, types.MergePatchType, patchPayload, metav1.PatchOptions{},
			); pErr != nil && !apierrors.IsNotFound(pErr) && !meta.IsNoMatchError(pErr) {
				return fmt.Errorf("stamp prune=disabled on HelmRelease/%s/%s: %w", t.ns, t.name, pErr)
			}
		}
	}
	return nil
}

type suspendedHelmReleaseState int

const (
	suspendedHelmReleaseAmbiguous suspendedHelmReleaseState = iota
	suspendedHelmReleaseNeverInstalled
	suspendedHelmReleaseInstalled
)

const (
	fluxPruneAnnotationJSONPointer = "/metadata/annotations/kustomize.toolkit.fluxcd.io~1prune"
	defaultFluxNamespace           = "flux-system"
	defaultFluxSourceName          = "ark-state-git"
	defaultFluxStorageInfraKSName  = "ark-storage-infra"
)

var (
	helmReleaseGVR       = schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	fluxGitRepositoryGVR = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	fluxKustomizationGVR = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
)

func parseFluxGitRevisionSHA(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	candidate := trimmed
	if idx := strings.LastIndex(trimmed, "@sha1:"); idx >= 0 {
		candidate = trimmed[idx+len("@sha1:"):]
	} else if strings.Contains(trimmed, "@") {
		return "", false
	}
	if len(candidate) != 40 {
		return "", false
	}
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return "", false
		}
	}
	return strings.ToLower(candidate), true
}

func verifyArkOwnedHelmRelease(u *unstructured.Unstructured, spec BackendSpec, expectedKSName, expectedKSNamespace string) error {
	if spec.ID == "" || spec.ID == "local-path" || spec.ChartName == "" {
		return fmt.Errorf("%w: invalid backend spec %q", ErrHelmReleaseNotArkManaged, spec.ID)
	}
	if strings.TrimSpace(expectedKSName) == "" {
		expectedKSName = defaultFluxStorageInfraKSName
	}
	if strings.TrimSpace(expectedKSNamespace) == "" {
		expectedKSNamespace = defaultFluxNamespace
	}
	labels := u.GetLabels()
	if labels[LabelManagedByArk] != "true" {
		return fmt.Errorf("%w: HelmRelease/%s/%s missing %s=true label", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, LabelManagedByArk)
	}
	if ksName := labels["kustomize.toolkit.fluxcd.io/name"]; ksName != expectedKSName {
		return fmt.Errorf("%w: HelmRelease/%s/%s kustomization label %q does not match %q", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, ksName, expectedKSName)
	}
	if ksNS := labels["kustomize.toolkit.fluxcd.io/namespace"]; ksNS != expectedKSNamespace {
		return fmt.Errorf("%w: HelmRelease/%s/%s kustomization namespace label %q does not match %q", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, ksNS, expectedKSNamespace)
	}
	chartName, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "chart")
	if err != nil || chartName != spec.ChartName {
		return fmt.Errorf("%w: HelmRelease/%s/%s chart %q does not match %q", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, chartName, spec.ChartName)
	}
	srcKind, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "sourceRef", "kind")
	if err != nil || srcKind != "HelmRepository" {
		return fmt.Errorf("%w: HelmRelease/%s/%s sourceRef.kind %q does not match HelmRepository", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, srcKind)
	}
	srcName, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "sourceRef", "name")
	if err != nil || srcName != spec.RepoName {
		return fmt.Errorf("%w: HelmRelease/%s/%s sourceRef.name %q does not match %q", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, srcName, spec.RepoName)
	}
	srcNS, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "sourceRef", "namespace")
	if err != nil || srcNS != defaultFluxNamespace {
		return fmt.Errorf("%w: HelmRelease/%s/%s sourceRef.namespace %q does not match %s", ErrHelmReleaseNotArkManaged, spec.Namespace, spec.ID, srcNS, defaultFluxNamespace)
	}
	return nil
}

func nestedInt64Flexible(obj map[string]any, fields ...string) (int64, bool, error) {
	val, found, err := unstructured.NestedFieldNoCopy(obj, fields...)
	if err != nil || !found || val == nil {
		return 0, false, err
	}
	switch v := val.(type) {
	case int64:
		return v, true, nil
	case int:
		return int64(v), true, nil
	case int32:
		return int64(v), true, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < math.MinInt64 || v > math.MaxInt64 {
			return 0, true, fmt.Errorf("non-integer float64 %v at %s", v, strings.Join(fields, "."))
		}
		return int64(v), true, nil
	default:
		return 0, true, fmt.Errorf("unexpected type %T at %s", val, strings.Join(fields, "."))
	}
}

func classifySuspendedHelmRelease(u *unstructured.Unstructured) (suspendedHelmReleaseState, string) {
	historyRaw, hasHistory, err := unstructured.NestedFieldNoCopy(u.Object, "status", "history")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.history"
	}
	var history []any
	if hasHistory && historyRaw != nil {
		list, ok := historyRaw.([]any)
		if !ok {
			return suspendedHelmReleaseAmbiguous, "status.history is not a list"
		}
		history = list
	}
	storageNS, _, err := unstructured.NestedString(u.Object, "status", "storageNamespace")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.storageNamespace"
	}
	helmChart, _, err := unstructured.NestedString(u.Object, "status", "helmChart")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.helmChart"
	}
	lastApplied, _, err := unstructured.NestedString(u.Object, "status", "lastAppliedRevision")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.lastAppliedRevision"
	}
	lastRelRev, _, err := nestedInt64Flexible(u.Object, "status", "lastReleaseRevision")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.lastReleaseRevision"
	}
	lastAttemptedRev, _, err := unstructured.NestedString(u.Object, "status", "lastAttemptedRevision")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.lastAttemptedRevision"
	}
	lastAttemptedAction, _, err := unstructured.NestedString(u.Object, "status", "lastAttemptedReleaseAction")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.lastAttemptedReleaseAction"
	}
	lastAttemptedGen, _, err := nestedInt64Flexible(u.Object, "status", "lastAttemptedGeneration")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.lastAttemptedGeneration"
	}
	failures, _, err := nestedInt64Flexible(u.Object, "status", "failures")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.failures"
	}
	installFailures, _, err := nestedInt64Flexible(u.Object, "status", "installFailures")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.installFailures"
	}
	upgradeFailures, _, err := nestedInt64Flexible(u.Object, "status", "upgradeFailures")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.upgradeFailures"
	}
	condsRaw, hasConds, err := unstructured.NestedFieldNoCopy(u.Object, "status", "conditions")
	if err != nil {
		return suspendedHelmReleaseAmbiguous, "invalid status.conditions"
	}
	var hasReleased, hasReady bool
	var releasedStatus, releasedReason, readyStatus, readyReason string
	if hasConds && condsRaw != nil {
		conds, ok := condsRaw.([]any)
		if !ok {
			return suspendedHelmReleaseAmbiguous, "status.conditions is not a list"
		}
		for _, item := range conds {
			c, ok := item.(map[string]any)
			if !ok {
				return suspendedHelmReleaseAmbiguous, "malformed status.conditions entry"
			}
			ct, _, err := unstructured.NestedString(c, "type")
			if err != nil {
				return suspendedHelmReleaseAmbiguous, "invalid condition type"
			}
			cs, _, err := unstructured.NestedString(c, "status")
			if err != nil {
				return suspendedHelmReleaseAmbiguous, "invalid condition status"
			}
			cr, _, err := unstructured.NestedString(c, "reason")
			if err != nil {
				return suspendedHelmReleaseAmbiguous, "invalid condition reason"
			}
			switch ct {
			case "Released":
				hasReleased = true
				releasedStatus = cs
				releasedReason = cr
			case "Ready":
				hasReady = true
				readyStatus = cs
				readyReason = cr
			}
		}
	}

	if len(history) == 0 {
		// WHY: Flux helm-controller v1.2.0 sets status.storageNamespace before NewConfigFactory and Helm actions, so storageNamespace alone cannot prove a release was installed.
		if strings.TrimSpace(storageNS) == "" &&
			strings.TrimSpace(helmChart) == "" &&
			strings.TrimSpace(lastApplied) == "" &&
			lastRelRev == 0 &&
			strings.TrimSpace(lastAttemptedRev) == "" &&
			strings.TrimSpace(lastAttemptedAction) == "" &&
			lastAttemptedGen == 0 &&
			failures == 0 &&
			installFailures == 0 &&
			upgradeFailures == 0 &&
			!hasReleased &&
			(!hasReady || strings.EqualFold(strings.TrimSpace(readyReason), "Suspended")) {
			return suspendedHelmReleaseNeverInstalled, ""
		}
		return suspendedHelmReleaseAmbiguous, "empty history with partial reconciliation or failure state"
	}

	var maxVersion int64
	var latestStatus, latestDeleted string
	for _, entry := range history {
		snap, ok := entry.(map[string]any)
		if !ok {
			return suspendedHelmReleaseAmbiguous, "malformed status.history entry"
		}
		ver, found, err := nestedInt64Flexible(snap, "version")
		if err != nil || !found || ver <= 0 {
			return suspendedHelmReleaseAmbiguous, "status.history entry missing positive integer version"
		}
		st, _, err := unstructured.NestedString(snap, "status")
		if err != nil {
			return suspendedHelmReleaseAmbiguous, "invalid status.history entry status"
		}
		del, _, err := unstructured.NestedString(snap, "deleted")
		if err != nil {
			return suspendedHelmReleaseAmbiguous, "invalid status.history entry deleted timestamp"
		}
		if ver == maxVersion {
			return suspendedHelmReleaseAmbiguous, fmt.Sprintf("duplicate status.history version %d", ver)
		}
		if ver > maxVersion {
			maxVersion = ver
			latestStatus = st
			latestDeleted = del
		}
	}

	lowerStatus := strings.ToLower(strings.TrimSpace(latestStatus))
	hasDeletedTimestamp := strings.TrimSpace(latestDeleted) != ""
	if lowerStatus == "uninstalled" {
		if failures == 0 &&
			installFailures == 0 &&
			upgradeFailures == 0 &&
			releasedStatus != "True" &&
			readyStatus != "True" &&
			(releasedStatus != "False" || strings.EqualFold(strings.TrimSpace(releasedReason), "UninstallSucceeded")) {
			return suspendedHelmReleaseNeverInstalled, ""
		}
		return suspendedHelmReleaseAmbiguous, "uninstalled history conflicts with failure or active conditions"
	}
	if hasDeletedTimestamp {
		return suspendedHelmReleaseAmbiguous, fmt.Sprintf("non-uninstalled history status %q has deleted timestamp", latestStatus)
	}
	if lowerStatus == "deployed" || lowerStatus == "superseded" {
		if strings.TrimSpace(storageNS) != "" &&
			failures == 0 &&
			installFailures == 0 &&
			upgradeFailures == 0 &&
			releasedStatus != "False" {
			return suspendedHelmReleaseInstalled, ""
		}
		return suspendedHelmReleaseAmbiguous, "deployed history conflicts with storageNamespace, failure count, or Released condition"
	}
	return suspendedHelmReleaseAmbiguous, fmt.Sprintf("ambiguous latest history status %q", latestStatus)
}

// WHY: Flux kustomize-controller v1.5.1 uses ssa/utils AnyInMetadata (strings.EqualFold without trimming); whitespace prevents prune protection.
func isFluxPruneDisabled(anns map[string]string) (string, bool) {
	val, ok := anns[AnnotationFluxPrune]
	if !ok || !strings.EqualFold(val, "disabled") {
		return "", false
	}
	return val, true
}

func (k *KubeFenceClusterClient) PreflightHelmReleaseUninstall(ctx context.Context, spec BackendSpec) error {
	if k == nil || k.dyn == nil {
		return nil
	}
	u, err := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Get(ctx, spec.ID, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("get HelmRelease/%s/%s: %w", spec.Namespace, spec.ID, err)
	}
	if u.GetDeletionTimestamp() != nil {
		return nil
	}
	if err := verifyArkOwnedHelmRelease(u, spec, k.storageInfraKSNameOrDefault(), k.fluxNamespaceOrDefault()); err != nil {
		return err
	}
	suspended, _, err := unstructured.NestedBool(u.Object, "spec", "suspend")
	if err != nil {
		return fmt.Errorf("%w: HelmRelease/%s/%s invalid spec.suspend: %v", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, err)
	}
	if suspended {
		state, reason := classifySuspendedHelmRelease(u)
		if state == suspendedHelmReleaseAmbiguous {
			return fmt.Errorf("%w: HelmRelease/%s/%s (%s)", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, reason)
		}
		if state == suspendedHelmReleaseInstalled {
			if _, protected := isFluxPruneDisabled(u.GetAnnotations()); !protected {
				return fmt.Errorf("%w: HelmRelease/%s/%s is suspended with an installed release and lacks %s=disabled; Flux prune would skip helm uninstall", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, AnnotationFluxPrune)
			}
		}
	}
	return nil
}

func (k *KubeFenceClusterClient) HasLiveHelmRelease(ctx context.Context, spec BackendSpec) (bool, error) {
	if k == nil || k.dyn == nil {
		return false, nil
	}
	u, err := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Get(ctx, spec.ID, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return false, nil
		}
		return false, fmt.Errorf("get HelmRelease/%s/%s: %w", spec.Namespace, spec.ID, err)
	}
	if u.GetDeletionTimestamp() != nil {
		return false, nil
	}
	return true, nil
}

func conditionStatusAndObsGen(obj map[string]any, condType string) (found bool, status string, obsGen int64, ok bool) {
	raw, hasConds, err := unstructured.NestedFieldNoCopy(obj, "status", "conditions")
	if err != nil {
		return false, "", 0, false
	}
	if !hasConds || raw == nil {
		return false, "", 0, true
	}
	conds, isList := raw.([]any)
	if !isList {
		return false, "", 0, false
	}
	for _, item := range conds {
		c, isMap := item.(map[string]any)
		if !isMap {
			return false, "", 0, false
		}
		ct, _, err := unstructured.NestedString(c, "type")
		if err != nil {
			return false, "", 0, false
		}
		if ct != condType {
			continue
		}
		cs, _, err := unstructured.NestedString(c, "status")
		if err != nil {
			return false, "", 0, false
		}
		cg, _, err := nestedInt64Flexible(c, "observedGeneration")
		if err != nil {
			return false, "", 0, false
		}
		return true, cs, cg, true
	}
	return false, "", 0, true
}

func (k *KubeFenceClusterClient) ReadFluxStorageInfraConvergence(ctx context.Context) (*FluxStorageInfraConvergence, error) {
	if k == nil || k.dyn == nil {
		return &FluxStorageInfraConvergence{}, nil
	}
	fluxNS := k.fluxNamespaceOrDefault()
	sourceName := k.fluxSourceNameOrDefault()
	ksName := k.storageInfraKSNameOrDefault()

	gitObj, err := k.dyn.Resource(fluxGitRepositoryGVR).Namespace(fluxNS).Get(ctx, sourceName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return &FluxStorageInfraConvergence{}, nil
		}
		return nil, fmt.Errorf("get GitRepository/%s/%s: %w", fluxNS, sourceName, err)
	}
	ksObj, err := k.dyn.Resource(fluxKustomizationGVR).Namespace(fluxNS).Get(ctx, ksName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return &FluxStorageInfraConvergence{}, nil
		}
		return nil, fmt.Errorf("get Kustomization/%s/%s: %w", fluxNS, ksName, err)
	}
	if gitObj.GetDeletionTimestamp() != nil || ksObj.GetDeletionTimestamp() != nil {
		return &FluxStorageInfraConvergence{}, nil
	}

	ksSuspended, _, ksSuspErr := unstructured.NestedBool(ksObj.Object, "spec", "suspend")
	ksGen := ksObj.GetGeneration()
	ksObsGen, _, ksObsErr := nestedInt64Flexible(ksObj.Object, "status", "observedGeneration")
	out := &FluxStorageInfraConvergence{
		Suspended:          ksSuspended,
		Generation:         ksGen,
		ObservedGeneration: ksObsGen,
	}
	if ksSuspErr != nil || ksObsErr != nil || ksSuspended || ksGen <= 0 || ksObsGen != ksGen {
		return out, nil
	}

	gitSuspended, _, gitSuspErr := unstructured.NestedBool(gitObj.Object, "spec", "suspend")
	gitGen := gitObj.GetGeneration()
	gitObsGen, _, gitObsErr := nestedInt64Flexible(gitObj.Object, "status", "observedGeneration")
	if gitSuspErr != nil || gitObsErr != nil || gitSuspended || gitGen <= 0 || gitObsGen != gitGen {
		return out, nil
	}
	gitReadyFound, gitReadyStatus, gitReadyObsGen, gitCondOK := conditionStatusAndObsGen(gitObj.Object, "Ready")
	gitStalledFound, gitStalledStatus, _, gitStalledOK := conditionStatusAndObsGen(gitObj.Object, "Stalled")
	gitRecFound, gitRecStatus, _, gitRecOK := conditionStatusAndObsGen(gitObj.Object, "Reconciling")
	if !gitCondOK || !gitStalledOK || !gitRecOK || !gitReadyFound || gitReadyStatus != "True" || (gitReadyObsGen != 0 && gitReadyObsGen != gitGen) {
		return out, nil
	}
	if (gitStalledFound && gitStalledStatus == "True") || (gitRecFound && gitRecStatus == "True") {
		return out, nil
	}
	rawGitRev, _, revErr := unstructured.NestedString(gitObj.Object, "status", "artifact", "revision")
	if revErr != nil {
		return out, nil
	}
	gitSHA, gitSHAOK := parseFluxGitRevisionSHA(rawGitRev)
	if !gitSHAOK {
		return out, nil
	}
	out.GitRevisionSHA = gitSHA

	srcKind, _, srcKindErr := unstructured.NestedString(ksObj.Object, "spec", "sourceRef", "kind")
	srcName, _, srcNameErr := unstructured.NestedString(ksObj.Object, "spec", "sourceRef", "name")
	srcNS, _, srcNSErr := unstructured.NestedString(ksObj.Object, "spec", "sourceRef", "namespace")
	specPath, _, pathErr := unstructured.NestedString(ksObj.Object, "spec", "path")
	if srcKindErr != nil || srcNameErr != nil || srcNSErr != nil || pathErr != nil {
		return out, nil
	}
	if srcKind != "GitRepository" || srcName != sourceName || (srcNS != "" && srcNS != fluxNS) {
		return out, nil
	}
	ksPrune, hasPrune, pruneErr := unstructured.NestedBool(ksObj.Object, "spec", "prune")
	if pruneErr != nil || !hasPrune || !ksPrune {
		return out, nil
	}
	cleanSpecPath := strings.TrimPrefix(path.Clean(strings.TrimSpace(specPath)), "/")
	if cleanSpecPath != "storage/infra" {
		return out, nil
	}

	ksReadyFound, ksReadyStatus, ksReadyObsGen, ksReadyOK := conditionStatusAndObsGen(ksObj.Object, "Ready")
	stalledFound, stalledStatus, _, stalledOK := conditionStatusAndObsGen(ksObj.Object, "Stalled")
	ksRecFound, ksRecStatus, _, ksRecOK := conditionStatusAndObsGen(ksObj.Object, "Reconciling")
	if !ksReadyOK || !stalledOK || !ksRecOK || !ksReadyFound || ksReadyStatus != "True" || (ksReadyObsGen != 0 && ksReadyObsGen != ksGen) {
		return out, nil
	}
	if (stalledFound && stalledStatus == "True") || (ksRecFound && ksRecStatus == "True") {
		return out, nil
	}

	rawApplied, _, appliedErr := unstructured.NestedString(ksObj.Object, "status", "lastAppliedRevision")
	if appliedErr != nil {
		return out, nil
	}
	appliedSHA, appliedOK := parseFluxGitRevisionSHA(rawApplied)
	if !appliedOK {
		return out, nil
	}
	out.AppliedRevisionSHA = appliedSHA

	rawAttempted, _, attemptedErr := unstructured.NestedString(ksObj.Object, "status", "lastAttemptedRevision")
	if attemptedErr != nil {
		return out, nil
	}
	if strings.TrimSpace(rawAttempted) != "" {
		attemptedSHA, attemptedOK := parseFluxGitRevisionSHA(rawAttempted)
		if !attemptedOK {
			return out, nil
		}
		out.AttemptedRevisionSHA = attemptedSHA
	}

	out.Ready = true
	return out, nil
}

func (k *KubeFenceClusterClient) CleanupOrphanedDisabledHelmRelease(ctx context.Context, spec BackendSpec) error {
	if k == nil || k.dyn == nil {
		return nil
	}
	expectedKS := k.storageInfraKSNameOrDefault()
	expectedNS := k.fluxNamespaceOrDefault()
	u, err := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Get(ctx, spec.ID, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("get HelmRelease/%s/%s: %w", spec.Namespace, spec.ID, err)
	}
	if u.GetDeletionTimestamp() != nil {
		return nil
	}
	if err := verifyArkOwnedHelmRelease(u, spec, expectedKS, expectedNS); err != nil {
		return err
	}
	rv := strings.TrimSpace(u.GetResourceVersion())
	uid := u.GetUID()
	if rv == "" || uid == "" {
		return fmt.Errorf("HelmRelease/%s/%s missing uid or resourceVersion for conditional cleanup", spec.Namespace, spec.ID)
	}
	suspended, _, err := unstructured.NestedBool(u.Object, "spec", "suspend")
	if err != nil {
		return fmt.Errorf("%w: HelmRelease/%s/%s invalid spec.suspend: %v", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, err)
	}
	if !suspended {
		return k.deleteHelmReleaseConditional(ctx, spec, uid, rv, false)
	}

	state, reason := classifySuspendedHelmRelease(u)
	if state == suspendedHelmReleaseAmbiguous {
		return fmt.Errorf("%w: HelmRelease/%s/%s (%s)", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, reason)
	}
	if state == suspendedHelmReleaseNeverInstalled {
		// WHY: helm-controller v1.2.0 reconcileDelete skips helm uninstall when spec.suspend is true and removes finalizers.fluxcd.io, preventing accidental chart install before deletion.
		return k.deleteHelmReleaseConditional(ctx, spec, uid, rv, true)
	}

	// WHY: ark-*-migrator Roles grant get, patch, delete on exact resourceNames; enforce optimistic concurrency via RFC 6902 test ops before unsuspending installed releases for uninstall.
	ops := []map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": rv},
		{"op": "test", "path": "/metadata/uid", "value": string(uid)},
		{"op": "test", "path": "/spec/suspend", "value": true},
		{"op": "replace", "path": "/spec/suspend", "value": false},
	}
	if prevPruneVal, protected := isFluxPruneDisabled(u.GetAnnotations()); protected {
		ops = append(ops,
			map[string]any{"op": "test", "path": fluxPruneAnnotationJSONPointer, "value": prevPruneVal},
			map[string]any{"op": "remove", "path": fluxPruneAnnotationJSONPointer},
		)
	}
	patchPayload, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	patchedObj, pErr := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Patch(
		ctx, spec.ID, types.JSONPatchType, patchPayload, metav1.PatchOptions{},
	)
	if pErr != nil {
		if apierrors.IsNotFound(pErr) || meta.IsNoMatchError(pErr) {
			return nil
		}
		return fmt.Errorf("unsuspend HelmRelease/%s/%s for uninstall: %w", spec.Namespace, spec.ID, pErr)
	}
	patchedRV := ""
	if patchedObj != nil {
		if patchedObj.GetUID() != "" && patchedObj.GetUID() != uid {
			return fmt.Errorf("HelmRelease/%s/%s UID changed during unsuspend", spec.Namespace, spec.ID)
		}
		patchedRV = strings.TrimSpace(patchedObj.GetResourceVersion())
	}
	if patchedRV == "" {
		fresh, gErr := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Get(ctx, spec.ID, metav1.GetOptions{})
		if gErr != nil {
			if apierrors.IsNotFound(gErr) || meta.IsNoMatchError(gErr) {
				return nil
			}
			return fmt.Errorf("re-fetch HelmRelease/%s/%s after unsuspend: %w", spec.Namespace, spec.ID, gErr)
		}
		if fresh.GetDeletionTimestamp() != nil {
			return nil
		}
		if fresh.GetUID() != uid {
			return fmt.Errorf("HelmRelease/%s/%s UID changed after unsuspend", spec.Namespace, spec.ID)
		}
		if err := verifyArkOwnedHelmRelease(fresh, spec, expectedKS, expectedNS); err != nil {
			return err
		}
		curSusp, _, sErr := unstructured.NestedBool(fresh.Object, "spec", "suspend")
		if sErr != nil || curSusp {
			return fmt.Errorf("HelmRelease/%s/%s re-suspended after unsuspend", spec.Namespace, spec.ID)
		}
		patchedRV = strings.TrimSpace(fresh.GetResourceVersion())
		if patchedRV == "" {
			return fmt.Errorf("HelmRelease/%s/%s missing resourceVersion after unsuspend", spec.Namespace, spec.ID)
		}
	}
	return k.deleteHelmReleaseConditional(ctx, spec, uid, patchedRV, false)
}

func (k *KubeFenceClusterClient) deleteHelmReleaseConditional(
	ctx context.Context,
	spec BackendSpec,
	expectedUID types.UID,
	initialRV string,
	expectSuspended bool,
) error {
	expectedKS := k.storageInfraKSNameOrDefault()
	expectedNS := k.fluxNamespaceOrDefault()
	curRV := strings.TrimSpace(initialRV)
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("delete HelmRelease/%s/%s aborted: %w", spec.Namespace, spec.ID, err)
		}
		if attempt > 0 {
			u, gErr := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Get(ctx, spec.ID, metav1.GetOptions{})
			if gErr != nil {
				if apierrors.IsNotFound(gErr) || meta.IsNoMatchError(gErr) {
					return nil
				}
				return fmt.Errorf("re-fetch HelmRelease/%s/%s for conditional delete: %w", spec.Namespace, spec.ID, gErr)
			}
			if u.GetDeletionTimestamp() != nil {
				return nil
			}
			if u.GetUID() != expectedUID {
				return fmt.Errorf("HelmRelease/%s/%s UID changed during conditional delete", spec.Namespace, spec.ID)
			}
			if err := verifyArkOwnedHelmRelease(u, spec, expectedKS, expectedNS); err != nil {
				return err
			}
			curSusp, _, sErr := unstructured.NestedBool(u.Object, "spec", "suspend")
			if sErr != nil {
				return fmt.Errorf("%w: HelmRelease/%s/%s invalid spec.suspend: %v", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, sErr)
			}
			if !expectSuspended && curSusp {
				return fmt.Errorf("HelmRelease/%s/%s re-suspended before delete", spec.Namespace, spec.ID)
			}
			if expectSuspended {
				if !curSusp {
					return fmt.Errorf("HelmRelease/%s/%s unexpectedly unsuspended before delete", spec.Namespace, spec.ID)
				}
				if state, reason := classifySuspendedHelmRelease(u); state != suspendedHelmReleaseNeverInstalled {
					return fmt.Errorf("%w: HelmRelease/%s/%s changed state before delete (%s)", ErrHelmReleaseStateAmbiguous, spec.Namespace, spec.ID, reason)
				}
			}
			curRV = strings.TrimSpace(u.GetResourceVersion())
			if curRV == "" {
				return fmt.Errorf("HelmRelease/%s/%s missing resourceVersion for conditional delete", spec.Namespace, spec.ID)
			}
		}
		uidCopy := expectedUID
		rvCopy := curRV
		delErr := k.dyn.Resource(helmReleaseGVR).Namespace(spec.Namespace).Delete(
			ctx, spec.ID, metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{
					UID:             &uidCopy,
					ResourceVersion: &rvCopy,
				},
			},
		)
		if delErr == nil || apierrors.IsNotFound(delErr) || meta.IsNoMatchError(delErr) {
			return nil
		}
		if apierrors.IsConflict(delErr) {
			lastErr = delErr
			continue
		}
		return fmt.Errorf("delete HelmRelease/%s/%s: %w", spec.Namespace, spec.ID, delErr)
	}
	return fmt.Errorf("delete HelmRelease/%s/%s exhausted retries: %w", spec.Namespace, spec.ID, lastErr)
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
