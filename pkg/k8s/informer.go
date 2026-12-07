package k8s

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	k8scache "k8s.io/client-go/tools/cache"
)

const DefaultFluxNamespace = "flux-system"

var (
	gvrVM                = schema.GroupVersionResource{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachines"}
	gvrVMI               = schema.GroupVersionResource{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachineinstances"}
	gvrPod               = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	gvrVpc               = schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "vpcs"}
	gvrSubnet            = schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "subnets"}
	gvrPVC               = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}
	gvrNode              = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}
	gvrStorageClass      = schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}
	gvrFluxKustomization = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
)

type vmiLiveEntry struct {
	uid          string
	name         string
	ownerVMUID   string
	vmGen        int64
	vcpu         uint32
	creationTime time.Time
	seq          uint64
	phase        string
	liveIPs      []string
}

type vmiRuntimeMeta struct {
	uid          string
	name         string
	ownerVMUID   string
	vmGen        int64
	vcpu         uint32
	creationTime time.Time
	liveIPs      []string
}

type launcherPodEntry struct {
	uid          string
	name         string
	vmiUID       string
	vmiName      string
	ownerVMUID   string
	vmGen        int64
	creationTime time.Time
	seq          uint64
	phase        string
	liveIPs      []string
}

type vmRuntimeState struct {
	ownerID              string
	vmUID                string
	vmGeneration         int64
	activeVMIUID         string
	activeVMIName        string
	desiredIPs           []string
	desiredVCPU          uint32
	desiredMemoryMib     uint64
	desiredImageRef      string
	synthesizedStoreNICs bool
	synthesizedStoreIPs  []string
	vmPresent            bool
	vmDeleted            bool
	everHadRuntime       bool
	nextRuntimeSeq       uint64
	vmiSeqByKey          map[string]uint64
	podSeqByKey          map[string]uint64
	everActiveVMI        map[string]bool
	everActivePod        map[string]bool
	vmiMetaByKey         map[string]vmiRuntimeMeta
	vmis                 map[string]vmiLiveEntry
	launcherPods         map[string]launcherPodEntry
}

type ClusterSyncer struct {
	client           dynamic.Interface
	disc             discovery.DiscoveryInterface
	namespace        string
	fluxNamespace    string
	factory          dynamicinformer.DynamicSharedInformerFactory
	fluxFactory      dynamicinformer.DynamicSharedInformerFactory
	store            *cache.Store
	synced           []k8scache.InformerSynced
	vmSynced         k8scache.InformerSynced
	vmiSynced        k8scache.InformerSynced
	podSynced        k8scache.InformerSynced
	vmStore          k8scache.Store
	vmiStore         k8scache.Store
	podStore         k8scache.Store
	preUpsertHook    func(schema.GroupVersionResource, *unstructured.Unstructured)
	syncOverrideSet  bool
	vmSyncedManual   bool
	vmiSyncedManual  bool
	podSyncedManual  bool
	mu               sync.Mutex
	extraFactory     dynamicinformer.DynamicSharedInformerFactory
	extraFluxFactory dynamicinformer.DynamicSharedInformerFactory
	pendingCRDs      []string
	batchObserver    watchdog.RuntimeEventObserver
	vmRuntime        map[string]*vmRuntimeState
	podRuntime       map[string]bool
}

func (s *ClusterSyncer) SetBatchObserver(obs watchdog.RuntimeEventObserver) {
	s.mu.Lock()
	s.batchObserver = obs
	s.mu.Unlock()
	if setter, ok := obs.(interface {
		SetRuntimePresenceChecker(watchdog.RuntimePresenceChecker)
	}); ok {
		setter.SetRuntimePresenceChecker(s)
	}
}

func (s *ClusterSyncer) getBatchObserver() watchdog.RuntimeEventObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.batchObserver
}

func NewClusterSyncer(client dynamic.Interface, store *cache.Store, namespace string) *ClusterSyncer {
	s := &ClusterSyncer{
		client:        client,
		namespace:     namespace,
		fluxNamespace: DefaultFluxNamespace,
		store:         store,
		vmRuntime:     make(map[string]*vmRuntimeState),
		podRuntime:    make(map[string]bool),
	}
	if client == nil {
		return s
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, namespace, nil)
	fluxFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, s.fluxNamespace, nil)
	s.factory = factory
	s.fluxFactory = fluxFactory
	s.registerCore(factory)
	s.register(factory, gvrVM, s.onVMUpsert, s.onVMDelete)
	s.register(factory, gvrVMI, s.onVMIUpsert, s.onVMIDelete)
	s.register(factory, gvrVpc, s.onVpcUpsert, s.onVpcDelete)
	s.register(factory, gvrSubnet, s.onSubnetUpsert, s.onSubnetDelete)
	s.register(fluxFactory, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
	return s
}

func NewClusterSyncerWithDiscovery(
	client dynamic.Interface,
	disc discovery.DiscoveryInterface,
	store *cache.Store,
	namespace string,
) *ClusterSyncer {
	return NewClusterSyncerWithFluxNamespace(client, disc, store, namespace, DefaultFluxNamespace)
}

func NewClusterSyncerWithFluxNamespace(
	client dynamic.Interface,
	disc discovery.DiscoveryInterface,
	store *cache.Store,
	namespace string,
	fluxNamespace string,
) *ClusterSyncer {
	if strings.TrimSpace(fluxNamespace) == "" {
		fluxNamespace = DefaultFluxNamespace
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, namespace, nil)
	s := &ClusterSyncer{
		client:        client,
		disc:          disc,
		namespace:     namespace,
		fluxNamespace: fluxNamespace,
		factory:       factory,
		store:         store,
		vmRuntime:     make(map[string]*vmRuntimeState),
		podRuntime:    make(map[string]bool),
	}

	s.registerCore(factory)
	if hasGroupVersion(disc, "kubevirt.io/v1") {
		s.register(factory, gvrVM, s.onVMUpsert, s.onVMDelete)
		s.register(factory, gvrVMI, s.onVMIUpsert, s.onVMIDelete)
	} else {
		s.pendingCRDs = append(s.pendingCRDs, "kubevirt.io/v1")
	}
	if hasGroupVersion(disc, "kubeovn.io/v1") {
		s.register(factory, gvrVpc, s.onVpcUpsert, s.onVpcDelete)
		s.register(factory, gvrSubnet, s.onSubnetUpsert, s.onSubnetDelete)
	} else {
		s.pendingCRDs = append(s.pendingCRDs, "kubeovn.io/v1")
	}
	if hasGroupVersion(disc, "kustomize.toolkit.fluxcd.io/v1") {
		fluxFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, s.fluxNamespace, nil)
		s.fluxFactory = fluxFactory
		s.register(fluxFactory, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
	} else {
		s.pendingCRDs = append(s.pendingCRDs, "kustomize.toolkit.fluxcd.io/v1")
	}
	return s
}

func (s *ClusterSyncer) registerCore(factory dynamicinformer.DynamicSharedInformerFactory) {
	s.register(factory, gvrPod, s.onPodUpsert, s.onPodDelete)
	s.register(factory, gvrPVC, s.onPVCUpsert, s.onPVCDelete)
	s.register(factory, gvrNode, s.onNodeUpsert, s.onNodeDelete)
	s.register(factory, gvrStorageClass, s.onStorageClassUpsert, s.onStorageClassDelete)
}

func hasGroupVersion(disc discovery.DiscoveryInterface, gv string) bool {
	if disc == nil {
		return false
	}
	list, err := disc.ServerResourcesForGroupVersion(gv)
	return err == nil && list != nil && len(list.APIResources) > 0
}

func (s *ClusterSyncer) SetPreUpsertHookForTest(hook func(schema.GroupVersionResource, *unstructured.Unstructured)) {
	s.mu.Lock()
	s.preUpsertHook = hook
	s.mu.Unlock()
}

func (s *ClusterSyncer) register(
	factory dynamicinformer.DynamicSharedInformerFactory,
	gvr schema.GroupVersionResource,
	upsert func(*unstructured.Unstructured),
	del func(*unstructured.Unstructured),
) {
	inf := factory.ForResource(gvr).Informer()
	runUpsert := func(u *unstructured.Unstructured) {
		s.mu.Lock()
		hook := s.preUpsertHook
		s.mu.Unlock()
		if hook != nil {
			hook(gvr, u)
		}
		upsert(u)
	}
	reg, err := inf.AddEventHandler(k8scache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if u := toUnstructured(obj); u != nil {
				runUpsert(u)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if u := toUnstructured(newObj); u != nil {
				runUpsert(u)
			}
		},
		DeleteFunc: func(obj any) {
			if u := toUnstructured(obj); u != nil {
				del(u)
			}
		},
	})
	syncedFn := inf.HasSynced
	if err == nil && reg != nil {
		syncedFn = func() bool {
			return inf.HasSynced() && reg.HasSynced()
		}
	}
	store := inf.GetStore()
	s.mu.Lock()
	s.synced = append(s.synced, syncedFn)
	switch gvr {
	case gvrVM:
		s.vmSynced = syncedFn
		s.vmStore = store
	case gvrVMI:
		s.vmiSynced = syncedFn
		s.vmiStore = store
	case gvrPod:
		s.podSynced = syncedFn
		s.podStore = store
	}
	s.mu.Unlock()
}

func (s *ClusterSyncer) Start(ctx context.Context) error {
	return s.StartWithSyncTimeout(ctx, ctx)
}

func (s *ClusterSyncer) StartWithSyncTimeout(runCtx, syncCtx context.Context) error {
	if s.factory == nil {
		return fmt.Errorf("cluster syncer has no dynamic client")
	}
	s.factory.Start(runCtx.Done())
	if s.fluxFactory != nil {
		s.fluxFactory.Start(runCtx.Done())
	}
	if !k8scache.WaitForCacheSync(syncCtx.Done(), s.synced...) {
		if syncCtx.Err() != nil {
			return syncCtx.Err()
		}
		return fmt.Errorf("failed to sync cluster informers")
	}
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnRuntimeSyncComplete(runCtx)
	}
	if len(s.pendingCRDs) > 0 && s.disc != nil {
		go s.watchPendingCRDs(runCtx)
	}
	return nil
}

func (s *ClusterSyncer) SetSyncedStateForTest(vmSynced, vmiSynced, podSynced bool) {
	s.mu.Lock()
	s.syncOverrideSet = true
	s.vmSyncedManual = vmSynced
	s.vmiSyncedManual = vmiSynced
	s.podSyncedManual = podSynced
	s.mu.Unlock()
}

func (s *ClusterSyncer) HandleInitialSyncComplete(ctx context.Context) {
	s.SetSyncedStateForTest(true, true, true)
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnRuntimeSyncComplete(ctx)
	}
}

func (s *ClusterSyncer) HasSyncedForKind(kind arkv1.ResourceKind) bool {
	s.mu.Lock()
	override := s.syncOverrideSet
	vmMan, vmiMan, podMan := s.vmSyncedManual, s.vmiSyncedManual, s.podSyncedManual
	vmFn, vmiFn, podFn := s.vmSynced, s.vmiSynced, s.podSynced
	hasClient := s.client != nil
	s.mu.Unlock()

	if override {
		switch kind {
		case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
			return vmMan && vmiMan && podMan
		case arkv1.ResourceKind_RESOURCE_KIND_POD:
			return podMan
		default:
			return true
		}
	}
	if !hasClient {
		return false
	}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		return vmFn != nil && vmiFn != nil && podFn != nil && vmFn() && vmiFn() && podFn()
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		return podFn != nil && podFn()
	default:
		return true
	}
}

func isTerminalUnstructuredPhase(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case "failed", "succeeded":
		return true
	default:
		return false
	}
}

func (s *ClusterSyncer) HasActiveWorkloadRuntime(tenantID, name string, kind arkv1.ResourceKind) bool {
	tenant := defaultTenantIfEmpty(tenantID)
	key := tenant + "/" + name
	s.mu.Lock()
	vmStore, vmiStore, podStore := s.vmStore, s.vmiStore, s.podStore
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		if rt := s.vmRuntime[key]; rt != nil && (rt.vmPresent || len(rt.vmis) > 0 || len(rt.launcherPods) > 0) {
			s.mu.Unlock()
			return true
		}
		s.mu.Unlock()
		if vmStore != nil {
			for _, obj := range vmStore.List() {
				if u := toUnstructured(obj); u != nil && defaultTenantIfEmpty(resourceTenant(u)) == tenant && u.GetName() == name {
					return true
				}
			}
		}
		if vmiStore != nil {
			for _, obj := range vmiStore.List() {
				if u := toUnstructured(obj); u != nil && !isTerminalUnstructuredPhase(u) && defaultTenantIfEmpty(resourceTenant(u)) == tenant && vmiOwnerVMName(u) == name {
					return true
				}
			}
		}
		if podStore != nil {
			for _, obj := range podStore.List() {
				if u := toUnstructured(obj); u != nil && isVirtLauncherPod(u) && !isTerminalUnstructuredPhase(u) {
					podTenant, vmName, _ := s.resolveLauncherPodOwner(u)
					if defaultTenantIfEmpty(podTenant) == tenant && vmName == name {
						return true
					}
				}
			}
		}
		return false
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		if s.podRuntime != nil && s.podRuntime[key] {
			s.mu.Unlock()
			return true
		}
		s.mu.Unlock()
		if podStore != nil {
			for _, obj := range podStore.List() {
				if u := toUnstructured(obj); u != nil && !isVirtLauncherPod(u) && defaultTenantIfEmpty(resourceTenant(u)) == tenant && u.GetName() == name {
					return true
				}
			}
		}
		return false
	default:
		s.mu.Unlock()
		return false
	}
}

func defaultTenantIfEmpty(t string) string {
	trimmed := strings.TrimSpace(t)
	if trimmed == "" {
		return cache.DefaultTenant
	}
	return trimmed
}

func (s *ClusterSyncer) watchPendingCRDs(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	pending := append([]string(nil), s.pendingCRDs...)
	for len(pending) > 0 {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var remaining []string
			for _, gv := range pending {
				if !hasGroupVersion(s.disc, gv) {
					remaining = append(remaining, gv)
					continue
				}
				switch gv {
				case "kubevirt.io/v1":
					f := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, s.namespace, nil)
					s.register(f, gvrVM, s.onVMUpsert, s.onVMDelete)
					s.register(f, gvrVMI, s.onVMIUpsert, s.onVMIDelete)
					s.mu.Lock()
					s.extraFactory = f
					vmFn := s.vmSynced
					vmiFn := s.vmiSynced
					s.mu.Unlock()
					f.Start(ctx.Done())
					go func() {
						if k8scache.WaitForCacheSync(ctx.Done(), vmFn, vmiFn) {
							if obs := s.getBatchObserver(); obs != nil {
								obs.OnRuntimeSyncComplete(ctx)
							}
						}
					}()
				case "kubeovn.io/v1":
					f := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, s.namespace, nil)
					s.register(f, gvrVpc, s.onVpcUpsert, s.onVpcDelete)
					s.register(f, gvrSubnet, s.onSubnetUpsert, s.onSubnetDelete)
					s.mu.Lock()
					s.extraFactory = f
					s.mu.Unlock()
					f.Start(ctx.Done())
				case "kustomize.toolkit.fluxcd.io/v1":
					ff := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, s.fluxNamespace, nil)
					s.register(ff, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
					s.mu.Lock()
					s.extraFluxFactory = ff
					s.mu.Unlock()
					ff.Start(ctx.Done())
				}
			}
			pending = remaining
		}
	}
}

func (s *ClusterSyncer) ensureVMRuntimeLocked(tenant, vmName string) *vmRuntimeState {
	if s.vmRuntime == nil {
		s.vmRuntime = make(map[string]*vmRuntimeState)
	}
	key := tenant + "/" + vmName
	rt := s.vmRuntime[key]
	if rt == nil {
		rt = &vmRuntimeState{
			ownerID:       vmName,
			vmiSeqByKey:   make(map[string]uint64),
			podSeqByKey:   make(map[string]uint64),
			everActiveVMI: make(map[string]bool),
			everActivePod: make(map[string]bool),
			vmiMetaByKey:  make(map[string]vmiRuntimeMeta),
			vmis:          make(map[string]vmiLiveEntry),
			launcherPods:  make(map[string]launcherPodEntry),
		}
		s.vmRuntime[key] = rt
	}
	if rt.everActiveVMI == nil {
		rt.everActiveVMI = make(map[string]bool)
	}
	if rt.everActivePod == nil {
		rt.everActivePod = make(map[string]bool)
	}
	if rt.vmiMetaByKey == nil {
		rt.vmiMetaByKey = make(map[string]vmiRuntimeMeta)
	}
	return rt
}

func ensureRuntimeSeqLocked(rt *vmRuntimeState, seqMap *map[string]uint64, key string) uint64 {
	if *seqMap == nil {
		*seqMap = make(map[string]uint64)
	}
	if seq, ok := (*seqMap)[key]; ok && seq > 0 {
		return seq
	}
	rt.nextRuntimeSeq++
	(*seqMap)[key] = rt.nextRuntimeSeq
	return rt.nextRuntimeSeq
}

func isNewerRuntimeGeneration(candTime time.Time, candSeq uint64, refTime time.Time, refSeq uint64) bool {
	if !candTime.IsZero() && !refTime.IsZero() && !candTime.Equal(refTime) {
		return candTime.After(refTime)
	}
	return candSeq > refSeq
}

func parsePositiveInt64(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func extractRuntimeGeneration(u *unstructured.Unstructured) int64 {
	if u == nil {
		return 0
	}
	keys := []string{
		"kubevirt.io/vm-generation",
		"vm.kubevirt.io/generation",
		"ark.cloud/vm-generation",
		"ark.cloud/generation",
	}
	if labels := u.GetLabels(); labels != nil {
		for _, k := range keys {
			if v := parsePositiveInt64(labels[k]); v > 0 {
				return v
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		for _, k := range keys {
			if v := parsePositiveInt64(anns[k]); v > 0 {
				return v
			}
		}
	}
	return 0
}

func extractOwnerUIDByKind(u *unstructured.Unstructured, kind string) string {
	if u == nil {
		return ""
	}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == kind && ref.UID != "" {
			return string(ref.UID)
		}
	}
	return ""
}

func extractVMIVCPU(u *unstructured.Unstructured) uint32 {
	if u == nil {
		return 0
	}
	if c := nestedUint32(u.Object, "spec", "domain", "cpu", "cores"); c > 0 {
		return c
	}
	return nestedUint32(u.Object, "spec", "vcpu")
}

func extractVMActiveVMIIdentity(u *unstructured.Unstructured) (string, string) {
	if u == nil {
		return "", ""
	}
	uid, _, _ := unstructured.NestedString(u.Object, "status", "vmiUID")
	if uid == "" {
		uid, _, _ = unstructured.NestedString(u.Object, "status", "activeVmiUID")
	}
	name, _, _ := unstructured.NestedString(u.Object, "status", "vmiName")
	if name == "" {
		name, _, _ = unstructured.NestedString(u.Object, "status", "activeVmiName")
	}
	if anns := u.GetAnnotations(); anns != nil {
		if uid == "" {
			uid = strings.TrimSpace(anns["ark.cloud/active-vmi-uid"])
		}
		if name == "" {
			name = strings.TrimSpace(anns["ark.cloud/active-vmi-name"])
		}
	}
	return strings.TrimSpace(uid), strings.TrimSpace(name)
}

func appendCleanedIPs(dst []string, seen map[string]bool, raw string) []string {
	for _, part := range strings.Split(raw, ",") {
		cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
		if cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			dst = append(dst, cleaned)
		}
	}
	return dst
}

func extractVMDesiredIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	for _, nic := range extractSpecNicsOnly(u) {
		if nic.IpAddress != "" {
			ips = appendCleanedIPs(ips, seen, nic.IpAddress)
		}
	}
	if tmplAnns, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "annotations"); ok {
		if raw := tmplAnns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range tmplAnns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	return ips
}

func hasAllIPs(live []string, desired []string) bool {
	if len(desired) == 0 || len(live) < len(desired) {
		return false
	}
	liveSet := make(map[string]bool, len(live))
	for _, ip := range live {
		if ip != "" {
			liveSet[ip] = true
		}
	}
	for _, want := range desired {
		if !liveSet[want] {
			return false
		}
	}
	return true
}

func sameIPSet(a, b []string) bool {
	return len(a) > 0 && len(b) > 0 && hasAllIPs(a, b) && hasAllIPs(b, a)
}

func workloadSpecIPs(w *arkv1.Workload) []string {
	if w == nil || w.Spec == nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool, len(w.Spec.Nics))
	for _, nic := range w.Spec.Nics {
		if nic != nil && nic.IpAddress != "" && !seen[nic.IpAddress] {
			seen[nic.IpAddress] = true
			out = append(out, nic.IpAddress)
		}
	}
	return out
}

func (s *ClusterSyncer) desiredVMSpecLocked(tenant, vmName string, rt *vmRuntimeState) ([]string, uint32, bool) {
	var rtIPs []string
	var rtVCPU uint32
	var rtMem uint64
	var rtImg string
	if rt != nil {
		rtIPs = rt.desiredIPs
		rtVCPU = rt.desiredVCPU
		rtMem = rt.desiredMemoryMib
		rtImg = rt.desiredImageRef
	}
	var storeIPs []string
	var storeVCPU uint32
	var storeMem uint64
	var storeImg string
	if s.store != nil {
		if w, ok := s.store.GetWorkload(tenant, vmName); ok && w != nil && w.Spec != nil {
			storeIPs = workloadSpecIPs(w)
			if w.Spec.Vcpu > 0 {
				storeVCPU = w.Spec.Vcpu
			}
			if w.Spec.MemoryMib > 0 {
				storeMem = w.Spec.MemoryMib
			}
			if w.Spec.ImageRef != "" {
				storeImg = w.Spec.ImageRef
			}
		}
	}
	if rt != nil && rt.synthesizedStoreNICs && sameIPSet(storeIPs, rt.synthesizedStoreIPs) {
		storeIPs = nil
	}
	desiredIPs := rtIPs
	if len(storeIPs) > 0 {
		desiredIPs = storeIPs
	}
	desiredVCPU := rtVCPU
	if storeVCPU > 0 {
		desiredVCPU = storeVCPU
	}
	staleVMCallback := rt != nil &&
		((len(storeIPs) > 0 && len(rtIPs) > 0 && !sameIPSet(storeIPs, rtIPs)) ||
			(storeVCPU > 0 && rtVCPU > 0 && storeVCPU != rtVCPU) ||
			(storeMem > 0 && rtMem > 0 && storeMem != rtMem) ||
			(storeImg != "" && rtImg != "" && storeImg != rtImg))
	return desiredIPs, desiredVCPU, staleVMCallback
}

func isVMIFailureSupersededByEntry(
	rt *vmRuntimeState,
	failDeletion bool,
	staleVMCallback bool,
	failKey string,
	failName string,
	failOwnerVMUID string,
	failTime time.Time,
	failGen int64,
	failVCPU uint32,
	failIPs []string,
	failSeq uint64,
	failEverActive bool,
	desiredIPs []string,
	desiredVCPU uint32,
	entry vmiLiveEntry,
) bool {
	if !entry.creationTime.IsZero() && !failTime.IsZero() && !entry.creationTime.Equal(failTime) {
		return entry.creationTime.After(failTime)
	}
	if entry.vmGen > 0 && failGen > 0 && entry.vmGen != failGen {
		return entry.vmGen > failGen
	}
	if rt.vmUID != "" && entry.ownerVMUID != "" && failOwnerVMUID != "" && entry.ownerVMUID != failOwnerVMUID {
		return entry.ownerVMUID == rt.vmUID
	}
	if !staleVMCallback && rt.activeVMIUID != "" {
		if entry.uid == rt.activeVMIUID && failKey != rt.activeVMIUID {
			return true
		}
		if failKey == rt.activeVMIUID && entry.uid != rt.activeVMIUID {
			return false
		}
	} else if !staleVMCallback && rt.activeVMIName != "" {
		if entry.name == rt.activeVMIName && failName != rt.activeVMIName {
			return true
		}
		if failName == rt.activeVMIName && entry.name != rt.activeVMIName {
			return false
		}
	}
	if len(desiredIPs) > 0 {
		entryHealthyDesired := strings.EqualFold(entry.phase, "Running") && hasAllIPs(entry.liveIPs, desiredIPs)
		failMatchesDesired := len(failIPs) > 0 && hasAllIPs(failIPs, desiredIPs)
		if entryHealthyDesired && !failMatchesDesired {
			return true
		}
		if failMatchesDesired && !entryHealthyDesired && !failEverActive {
			return false
		}
	}
	if desiredVCPU > 0 && entry.vcpu > 0 && failVCPU > 0 && entry.vcpu != failVCPU {
		if strings.EqualFold(entry.phase, "Running") && entry.vcpu == desiredVCPU {
			return true
		}
		if failVCPU == desiredVCPU && !failEverActive {
			return false
		}
	}
	if failEverActive {
		return entry.seq > failSeq
	}
	if failDeletion && strings.EqualFold(entry.phase, "Running") &&
		(len(desiredIPs) == 0 || hasAllIPs(entry.liveIPs, desiredIPs)) &&
		(desiredVCPU == 0 || entry.vcpu == 0 || entry.vcpu == desiredVCPU) {
		return true
	}
	return false
}

func summarizeVMRuntimeLocked(rt *vmRuntimeState) (hasActiveVMI bool, aggStatus arkv1.WorkloadStatus, aggDetail string, hasActivePods bool, aggIPs []string) {
	aggStatus = arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING
	aggDetail = "Provisioning"
	seen := make(map[string]bool)
	addIPs := func(ips []string) {
		for _, ip := range ips {
			if ip != "" && !seen[ip] {
				seen[ip] = true
				aggIPs = append(aggIPs, ip)
			}
		}
	}
	for _, entry := range rt.vmis {
		hasActiveVMI = true
		if strings.EqualFold(entry.phase, "Running") {
			aggStatus = arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
			aggDetail = "Healthy"
		}
		addIPs(entry.liveIPs)
	}
	for _, entry := range rt.launcherPods {
		hasActivePods = true
		addIPs(entry.liveIPs)
	}
	return
}

func (s *ClusterSyncer) onVMUpsert(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	statusStr, _, _ := unstructured.NestedString(u.Object, "status", "printableStatus")
	status, detail := mapVMStatus(statusStr, u)

	nodeName, _, _ := unstructured.NestedString(u.Object, "status", "nodeName")
	if nodeName == "" {
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "node_name")
	}
	vcpu := nestedUint32(u.Object, "spec", "vcpu")
	if vcpu == 0 {
		vcpu = nestedUint32(u.Object, "spec", "template", "spec", "domain", "cpu", "cores")
	}
	memMib := nestedUint64(u.Object, "spec", "memory_mib")
	if memMib == 0 {
		if memStr, ok, _ := unstructured.NestedString(u.Object, "spec", "template", "spec", "domain", "resources", "requests", "memory"); ok {
			memMib = parseMemoryMiB(memStr)
		}
	}
	imgRef, _, _ := unstructured.NestedString(u.Object, "spec", "image_ref")

	w := &arkv1.Workload{
		Id:           id,
		TenantId:     tenant,
		Name:         u.GetName(),
		Kind:         arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:       status,
		StatusDetail: detail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      vcpu,
			MemoryMib: memMib,
			ImageRef:  imgRef,
			Nics:      extractSpecNicsOnly(u),
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: extractRelations(u, nodeName),
	}
	eventIPs := extractVMDesiredIPs(u)
	var prev *arkv1.Workload
	if s.store != nil {
		if cur, ok := s.store.GetWorkload(tenant, u.GetName()); ok && cur != nil {
			prev = cur
		}
	}

	s.mu.Lock()
	rtExisting := s.vmRuntime[tenant+"/"+u.GetName()]
	prevIsSynthesized := rtExisting != nil && rtExisting.synthesizedStoreNICs &&
		sameIPSet(workloadSpecIPs(prev), rtExisting.synthesizedStoreIPs)
	sameUIDExisting := rtExisting != nil && (rtExisting.vmUID == "" || u.GetUID() == "" || string(u.GetUID()) == rtExisting.vmUID)
	olderGen := sameUIDExisting && rtExisting.vmGeneration > 0 && u.GetGeneration() > 0 && u.GetGeneration() < rtExisting.vmGeneration
	incomingMatchesPrevRT := rtExisting != nil && rtExisting.vmPresent &&
		(len(eventIPs) == 0 || len(rtExisting.desiredIPs) == 0 || sameIPSet(eventIPs, rtExisting.desiredIPs)) &&
		(vcpu == 0 || rtExisting.desiredVCPU == 0 || vcpu == rtExisting.desiredVCPU) &&
		(memMib == 0 || rtExisting.desiredMemoryMib == 0 || memMib == rtExisting.desiredMemoryMib) &&
		(imgRef == "" || rtExisting.desiredImageRef == "" || imgRef == rtExisting.desiredImageRef) &&
		(u.GetGeneration() == 0 || rtExisting.vmGeneration == 0 || u.GetGeneration() <= rtExisting.vmGeneration)
	storeDiffersFromIncoming := false
	if prev != nil && prev.Spec != nil && !prevIsSynthesized {
		prevIPs := workloadSpecIPs(prev)
		if (len(prevIPs) > 0 && len(eventIPs) > 0 && !sameIPSet(prevIPs, eventIPs)) ||
			(prev.Spec.Vcpu > 0 && vcpu > 0 && prev.Spec.Vcpu != vcpu) ||
			(prev.Spec.MemoryMib > 0 && memMib > 0 && prev.Spec.MemoryMib != memMib) ||
			(prev.Spec.ImageRef != "" && imgRef != "" && prev.Spec.ImageRef != imgRef) {
			storeDiffersFromIncoming = true
		}
	}
	preserveExistingSpec := !prevIsSynthesized && (olderGen || (incomingMatchesPrevRT && storeDiffersFromIncoming))
	s.mu.Unlock()

	preserveWorkloadFields(s.store, w, preserveExistingSpec, prevIsSynthesized)
	s.store.UpsertWorkload(w)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, u.GetName())
	rt.ownerID = id
	sameUID := rt.vmUID == "" || u.GetUID() == "" || string(u.GetUID()) == rt.vmUID
	skipOlderRTUpdate := sameUID && rt.vmGeneration > 0 && u.GetGeneration() > 0 && u.GetGeneration() < rt.vmGeneration
	if !skipOlderRTUpdate {
		rt.vmUID = string(u.GetUID())
		rt.vmGeneration = u.GetGeneration()
		rt.activeVMIUID, rt.activeVMIName = extractVMActiveVMIIdentity(u)
		if vcpu > 0 {
			rt.desiredVCPU = vcpu
		}
		if memMib > 0 {
			rt.desiredMemoryMib = memMib
		}
		if imgRef != "" {
			rt.desiredImageRef = imgRef
		}
		if len(eventIPs) > 0 {
			rt.desiredIPs = eventIPs
			if !storeDiffersFromIncoming {
				rt.synthesizedStoreNICs = false
				rt.synthesizedStoreIPs = nil
			}
		}
	}
	rt.vmPresent = true
	rt.vmDeleted = false
	s.mu.Unlock()

	if obs := s.getBatchObserver(); obs != nil && isFatalVMStatusString(detail) {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         u.GetName(),
			OwnerID:      id,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
			StatusDetail: detail,
			LiveIPs:      nil,
		})
	}
}

func (s *ClusterSyncer) onVMIUpsert(u *unstructured.Unstructured) {
	tenant := resourceTenant(u)
	vmName := vmiOwnerVMName(u)
	vmiKey := runtimeObjKey(u)
	vmiTime := u.GetCreationTimestamp().Time
	failDeletion := u.GetDeletionTimestamp() != nil
	ownerVMUID := extractOwnerUIDByKind(u, "VirtualMachine")
	vmiGen := extractRuntimeGeneration(u)
	vmiVCPU := extractVMIVCPU(u)
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	nodeName, _, _ := unstructured.NestedString(u.Object, "status", "nodeName")
	vmiIPs := extractVMILiveIPs(u)
	isFailed := strings.EqualFold(phase, "Failed")
	isSucceeded := strings.EqualFold(phase, "Succeeded")
	isTerminal := isFailed || isSucceeded

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	rt.everHadRuntime = true
	if rt.ownerID == "" {
		rt.ownerID = vmName
	}
	ownerID := rt.ownerID
	vmiSeq := ensureRuntimeSeqLocked(rt, &rt.vmiSeqByKey, vmiKey)
	prevMeta, hasMeta := rt.vmiMetaByKey[vmiKey]
	if ownerVMUID == "" && hasMeta {
		ownerVMUID = prevMeta.ownerVMUID
	}
	if vmiGen == 0 && hasMeta {
		vmiGen = prevMeta.vmGen
	}
	if vmiVCPU == 0 && hasMeta {
		vmiVCPU = prevMeta.vcpu
	}
	if len(vmiIPs) == 0 && hasMeta && len(prevMeta.liveIPs) > 0 {
		vmiIPs = prevMeta.liveIPs
	}
	if vmiTime.IsZero() && hasMeta {
		vmiTime = prevMeta.creationTime
	}
	rt.vmiMetaByKey[vmiKey] = vmiRuntimeMeta{
		uid:          vmiKey,
		name:         u.GetName(),
		ownerVMUID:   ownerVMUID,
		vmGen:        vmiGen,
		vcpu:         vmiVCPU,
		creationTime: vmiTime,
		liveIPs:      vmiIPs,
	}
	wasEverActive := rt.everActiveVMI[vmiKey]
	if isTerminal {
		delete(rt.vmis, vmiKey)
	} else {
		rt.everActiveVMI[vmiKey] = true
		rt.vmis[vmiKey] = vmiLiveEntry{
			uid:          vmiKey,
			name:         u.GetName(),
			ownerVMUID:   ownerVMUID,
			vmGen:        vmiGen,
			vcpu:         vmiVCPU,
			creationTime: vmiTime,
			seq:          vmiSeq,
			phase:        phase,
			liveIPs:      vmiIPs,
		}
	}
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	desiredIPs, desiredVCPU, staleVMCallback := s.desiredVMSpecLocked(tenant, vmName, rt)
	supersededFailure := false
	if isFailed {
		if !hasActiveVMI {
			if (rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID) ||
				(rt.vmGeneration > 0 && vmiGen > 0 && vmiGen < rt.vmGeneration) ||
				(!staleVMCallback && rt.activeVMIUID != "" && vmiKey != rt.activeVMIUID) {
				supersededFailure = true
			}
		} else {
			for _, entry := range rt.vmis {
				if isVMIFailureSupersededByEntry(
					rt, failDeletion, staleVMCallback, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiVCPU, vmiIPs, vmiSeq, wasEverActive,
					desiredIPs, desiredVCPU, entry,
				) {
					supersededFailure = true
					break
				}
			}
		}
	}
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	if !hasActiveVMI && !hasActivePods && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if !isTerminal && len(vmiIPs) > 0 {
		if synthesized := s.syncStoreVMFromVMI(tenant, vmName, nodeName, vmiIPs); synthesized {
			s.mu.Lock()
			if curRT := s.vmRuntime[tenant+"/"+vmName]; curRT != nil && len(curRT.desiredIPs) == 0 {
				curRT.synthesizedStoreNICs = true
				curRT.synthesizedStoreIPs = append([]string(nil), vmiIPs...)
			}
			s.mu.Unlock()
		}
	}

	obs := s.getBatchObserver()
	if isFailed && !supersededFailure && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
			StatusDetail: "Failed",
			LiveIPs:      aggIPs,
		})
		if !hasActiveVMI && !hasActivePods {
			if vmDeleted {
				s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
			} else if !vmPresent {
				obs.OnRuntimeSyncComplete(context.Background())
			}
		}
		return
	}
	if !hasActiveVMI && !hasActivePods {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func (s *ClusterSyncer) onVMIDelete(u *unstructured.Unstructured) {
	tenant := resourceTenant(u)
	vmName := vmiOwnerVMName(u)
	vmiKey := runtimeObjKey(u)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	ownerID := rt.ownerID
	if ownerID == "" {
		ownerID = vmName
	}
	delete(rt.vmis, vmiKey)
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	if !hasActiveVMI && !hasActivePods && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	obs := s.getBatchObserver()
	if !hasActiveVMI && !hasActivePods {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func (s *ClusterSyncer) syncStoreVMFromVMI(tenant, vmName, nodeName string, vmiIPs []string) bool {
	if s.store == nil {
		return false
	}
	cur, ok := s.store.GetWorkload(tenant, vmName)
	if !ok || cur == nil {
		return false
	}
	if nodeName != "" {
		cur.NodeName = nodeName
		if cur.Relations != nil {
			cur.Relations.NodeId = nodeName
		}
	}
	if cur.Spec == nil {
		cur.Spec = &arkv1.WorkloadSpec{}
	}
	synthesized := false
	if len(cur.Spec.Nics) == 0 {
		synthesized = true
		for idx, ip := range vmiIPs {
			nicName := fmt.Sprintf("eth%d", idx)
			cur.Spec.Nics = append(cur.Spec.Nics, &arkv1.NetworkAttachment{
				NicName:   nicName,
				IpAddress: ip,
			})
		}
	}
	s.store.UpsertWorkload(cur)
	return synthesized
}

func (s *ClusterSyncer) finishVMRuntimeDeletion(tenant, vmName, ownerID string, obs watchdog.RuntimeEventObserver) {
	if s.store != nil {
		if obs != nil {
			s.store.ReleaseUnprotectedWorkloadIPs(ownerID, vmName, obs.IsIPHeldByActiveBatch)
		} else {
			s.store.ReleaseObservedWorkloadIPs(ownerID, vmName)
		}
	}
	if obs != nil {
		obs.OnWorkloadDeleted(context.Background(), tenant, vmName, ownerID, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE)
	}
}

func (s *ClusterSyncer) onPodUpsert(u *unstructured.Unstructured) {
	if isVirtLauncherPod(u) {
		s.onLauncherPodUpsert(u)
		return
	}
	id := resourceID(u)
	tenant := resourceTenant(u)
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	status, detail := mapPodStatus(phase)
	s.mu.Lock()
	if s.podRuntime == nil {
		s.podRuntime = make(map[string]bool)
	}
	podKey := tenant + "/" + u.GetName()
	s.podRuntime[podKey] = true
	s.mu.Unlock()

	nodeName, _, _ := unstructured.NestedString(u.Object, "spec", "nodeName")
	if nodeName == "" {
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "node_name")
	}
	vcpu := nestedUint32(u.Object, "spec", "vcpu")
	memMib := nestedUint64(u.Object, "spec", "memory_mib")
	imgRef, _, _ := unstructured.NestedString(u.Object, "spec", "image_ref")
	if containers, ok, _ := unstructured.NestedSlice(u.Object, "spec", "containers"); ok && len(containers) > 0 {
		if c0, ok := containers[0].(map[string]any); ok {
			if imgRef == "" {
				imgRef, _ = c0["image"].(string)
			}
			if vcpu == 0 {
				if cpuStr, ok, _ := unstructured.NestedString(c0, "resources", "requests", "cpu"); ok {
					vcpu = parseCPUCores(cpuStr)
				}
			}
			if memMib == 0 {
				if memStr, ok, _ := unstructured.NestedString(c0, "resources", "requests", "memory"); ok {
					memMib = parseMemoryMiB(memStr)
				}
			}
		}
	}

	w := &arkv1.Workload{
		Id:           id,
		TenantId:     tenant,
		Name:         u.GetName(),
		Kind:         arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Status:       status,
		StatusDetail: detail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      vcpu,
			MemoryMib: memMib,
			ImageRef:  imgRef,
			Nics:      extractSpecNicsOnly(u),
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: extractRelations(u, nodeName),
	}
	preserveWorkloadFields(s.store, w, false, false)
	s.store.UpsertWorkload(w)
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         u.GetName(),
			OwnerID:      id,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_POD,
			Status:       status,
			StatusDetail: detail,
			LiveIPs:      extractPodLiveIPs(u),
		})
	}
}

func (s *ClusterSyncer) onLauncherPodUpsert(u *unstructured.Unstructured) {
	tenant, vmName, vmiUID := s.resolveLauncherPodOwner(u)
	if vmName == "" {
		return
	}
	podKey := runtimeObjKey(u)
	podTime := u.GetCreationTimestamp().Time
	failDeletion := u.GetDeletionTimestamp() != nil
	podGen := extractRuntimeGeneration(u)
	var ownerVMIName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			ownerVMIName = ref.Name
			break
		}
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	podIPs := extractPodLiveIPs(u)
	isFailed := strings.EqualFold(phase, "Failed")
	isSucceeded := strings.EqualFold(phase, "Succeeded")
	isTerminal := isFailed || isSucceeded

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	rt.everHadRuntime = true
	if rt.ownerID == "" {
		rt.ownerID = vmName
	}
	ownerID := rt.ownerID
	podSeq := ensureRuntimeSeqLocked(rt, &rt.podSeqByKey, podKey)
	wasEverActive := rt.everActivePod[podKey]

	ownerMeta, hasOwnerMeta := rt.vmiMetaByKey[vmiUID]
	ownerActive, ownsActive := rt.vmis[vmiUID]
	ownerVMUID := ""
	ownerVCPU := uint32(0)
	if ownsActive {
		ownerVMUID = ownerActive.ownerVMUID
		ownerVCPU = ownerActive.vcpu
		if podGen == 0 {
			podGen = ownerActive.vmGen
		}
	} else if hasOwnerMeta {
		ownerVMUID = ownerMeta.ownerVMUID
		ownerVCPU = ownerMeta.vcpu
		if podGen == 0 {
			podGen = ownerMeta.vmGen
		}
	}
	if isTerminal {
		delete(rt.launcherPods, podKey)
	} else {
		rt.everActivePod[podKey] = true
		rt.launcherPods[podKey] = launcherPodEntry{
			uid:          podKey,
			name:         u.GetName(),
			vmiUID:       vmiUID,
			vmiName:      ownerVMIName,
			ownerVMUID:   ownerVMUID,
			vmGen:        podGen,
			creationTime: podTime,
			seq:          podSeq,
			phase:        phase,
			liveIPs:      podIPs,
		}
	}
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	desiredIPs, desiredVCPU, staleVMCallback := s.desiredVMSpecLocked(tenant, vmName, rt)
	supersededFailure := false
	if isFailed && (hasActiveVMI || hasActivePods) {
		if hasActiveVMI {
			ownerSeq := rt.vmiSeqByKey[vmiUID]
			refTime := podTime
			refName := ownerVMIName
			refIPs := podIPs
			refEverActive := wasEverActive || rt.everActiveVMI[vmiUID]
			if ownsActive {
				if !ownerActive.creationTime.IsZero() {
					refTime = ownerActive.creationTime
				}
				if ownerActive.name != "" {
					refName = ownerActive.name
				}
				if len(refIPs) == 0 {
					refIPs = ownerActive.liveIPs
				}
			} else if hasOwnerMeta {
				if !ownerMeta.creationTime.IsZero() {
					refTime = ownerMeta.creationTime
				}
				if ownerMeta.name != "" {
					refName = ownerMeta.name
				}
				if len(refIPs) == 0 {
					refIPs = ownerMeta.liveIPs
				}
			}
			for _, entry := range rt.vmis {
				if entry.uid == vmiUID {
					continue
				}
				if isVMIFailureSupersededByEntry(
					rt, failDeletion, staleVMCallback, vmiUID, refName, ownerVMUID, refTime, podGen, ownerVCPU, refIPs, ownerSeq, refEverActive,
					desiredIPs, desiredVCPU, entry,
				) {
					supersededFailure = true
					break
				}
				if !ownsActive && !hasOwnerMeta && strings.EqualFold(entry.phase, "Running") &&
					(entry.creationTime.IsZero() || refTime.IsZero() || !refTime.After(entry.creationTime)) &&
					!(entry.vmGen > 0 && podGen > 0 && podGen > entry.vmGen) {
					supersededFailure = true
					break
				}
			}
		}
		if !supersededFailure {
			for _, entry := range rt.launcherPods {
				if entry.vmiUID == vmiUID && vmiUID != "" {
					continue
				}
				if !entry.creationTime.IsZero() && !podTime.IsZero() && !entry.creationTime.Equal(podTime) {
					if entry.creationTime.After(podTime) {
						supersededFailure = true
						break
					}
					continue
				}
				if entry.vmGen > 0 && podGen > 0 && entry.vmGen != podGen {
					if entry.vmGen > podGen {
						supersededFailure = true
						break
					}
					continue
				}
				if !staleVMCallback && rt.activeVMIUID != "" && vmiUID != "" {
					if entry.vmiUID == rt.activeVMIUID && vmiUID != rt.activeVMIUID {
						supersededFailure = true
						break
					}
					if vmiUID == rt.activeVMIUID && entry.vmiUID != rt.activeVMIUID {
						continue
					}
				}
				if len(desiredIPs) > 0 && strings.EqualFold(entry.phase, "Running") &&
					hasAllIPs(entry.liveIPs, desiredIPs) &&
					!(len(podIPs) > 0 && hasAllIPs(podIPs, desiredIPs)) {
					supersededFailure = true
					break
				}
				if wasEverActive {
					if entry.seq > podSeq {
						supersededFailure = true
						break
					}
					continue
				}
				if failDeletion && strings.EqualFold(entry.phase, "Running") &&
					(len(desiredIPs) == 0 || hasAllIPs(entry.liveIPs, desiredIPs)) {
					supersededFailure = true
					break
				}
			}
		}
	}
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	if !hasActiveVMI && !hasActivePods && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	obs := s.getBatchObserver()
	if isFailed && !supersededFailure && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
			StatusDetail: "Failed",
			LiveIPs:      aggIPs,
		})
		if !hasActiveVMI && !hasActivePods {
			if vmDeleted {
				s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
			} else if !vmPresent {
				obs.OnRuntimeSyncComplete(context.Background())
			}
		}
		return
	}
	if !hasActiveVMI && !hasActivePods {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func (s *ClusterSyncer) onLauncherPodDelete(u *unstructured.Unstructured) {
	tenant, vmName, _ := s.resolveLauncherPodOwner(u)
	if vmName == "" {
		return
	}
	podKey := runtimeObjKey(u)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	ownerID := rt.ownerID
	if ownerID == "" {
		ownerID = vmName
	}
	delete(rt.launcherPods, podKey)
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	if !hasActiveVMI && !hasActivePods && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	obs := s.getBatchObserver()
	if !hasActiveVMI && !hasActivePods {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func preserveWorkloadFields(store *cache.Store, w *arkv1.Workload, preserveExistingSpec bool, prevSynthesizedNICs bool) {
	if store == nil || w == nil {
		return
	}
	prev, ok := store.GetWorkload(w.TenantId, w.Name)
	if !ok || prev == nil {
		return
	}
	if w.Revision == nil && prev.Revision != nil {
		w.Revision = prev.Revision
	}
	if w.Telemetry == nil && prev.Telemetry != nil {
		w.Telemetry = prev.Telemetry
	}
	if w.NodeName == "" && prev.NodeName != "" {
		w.NodeName = prev.NodeName
	}
	if (w.CreatedAt == nil || w.CreatedAt.AsTime().IsZero()) && prev.CreatedAt != nil {
		w.CreatedAt = prev.CreatedAt
	}
	hasCommittedRev := prev.Revision != nil && strings.TrimSpace(prev.Revision.Id) != ""
	keepCommittedSpec := hasCommittedRev || preserveExistingSpec
	if w.Relations == nil && prev.Relations != nil {
		w.Relations = &arkv1.ResourceRelations{}
	}
	if w.Relations != nil && prev.Relations != nil {
		if prev.Relations.VpcId != "" && (keepCommittedSpec || w.Relations.VpcId == "") {
			w.Relations.VpcId = prev.Relations.VpcId
		}
		if prev.Relations.SubnetId != "" && (keepCommittedSpec || w.Relations.SubnetId == "") {
			w.Relations.SubnetId = prev.Relations.SubnetId
		}
		if w.Relations.NodeId == "" && prev.Relations.NodeId != "" {
			w.Relations.NodeId = prev.Relations.NodeId
		}
	}
	if w.Spec == nil && prev.Spec != nil {
		w.Spec = &arkv1.WorkloadSpec{}
	}
	if w.Spec != nil && prev.Spec != nil {
		if keepCommittedSpec {
			if prev.Spec.Vcpu > 0 {
				w.Spec.Vcpu = prev.Spec.Vcpu
			}
			if prev.Spec.MemoryMib > 0 {
				w.Spec.MemoryMib = prev.Spec.MemoryMib
			}
			if prev.Spec.ImageRef != "" {
				w.Spec.ImageRef = prev.Spec.ImageRef
			}
			if prev.Spec.GpuProfile != "" {
				w.Spec.GpuProfile = prev.Spec.GpuProfile
			}
			if !prevSynthesizedNICs && len(prev.Spec.Nics) > 0 {
				w.Spec.Nics = prev.Spec.Nics
			}
			if len(prev.Spec.Volumes) > 0 {
				w.Spec.Volumes = prev.Spec.Volumes
			}
			return
		}
		if w.Spec.Vcpu == 0 && prev.Spec.Vcpu > 0 {
			w.Spec.Vcpu = prev.Spec.Vcpu
		}
		if w.Spec.MemoryMib == 0 && prev.Spec.MemoryMib > 0 {
			w.Spec.MemoryMib = prev.Spec.MemoryMib
		}
		if w.Spec.ImageRef == "" && prev.Spec.ImageRef != "" {
			w.Spec.ImageRef = prev.Spec.ImageRef
		}
		if w.Spec.GpuProfile == "" {
			w.Spec.GpuProfile = prev.Spec.GpuProfile
		}
		if !prevSynthesizedNICs && len(w.Spec.Nics) == 0 && len(prev.Spec.Nics) > 0 {
			w.Spec.Nics = prev.Spec.Nics
		}
		if len(w.Spec.Volumes) == 0 && len(prev.Spec.Volumes) > 0 {
			w.Spec.Volumes = prev.Spec.Volumes
		}
	}
}

func (s *ClusterSyncer) HandleVMUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMUpsert(u)
	}
}

func (s *ClusterSyncer) HandleVMIUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMIUpsert(u)
	}
}

func (s *ClusterSyncer) HandlePodUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onPodUpsert(u)
	}
}

func (s *ClusterSyncer) HandleVMDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMDelete(u)
	}
}

func (s *ClusterSyncer) HandleVMIDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMIDelete(u)
	}
}

func (s *ClusterSyncer) HandlePodDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onPodDelete(u)
	}
}

func (s *ClusterSyncer) HandleFluxKustomizationUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onFluxKustomizationUpsert(u)
	}
}

func (s *ClusterSyncer) onVMDelete(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	s.store.DeleteWorkload(id)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, u.GetName())
	if id != "" {
		rt.ownerID = id
	}
	rt.vmPresent = false
	rt.vmDeleted = true
	hasActiveVMI, _, _, hasActivePods, _ := summarizeVMRuntimeLocked(rt)
	everHad := rt.everHadRuntime
	if !hasActiveVMI && !hasActivePods {
		delete(s.vmRuntime, tenant+"/"+u.GetName())
	}
	s.mu.Unlock()

	if !hasActiveVMI && !hasActivePods {
		s.finishVMRuntimeDeletion(tenant, u.GetName(), id, s.getBatchObserver())
		return
	}
	_ = everHad
}

func (s *ClusterSyncer) onPodDelete(u *unstructured.Unstructured) {
	if isVirtLauncherPod(u) {
		s.onLauncherPodDelete(u)
		return
	}
	s.mu.Lock()
	if s.podRuntime != nil {
		delete(s.podRuntime, resourceTenant(u)+"/"+u.GetName())
	}
	s.mu.Unlock()
	s.onWorkloadDeleteKind(u, arkv1.ResourceKind_RESOURCE_KIND_POD)
}

func (s *ClusterSyncer) onWorkloadDeleteKind(u *unstructured.Unstructured, kind arkv1.ResourceKind) {
	id := resourceID(u)
	s.store.DeleteWorkload(id)
	if obs := s.getBatchObserver(); obs != nil {
		s.store.ReleaseUnprotectedWorkloadIPs(id, u.GetName(), obs.IsIPHeldByActiveBatch)
		obs.OnWorkloadDeleted(context.Background(), resourceTenant(u), u.GetName(), id, kind)
		return
	}
	s.store.ReleaseObservedWorkloadIPs(id, u.GetName())
}

func (s *ClusterSyncer) onFluxKustomizationUpsert(u *unstructured.Unstructured) {
	obs := s.getBatchObserver()
	if obs == nil || u == nil {
		return
	}
	sourceKind, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "kind")
	sourceName, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "name")
	sourceNS, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "namespace")
	specPath, _, _ := unstructured.NestedString(u.Object, "spec", "path")
	applied, _, _ := unstructured.NestedString(u.Object, "status", "lastAppliedRevision")
	attempted, _, _ := unstructured.NestedString(u.Object, "status", "lastAttemptedRevision")
	out := watchdog.FluxReconcileObservation{
		Name:               u.GetName(),
		Namespace:          u.GetNamespace(),
		SourceRefKind:      sourceKind,
		SourceRefName:      sourceName,
		SourceRefNamespace: sourceNS,
		Path:               specPath,
		Generation:         nestedInt64(u.Object, "metadata", "generation"),
		ObservedGeneration: nestedInt64(u.Object, "status", "observedGeneration"),
		AppliedRevision:    applied,
		AttemptedRevision:  attempted,
	}
	if conds, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions"); ok {
		for _, item := range conds {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cType := asString(m["type"])
			cStatus := asString(m["status"])
			cReason := asString(m["reason"])
			cMsg := asString(m["message"])
			cObsGen := asInt64(m["observedGeneration"])
			if cType == "Stalled" && strings.EqualFold(cStatus, "True") {
				out.Fatal = true
				out.Failed = true
				if cReason != "" {
					out.Reason = cReason
				}
				if cMsg != "" {
					out.Message = cMsg
				}
			} else if cType == "Ready" {
				out.ReadyObservedGen = cObsGen
				if strings.EqualFold(cStatus, "True") {
					out.Ready = true
				} else if strings.EqualFold(cStatus, "False") {
					out.Failed = true
					if out.Reason == "" {
						out.Reason = cReason
					}
					if out.Message == "" {
						out.Message = cMsg
					}
					if isFatalFluxReason(cReason) {
						out.Fatal = true
					}
				}
			}
		}
	}
	obs.OnFluxKustomizationObserved(context.Background(), out)
}

func (s *ClusterSyncer) onFluxKustomizationDelete(_ *unstructured.Unstructured) {}

func runtimeObjKey(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	if uid := string(u.GetUID()); uid != "" {
		return uid
	}
	return u.GetName()
}

func vmiOwnerVMName(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachine" && ref.Name != "" {
			return ref.Name
		}
	}
	if labels := u.GetLabels(); labels != nil {
		if name := labels["vm.kubevirt.io/name"]; name != "" {
			return name
		}
		if name := labels["kubevirt.io/domain"]; name != "" {
			return name
		}
	}
	return u.GetName()
}

func (s *ClusterSyncer) resolveLauncherPodOwner(u *unstructured.Unstructured) (string, string, string) {
	if u == nil {
		return "", "", ""
	}
	tenant := resourceTenant(u)
	var vmiUID, vmiName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			vmiUID = string(ref.UID)
			vmiName = ref.Name
			break
		}
	}
	if labels := u.GetLabels(); labels != nil {
		if vmName := labels["vm.kubevirt.io/name"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
		if vmName := labels["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if vmName := anns["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	prefix := tenant + "/"
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, rt := range s.vmRuntime {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		vmName := strings.TrimPrefix(key, prefix)
		for keyUID, entry := range rt.vmis {
			if (vmiUID != "" && keyUID == vmiUID) || (vmiName != "" && entry.name == vmiName) {
				return tenant, vmName, vmiUID
			}
		}
	}
	if vmiName != "" {
		return tenant, vmiName, vmiUID
	}
	podName := u.GetName()
	if strings.HasPrefix(podName, "virt-launcher-") {
		trimmed := strings.TrimPrefix(podName, "virt-launcher-")
		if idx := strings.LastIndex(trimmed, "-"); idx > 0 {
			return tenant, trimmed[:idx], vmiUID
		}
		return tenant, trimmed, vmiUID
	}
	return tenant, "", vmiUID
}

func isFatalVMStatusString(detail string) bool {
	switch strings.TrimSpace(detail) {
	case "ErrorUnschedulable", "CrashLoopBackOff", "Failed":
		return true
	default:
		return false
	}
}

func isVirtLauncherPod(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	labels := u.GetLabels()
	return labels != nil && labels["kubevirt.io"] == "virt-launcher"
}

func isFatalFluxReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "ValidationFailed", "BuildFailed", "PruneFailed", "ApplyFailed", "FatalReconcileError":
		return true
	default:
		return false
	}
}

func extractVMILiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	addIP := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
			if cleaned != "" && !seen[cleaned] {
				seen[cleaned] = true
				ips = append(ips, cleaned)
			}
		}
	}
	if ifaces, ok, _ := unstructured.NestedSlice(u.Object, "status", "interfaces"); ok {
		for _, item := range ifaces {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			addIP(asString(m["ipAddress"]))
			if rawList, ok := m["ipAddresses"].([]any); ok {
				for _, entry := range rawList {
					addIP(asString(entry))
				}
			}
		}
	}
	return ips
}

func extractPodLiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	addIP := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
			if cleaned != "" && !seen[cleaned] {
				seen[cleaned] = true
				ips = append(ips, cleaned)
			}
		}
	}
	if podIP, ok, _ := unstructured.NestedString(u.Object, "status", "podIP"); ok {
		addIP(podIP)
	}
	if podIPs, ok, _ := unstructured.NestedSlice(u.Object, "status", "podIPs"); ok {
		for _, item := range podIPs {
			if m, ok := item.(map[string]any); ok {
				addIP(asString(m["ip"]))
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			addIP(raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				addIP(v)
			}
		}
		if raw := anns["ark.cloud/observed-ips"]; raw != "" {
			addIP(raw)
		}
	}
	return ips
}

func (s *ClusterSyncer) onVpcUpsert(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	cidr, _, _ := unstructured.NestedString(u.Object, "spec", "cidr_block")
	if cidr == "" {
		cidr, _, _ = unstructured.NestedString(u.Object, "spec", "cidrBlock")
	}
	router, _, _ := unstructured.NestedString(u.Object, "spec", "router_name")
	if router == "" {
		router, _, _ = unstructured.NestedString(u.Object, "status", "router")
	}
	synced := true
	if standby, found, _ := unstructured.NestedBool(u.Object, "status", "standby"); found {
		synced = standby
	}
	s.store.UpsertVpc(&arkv1.Vpc{
		Id:         id,
		TenantId:   tenant,
		Name:       u.GetName(),
		CidrBlock:  cidr,
		RouterName: router,
		Vni:        nestedUint32(u.Object, "spec", "vni"),
		Mtu:        nestedUint32(u.Object, "spec", "mtu"),
		Synced:     synced,
	})
}

func (s *ClusterSyncer) onVpcDelete(u *unstructured.Unstructured) {
	s.store.DeleteVpc(resourceID(u))
}

func (s *ClusterSyncer) onSubnetUpsert(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	vpcID, _, _ := unstructured.NestedString(u.Object, "spec", "vpc_id")
	if vpcID == "" {
		vpcID, _, _ = unstructured.NestedString(u.Object, "spec", "vpc")
	}
	cidr, _, _ := unstructured.NestedString(u.Object, "spec", "cidr_block")
	if cidr == "" {
		cidr, _, _ = unstructured.NestedString(u.Object, "spec", "cidrBlock")
	}
	gw, _, _ := unstructured.NestedString(u.Object, "spec", "gateway_ip")
	if gw == "" {
		gw, _, _ = unstructured.NestedString(u.Object, "spec", "gateway")
	}
	vlan := nestedUint32(u.Object, "spec", "vlan_id")
	if vlan == 0 {
		vlan = nestedUint32(u.Object, "spec", "vlan")
	}
	nat, foundNat, _ := unstructured.NestedBool(u.Object, "spec", "nat_outgoing")
	if !foundNat {
		nat, _, _ = unstructured.NestedBool(u.Object, "spec", "natOutgoing")
	}
	usingIPs := nestedUint32(u.Object, "status", "v4usingIPs")
	availIPs := nestedUint32(u.Object, "status", "v4availableIPs")
	totalIPs := usingIPs + availIPs
	if totalIPs == 0 {
		totalIPs = 253
	}

	s.store.UpsertSubnet(&arkv1.Subnet{
		Id:           id,
		TenantId:     tenant,
		VpcId:        vpcID,
		Name:         u.GetName(),
		CidrBlock:    cidr,
		GatewayIp:    gw,
		VlanId:       vlan,
		Mtu:          nestedUint32(u.Object, "spec", "mtu"),
		NatOutgoing:  nat,
		AllocatedIps: usingIPs,
		TotalIps:     totalIPs,
		Synced:       true,
		Relations:    &arkv1.ResourceRelations{VpcId: vpcID, SubnetId: id},
	})
}

func (s *ClusterSyncer) onSubnetDelete(u *unstructured.Unstructured) {
	s.store.DeleteSubnet(resourceID(u))
}

func (s *ClusterSyncer) onPVCUpsert(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	pool, _, _ := unstructured.NestedString(u.Object, "spec", "storageClassName")
	if pool == "" {
		pool, _, _ = unstructured.NestedString(u.Object, "spec", "pool_name")
	}
	sizeGib := nestedUint64(u.Object, "spec", "size_gib")
	if sizeGib == 0 {
		if stor, ok, _ := unstructured.NestedString(u.Object, "spec", "resources", "requests", "storage"); ok {
			sizeGib = parseStorageGiB(stor)
		}
	}
	accessMode := arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO
	if modes, ok, _ := unstructured.NestedStringSlice(u.Object, "spec", "accessModes"); ok {
		for _, m := range modes {
			if m == "ReadWriteMany" {
				accessMode = arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX
				break
			}
		}
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	status := arkv1.VolumeStatus_VOLUME_STATUS_BOUND
	switch phase {
	case "Pending":
		status = arkv1.VolumeStatus_VOLUME_STATUS_PROVISIONING
	case "Lost":
		status = arkv1.VolumeStatus_VOLUME_STATUS_DEGRADED
	}

	s.store.UpsertVolume(&arkv1.Volume{
		Id:                id,
		TenantId:          tenant,
		Name:              u.GetName(),
		PoolName:          pool,
		SizeGib:           sizeGib,
		AccessMode:        accessMode,
		Status:            status,
		ImportProgressPct: 100,
		CreatedAt:         timestamppb.New(u.GetCreationTimestamp().Time),
		Relations:         &arkv1.ResourceRelations{VolumeIds: []string{id}},
	})
}

func (s *ClusterSyncer) onPVCDelete(u *unstructured.Unstructured) {
	s.store.DeleteVolume(resourceID(u))
}

func (s *ClusterSyncer) onNodeUpsert(u *unstructured.Unstructured) {
	var internalIP string
	if addrs, ok, _ := unstructured.NestedSlice(u.Object, "status", "addresses"); ok {
		for _, item := range addrs {
			if m, ok := item.(map[string]any); ok && m["type"] == "InternalIP" {
				internalIP, _ = m["address"].(string)
				break
			}
		}
	}
	ready := false
	if conds, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions"); ok {
		for _, item := range conds {
			if m, ok := item.(map[string]any); ok && m["type"] == "Ready" {
				ready = m["status"] == "True"
				break
			}
		}
	}
	cordoned, _, _ := unstructured.NestedBool(u.Object, "spec", "unschedulable")
	osImg, _, _ := unstructured.NestedString(u.Object, "status", "nodeInfo", "osImage")
	kubeletVer, _, _ := unstructured.NestedString(u.Object, "status", "nodeInfo", "kubeletVersion")
	cpuStr, _, _ := unstructured.NestedString(u.Object, "status", "capacity", "cpu")
	memStr, _, _ := unstructured.NestedString(u.Object, "status", "capacity", "memory")

	anns := u.GetAnnotations()
	talosVer := osImg
	if anns != nil && anns["ark.cloud/talos-version"] != "" {
		talosVer = anns["ark.cloud/talos-version"]
	}
	activeSlot := "A"
	if anns != nil && anns["ark.cloud/active-slot"] != "" {
		activeSlot = anns["ark.cloud/active-slot"]
	}

	s.store.UpsertNode(&arkv1.Node{
		Name:           u.GetName(),
		InternalIp:     internalIP,
		TalosVersion:   talosVer,
		K8SVersion:     kubeletVer,
		ActiveSlot:     activeSlot,
		Roles:          extractNodeRoles(u.GetLabels()),
		Ready:          ready,
		Cordoned:       cordoned,
		CpuCores:       parseCPUCores(cpuStr),
		MemoryTotalMib: parseMemoryMiB(memStr),
	})
	s.store.SetSingleNodeCluster(len(s.store.ListNodes()) <= 1)
}

func (s *ClusterSyncer) onNodeDelete(u *unstructured.Unstructured) {
	s.store.DeleteNode(u.GetName())
	s.store.SetSingleNodeCluster(len(s.store.ListNodes()) <= 1)
}

func (s *ClusterSyncer) onStorageClassUpsert(u *unstructured.Unstructured) {
	provisioner, _, _ := unstructured.NestedString(u.Object, "provisioner")
	if provisioner == "" {
		provisioner = u.GetName()
	}
	anns := u.GetAnnotations()
	isDefault := anns != nil && (anns["storageclass.kubernetes.io/is-default-class"] == "true" ||
		anns["storageclass.beta.kubernetes.io/is-default-class"] == "true")
	supportsRWX := anns != nil && anns["ark.cloudos.io/supports-rwx"] == "true"
	if !supportsRWX {
		lower := strings.ToLower(provisioner)
		for _, tok := range []string{"nfs", "cephfs", "longhorn", "smb", "efs", "file.csi", "gluster", "trident", "fsx"} {
			if strings.Contains(lower, tok) {
				supportsRWX = true
				break
			}
		}
	}
	s.store.UpsertStoragePool(&arkv1.StoragePool{
		Name:        u.GetName(),
		CsiDriver:   provisioner,
		SupportsRwx: supportsRWX,
		DefaultPool: isDefault,
	})
}

func (s *ClusterSyncer) onStorageClassDelete(u *unstructured.Unstructured) {
	s.store.DeleteStoragePool(u.GetName())
}

func toUnstructured(obj any) *unstructured.Unstructured {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		return u
	}
	if tombstone, ok := obj.(k8scache.DeletedFinalStateUnknown); ok {
		if u, ok := tombstone.Obj.(*unstructured.Unstructured); ok {
			return u
		}
	}
	return nil
}

func resourceID(u *unstructured.Unstructured) string {
	if anns := u.GetAnnotations(); anns != nil && anns["ark.cloud/resource-id"] != "" {
		return anns["ark.cloud/resource-id"]
	}
	return u.GetName()
}

func resourceTenant(u *unstructured.Unstructured) string {
	if anns := u.GetAnnotations(); anns != nil && anns["ark.cloud/tenant"] != "" {
		return anns["ark.cloud/tenant"]
	}
	if ns := u.GetNamespace(); ns != "" {
		return ns
	}
	return cache.DefaultTenant
}

func mapVMStatus(statusStr string, u *unstructured.Unstructured) (arkv1.WorkloadStatus, string) {
	switch statusStr {
	case "Running":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, "Healthy"
	case "Stopped":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED, "Stopped"
	case "Paused":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_PAUSED, "Paused"
	case "Migrating":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_LIVE_MIGRATING, "Migrating"
	case "Provisioning", "Starting":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING, statusStr
	case "ErrorUnschedulable", "CrashLoopBackOff", "Failed":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED, statusStr
	}
	if runStrategy, _, _ := unstructured.NestedString(u.Object, "spec", "runStrategy"); runStrategy == "Halted" {
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED, "Stopped"
	}
	if running, found, _ := unstructured.NestedBool(u.Object, "spec", "running"); found && !running {
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED, "Stopped"
	}
	return arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, "Healthy"
}

func mapPodStatus(phase string) (arkv1.WorkloadStatus, string) {
	switch phase {
	case "Running":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, "Running"
	case "Pending":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING, "Pending"
	case "Succeeded":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED, "Succeeded"
	case "Failed":
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED, "Failed"
	default:
		return arkv1.WorkloadStatus_WORKLOAD_STATUS_RECONCILING, phase
	}
}

func extractSpecNicsOnly(u *unstructured.Unstructured) []*arkv1.NetworkAttachment {
	var nics []*arkv1.NetworkAttachment
	if rawNics, ok, _ := unstructured.NestedSlice(u.Object, "spec", "nics"); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:    asString(m["nic_name"]),
					SubnetId:   asString(m["subnet_id"]),
					IpAddress:  asString(m["ip_address"]),
					MacAddress: asString(m["mac_address"]),
					FloatingIp: asString(m["floating_ip"]),
					VlanId:     asUint32(m["vlan_id"]),
				})
			}
		}
	}
	return nics
}

func extractRelations(u *unstructured.Unstructured, nodeName string) *arkv1.ResourceRelations {
	vpcID, _, _ := unstructured.NestedString(u.Object, "spec", "vpc_id")
	subnetID, _, _ := unstructured.NestedString(u.Object, "spec", "subnet_id")
	if subnetID == "" {
		if anns := u.GetAnnotations(); anns != nil {
			subnetID = anns["ovn.kubernetes.io/logical_switch"]
		}
	}
	return &arkv1.ResourceRelations{
		VpcId:    vpcID,
		SubnetId: subnetID,
		NodeId:   nodeName,
	}
}

func extractNodeRoles(labels map[string]string) []arkv1.NodeRole {
	if len(labels) == 0 {
		return []arkv1.NodeRole{arkv1.NodeRole_NODE_ROLE_COMPUTE}
	}
	var roles []arkv1.NodeRole
	hasAny := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := labels[k]; ok {
				return true
			}
		}
		return false
	}
	if hasAny("node-role.kubernetes.io/control-plane", "node-role.cloudos.io/controller", "ark.cloud/role-controller") {
		roles = append(roles, arkv1.NodeRole_NODE_ROLE_CONTROLLER)
	}
	if hasAny("ark.cloud/role-network-gw", "node-role.cloudos.io/network-gw") {
		roles = append(roles, arkv1.NodeRole_NODE_ROLE_NETWORK_GW)
	}
	if hasAny("ark.cloud/role-storage", "node-role.cloudos.io/storage") {
		roles = append(roles, arkv1.NodeRole_NODE_ROLE_STORAGE)
	}
	if hasAny("node-role.kubernetes.io/worker", "node-role.cloudos.io/compute", "ark.cloud/role-compute") || len(roles) == 0 {
		roles = append(roles, arkv1.NodeRole_NODE_ROLE_COMPUTE)
	}
	return roles
}

func nestedUint32(obj map[string]any, fields ...string) uint32 {
	val, found, _ := unstructured.NestedFieldNoCopy(obj, fields...)
	if !found {
		return 0
	}
	return asUint32(val)
}

func nestedUint64(obj map[string]any, fields ...string) uint64 {
	val, found, _ := unstructured.NestedFieldNoCopy(obj, fields...)
	if !found {
		return 0
	}
	return asUint64(val)
}

func nestedInt64(obj map[string]any, fields ...string) int64 {
	val, found, _ := unstructured.NestedFieldNoCopy(obj, fields...)
	if !found {
		return 0
	}
	return asInt64(val)
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int32:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

func asUint32(v any) uint32 {
	return uint32(asUint64(v))
}

func asUint64(v any) uint64 {
	switch n := v.(type) {
	case int:
		if n > 0 {
			return uint64(n)
		}
	case int64:
		if n > 0 {
			return uint64(n)
		}
	case uint32:
		return uint64(n)
	case uint64:
		return n
	case float64:
		if n > 0 {
			return uint64(n)
		}
	}
	return 0
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func parseCPUCores(raw string) uint32 {
	if raw == "" {
		return 0
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return 0
	}
	v := q.Value()
	if v <= 0 && q.MilliValue() > 0 {
		return 1
	}
	if v < 0 {
		return 0
	}
	return uint32(v)
}

func parseMemoryMiB(raw string) uint64 {
	if raw == "" {
		return 0
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return 0
	}
	v := q.Value() / (1024 * 1024)
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func parseStorageGiB(raw string) uint64 {
	if raw == "" {
		return 0
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return 0
	}
	v := q.Value() / (1024 * 1024 * 1024)
	if v < 0 {
		return 0
	}
	return uint64(v)
}
