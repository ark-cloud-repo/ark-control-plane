package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	k8scache "k8s.io/client-go/tools/cache"
)

const (
	DefaultFluxNamespace = "flux-system"
	ociConfigMapPrefix   = "img-oci-"
)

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
	gvrNamespace         = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}
	gvrConfigMap         = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
	gvrDataVolume        = schema.GroupVersionResource{Group: "cdi.kubevirt.io", Version: "v1beta1", Resource: "datavolumes"}
	gvrDataSource        = schema.GroupVersionResource{Group: "cdi.kubevirt.io", Version: "v1beta1", Resource: "datasources"}
	gvrHelmRelease       = schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	gvrSecret            = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	gvrArkFunction       = schema.GroupVersionResource{Group: "faas.ark.cloudos.io", Version: "v1alpha1", Resource: "arkfunctions"}
)

type ImageRuntimeObserver interface {
	UpsertObservedImage(img *arkv1.CatalogImage, meta images.ObservedImageMeta)
	RemoveObservedImage(id string)
	SyncLiveReferences(refs map[string]map[string]struct{})
	SyncLiveSecretRefs(tenantRefs map[string]map[string]struct{})
}

type StorageRuntimeObserver interface {
	UpdateBackendRuntimeState(backendID string, seq uint64, status arkv1.StorageBackendStatus, driverReady bool, detail string, readyPods, desiredPods uint32)
}

type helmReleaseRuntimeState struct {
	present                 bool
	suspended               bool
	deleting                bool
	generation              int64
	observedGeneration      int64
	readyKnown              bool
	ready                   bool
	readyObservedGeneration int64
	reason                  string
	message                 string
}

type csiPodRuntimeEntry struct {
	component string
	ready     bool
}

type storageRuntimeNotification struct {
	backendID   string
	seq         uint64
	status      arkv1.StorageBackendStatus
	driverReady bool
	detail      string
	readyPods   uint32
	desiredPods uint32
}

type ClusterSyncer struct {
	client                      dynamic.Interface
	disc                        discovery.DiscoveryInterface
	namespace                   string
	fluxNamespace               string
	factory                     dynamicinformer.DynamicSharedInformerFactory
	fluxFactory                 dynamicinformer.DynamicSharedInformerFactory
	store                       *cache.Store
	synced                      []k8scache.InformerSynced
	vmSynced                    k8scache.InformerSynced
	vmiSynced                   k8scache.InformerSynced
	podSynced                   k8scache.InformerSynced
	vmStore                     k8scache.Store
	vmiStore                    k8scache.Store
	podStore                    k8scache.Store
	preUpsertHook               func(schema.GroupVersionResource, *unstructured.Unstructured)
	syncOverrideSet             bool
	vmSyncedManual              bool
	vmiSyncedManual             bool
	podSyncedManual             bool
	mu                          sync.Mutex
	netMu                       sync.Mutex
	afterSubnetListHook         func()
	extraFactory                dynamicinformer.DynamicSharedInformerFactory
	extraFluxFactory            dynamicinformer.DynamicSharedInformerFactory
	helmFactory                 dynamicinformer.DynamicSharedInformerFactory
	pendingCRDs                 []string
	batchObserver               watchdog.RuntimeEventObserver
	imageObserver               ImageRuntimeObserver
	storageRuntimeObs           StorageRuntimeObserver
	pluginRuntimeObs            PluginRuntimeObserver
	faasRuntimeObs              FaasRuntimeObserver
	pluginsFactory              dynamicinformer.DynamicSharedInformerFactory
	faasFactory                 dynamicinformer.DynamicSharedInformerFactory
	faasCancel                  context.CancelFunc
	faasSynced                  k8scache.InformerSynced
	faasStore                   k8scache.Store
	pluginPodsByID              map[string]map[string]bool
	pluginHelmSeqByID           map[string]uint64
	pluginPodSeqByID            map[string]uint64
	pluginSecretSeqByID         map[string]uint64
	imagesFactory               dynamicinformer.DynamicSharedInformerFactory
	cdiFactory                  dynamicinformer.DynamicSharedInformerFactory
	dvSynced                    k8scache.InformerSynced
	dsSynced                    k8scache.InformerSynced
	nodeSynced                  k8scache.InformerSynced
	helmSynced                  k8scache.InformerSynced
	helmStore                   k8scache.Store
	pluginSecretStore           k8scache.Store
	dvStore                     k8scache.Store
	dsStore                     k8scache.Store
	imageCMStore                k8scache.Store
	onRequiredSynced            func()
	liveRefMu                   sync.Mutex
	catalogImageMu              sync.Mutex
	afterLiveRefListHook        func()
	afterCatalogImageReadHook   func()
	observedCatalogIDs          map[string]struct{}
	observedOCICatalogIDs       map[string]struct{}
	vmRuntime                   map[string]*vmRuntimeState
	podRuntime                  map[string]bool
	subnetReady                 map[string]bool
	pvcPoolByKey                map[string]string
	pvcCountByPool              map[string]uint32
	scRawByName                 map[string]*unstructured.Unstructured
	csiPodsByBackend            map[string]map[string]csiPodRuntimeEntry
	csiHelmByBackend            map[string]helmReleaseRuntimeState
	csiRuntimeSeqByBackend      map[string]uint64
	storageEmitMu               sync.Mutex
	testAfterStorageComputeHook func(storageRuntimeNotification)
	traceAdapter                *informerTraceAdapter
}

func (s *ClusterSyncer) SetStorageRuntimeObserver(obs StorageRuntimeObserver) {
	s.mu.Lock()
	s.storageRuntimeObs = obs
	s.mu.Unlock()
}

func (s *ClusterSyncer) getStorageRuntimeObserver() StorageRuntimeObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storageRuntimeObs
}

func (s *ClusterSyncer) SetImageObserver(obs ImageRuntimeObserver) {
	s.mu.Lock()
	s.imageObserver = obs
	s.mu.Unlock()
}

func (s *ClusterSyncer) getImageObserver() ImageRuntimeObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.imageObserver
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
		subnetReady:   make(map[string]bool),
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
		subnetReady:   make(map[string]bool),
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
	if client != nil && hasGroupResource(disc, "v1", "configmaps") {
		imgFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "ark-images", nil)
		s.imagesFactory = imgFactory
		s.register(imgFactory, gvrConfigMap, s.onImageConfigMapUpsert, s.onImageConfigMapDelete)
	}
	if hasGroupVersion(disc, "cdi.kubevirt.io/v1beta1") {
		cdiFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "", nil)
		s.cdiFactory = cdiFactory
		s.register(cdiFactory, gvrDataVolume, s.onDataVolumeUpsert, s.onDataVolumeDelete)
		s.register(cdiFactory, gvrDataSource, s.onDataSourceUpsert, s.onDataSourceDelete)
	} else {
		s.pendingCRDs = append(s.pendingCRDs, "cdi.kubevirt.io/v1beta1")
	}
	if hasGroupResource(disc, "helm.toolkit.fluxcd.io/v2", "helmreleases") {
		helmFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "", nil)
		s.helmFactory = helmFactory
		s.register(helmFactory, gvrHelmRelease, s.onHelmReleaseUpsert, s.onHelmReleaseDelete)
	} else {
		s.pendingCRDs = append(s.pendingCRDs, "helm.toolkit.fluxcd.io/v2")
	}
	if client != nil && hasGroupResource(disc, "v1", "secrets") {
		pFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "ark-plugins", nil)
		s.pluginsFactory = pFactory
		s.register(pFactory, gvrSecret, s.onPluginSecretUpsert, s.onPluginSecretDelete)
	}
	if client != nil && hasGroupResource(disc, "faas.ark.cloudos.io/v1alpha1", "arkfunctions") {
		fFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "ark-plugins", nil)
		s.faasFactory = fFactory
		s.registerWithSyncTracking(fFactory, gvrArkFunction, s.onArkFunctionUpsert, s.onArkFunctionDelete, false)
	}
	return s
}

func (s *ClusterSyncer) registerCore(factory dynamicinformer.DynamicSharedInformerFactory) {
	s.register(factory, gvrPod, s.onPodUpsert, s.onPodDelete)
	s.register(factory, gvrPVC, s.onPVCUpsert, s.onPVCDelete)
	s.register(factory, gvrNode, s.onNodeUpsert, s.onNodeDelete)
	s.register(factory, gvrStorageClass, s.onStorageClassUpsert, s.onStorageClassDelete)
	s.register(factory, gvrNamespace, s.onNamespaceUpsert, s.onNamespaceDelete)
}

func hasGroupVersion(disc discovery.DiscoveryInterface, gv string) bool {
	if disc == nil {
		return false
	}
	list, err := disc.ServerResourcesForGroupVersion(gv)
	return err == nil && list != nil && len(list.APIResources) > 0
}

type resourceProbeState int

const (
	resourceProbeUnknown resourceProbeState = iota
	resourceProbePresent
	resourceProbeAbsent
)

func probeGroupResource(disc discovery.DiscoveryInterface, gv, resource string) resourceProbeState {
	if disc == nil {
		return resourceProbeUnknown
	}
	list, err := disc.ServerResourcesForGroupVersion(gv)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return resourceProbeAbsent
		}
		return resourceProbeUnknown
	}
	if list == nil {
		return resourceProbeUnknown
	}
	for _, r := range list.APIResources {
		if r.Name == resource {
			return resourceProbePresent
		}
	}
	return resourceProbeAbsent
}

func hasGroupResource(disc discovery.DiscoveryInterface, gv, resource string) bool {
	return probeGroupResource(disc, gv, resource) == resourceProbePresent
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
	s.registerWithSyncTracking(factory, gvr, upsert, del, true)
}

func (s *ClusterSyncer) registerWithSyncTracking(
	factory dynamicinformer.DynamicSharedInformerFactory,
	gvr schema.GroupVersionResource,
	upsert func(*unstructured.Unstructured),
	del func(*unstructured.Unstructured),
	trackGlobalSync bool,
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
	if trackGlobalSync {
		s.synced = append(s.synced, syncedFn)
	}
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
	case gvrDataVolume:
		s.dvSynced = syncedFn
		s.dvStore = store
	case gvrDataSource:
		s.dsSynced = syncedFn
		s.dsStore = store
	case gvrConfigMap:
		s.imageCMStore = store
	case gvrNode:
		s.nodeSynced = syncedFn
	case gvrHelmRelease:
		s.helmSynced = syncedFn
		s.helmStore = store
	case gvrSecret:
		s.pluginSecretStore = store
	case gvrArkFunction:
		s.faasSynced = syncedFn
		s.faasStore = store
	}
	s.mu.Unlock()
}

func (s *ClusterSyncer) SetRequiredInformersSyncedCallback(fn func()) {
	s.mu.Lock()
	s.onRequiredSynced = fn
	s.mu.Unlock()
}

func (s *ClusterSyncer) HasNodesSynced() bool {
	s.mu.Lock()
	nodeFn := s.nodeSynced
	override := s.syncOverrideSet
	s.mu.Unlock()
	if override {
		return true
	}
	return nodeFn != nil && nodeFn()
}

func (s *ClusterSyncer) HasImageAndWorkloadInformersSynced() bool {
	s.mu.Lock()
	override := s.syncOverrideSet
	vmMan, vmiMan := s.vmSyncedManual, s.vmiSyncedManual
	vmFn, vmiFn, dvFn, dsFn := s.vmSynced, s.vmiSynced, s.dvSynced, s.dsSynced
	s.mu.Unlock()
	if override {
		return vmMan && vmiMan
	}
	return vmFn != nil && vmiFn != nil && dvFn != nil && dsFn != nil &&
		vmFn() && vmiFn() && dvFn() && dsFn()
}

func (s *ClusterSyncer) notifyRequiredInformersSynced() {
	s.mu.Lock()
	cb := s.onRequiredSynced
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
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
	if s.imagesFactory != nil {
		s.imagesFactory.Start(runCtx.Done())
	}
	if s.cdiFactory != nil {
		s.cdiFactory.Start(runCtx.Done())
	}
	if s.helmFactory != nil {
		s.helmFactory.Start(runCtx.Done())
	}
	if s.pluginsFactory != nil {
		s.pluginsFactory.Start(runCtx.Done())
	}
	if s.faasFactory != nil {
		faasCtx, faasCancel := context.WithCancel(runCtx)
		s.mu.Lock()
		s.faasCancel = faasCancel
		faasFn := s.faasSynced
		faasStore := s.faasStore
		s.mu.Unlock()
		s.faasFactory.Start(faasCtx.Done())
		if faasFn != nil && faasStore != nil {
			go s.reconcileFaasAfterSync(faasCtx, faasFn, faasStore)
		}
	}
	if !k8scache.WaitForCacheSync(syncCtx.Done(), s.synced...) {
		if syncCtx.Err() != nil {
			return syncCtx.Err()
		}
		return fmt.Errorf("failed to sync cluster informers")
	}
	s.ReconcileObservedCatalogImages()
	s.ReconcileStorageRuntime()
	s.ReconcilePluginRuntime()
	s.notifyRequiredInformersSynced()
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnRuntimeSyncComplete(runCtx)
	}
	if len(s.pendingCRDs) > 0 && s.disc != nil {
		go s.watchPendingCRDs(runCtx)
	}
	if s.client != nil && s.disc != nil {
		go s.reconcileFaasInformerLoop(runCtx)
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
				readyGV := hasGroupVersion(s.disc, gv)
				if gv == "helm.toolkit.fluxcd.io/v2" {
					readyGV = hasGroupResource(s.disc, gv, "helmreleases")
				}
				if gv == "faas.ark.cloudos.io/v1alpha1" {
					readyGV = hasGroupResource(s.disc, gv, "arkfunctions")
				}
				if !readyGV {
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
							s.recomputeLiveImageAndSecretRefs()
							s.notifyRequiredInformersSynced()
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
				case "cdi.kubevirt.io/v1beta1":
					cf := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, "", nil)
					s.register(cf, gvrDataVolume, s.onDataVolumeUpsert, s.onDataVolumeDelete)
					s.register(cf, gvrDataSource, s.onDataSourceUpsert, s.onDataSourceDelete)
					s.mu.Lock()
					s.cdiFactory = cf
					dvFn := s.dvSynced
					dsFn := s.dsSynced
					s.mu.Unlock()
					cf.Start(ctx.Done())
					go func() {
						if k8scache.WaitForCacheSync(ctx.Done(), dvFn, dsFn) {
							s.ReconcileObservedCatalogImages()
							s.notifyRequiredInformersSynced()
						}
					}()
				case "helm.toolkit.fluxcd.io/v2":
					hf := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, "", nil)
					s.register(hf, gvrHelmRelease, s.onHelmReleaseUpsert, s.onHelmReleaseDelete)
					s.mu.Lock()
					s.helmFactory = hf
					helmFn := s.helmSynced
					s.mu.Unlock()
					hf.Start(ctx.Done())
					go func() {
						if helmFn != nil && k8scache.WaitForCacheSync(ctx.Done(), helmFn) {
							s.ReconcileStorageRuntime()
							s.ReconcilePluginRuntime()
						}
					}()
				case "faas.ark.cloudos.io/v1alpha1":
					s.reconcileFaasInformer(ctx)
				}
			}
			pending = remaining
		}
	}
}

func (s *ClusterSyncer) reconcileFaasInformerLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.stopFaasInformer()
			return
		case <-ticker.C:
			s.reconcileFaasInformer(ctx)
		}
	}
}

func (s *ClusterSyncer) reconcileFaasAfterSync(ctx context.Context, syncedFn k8scache.InformerSynced, store k8scache.Store) {
	if !k8scache.WaitForCacheSync(ctx.Done(), syncedFn) {
		return
	}
	obs := s.getFaasRuntimeObserver()
	if obs == nil || store == nil {
		return
	}
	items := store.List()
	fns := make([]*arkv1.FaasFunction, 0, len(items))
	for _, obj := range items {
		if u := toUnstructured(obj); u != nil {
			if fn := arkFunctionFromUnstructured(u); fn != nil {
				fns = append(fns, fn)
			}
		}
	}
	obs.ReconcileArkFunctions(fns)
}

func (s *ClusterSyncer) reconcileFaasInformer(ctx context.Context) {
	if s.client == nil || s.disc == nil {
		return
	}
	state := probeGroupResource(s.disc, "faas.ark.cloudos.io/v1alpha1", "arkfunctions")
	if state == resourceProbeUnknown {
		return
	}
	s.mu.Lock()
	active := s.faasFactory != nil
	s.mu.Unlock()
	if state == resourceProbePresent && !active {
		faasCtx, faasCancel := context.WithCancel(ctx)
		ff := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, "ark-plugins", nil)
		s.registerWithSyncTracking(ff, gvrArkFunction, s.onArkFunctionUpsert, s.onArkFunctionDelete, false)
		s.mu.Lock()
		s.faasFactory = ff
		s.faasCancel = faasCancel
		faasFn := s.faasSynced
		faasStore := s.faasStore
		s.mu.Unlock()
		ff.Start(faasCtx.Done())
		if faasFn != nil && faasStore != nil {
			go s.reconcileFaasAfterSync(faasCtx, faasFn, faasStore)
		}
	} else if state == resourceProbeAbsent && active {
		s.stopFaasInformer()
		if obs := s.getFaasRuntimeObserver(); obs != nil {
			obs.ReconcileArkFunctions(nil)
		}
	}
}

func (s *ClusterSyncer) stopFaasInformer() {
	s.mu.Lock()
	cancel := s.faasCancel
	s.faasCancel = nil
	s.faasFactory = nil
	s.faasSynced = nil
	s.faasStore = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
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
			ownerID:           vmName,
			vmiSeqByKey:       make(map[string]uint64),
			podSeqByKey:       make(map[string]uint64),
			podSeqByVMIKey:    make(map[string]uint64),
			podSeqByVMIName:   make(map[string]uint64),
			everActiveVMI:     make(map[string]bool),
			everActiveVMIName: make(map[string]bool),
			everActivePod:     make(map[string]bool),
			vmiMetaByKey:      make(map[string]vmiRuntimeMeta),
			vmis:              make(map[string]vmiLiveEntry),
			launcherPods:      make(map[string]launcherPodEntry),
			pendingFailures:   make(map[string]pendingRuntimeFailure),
		}
		s.vmRuntime[key] = rt
	}
	if rt.podSeqByVMIKey == nil {
		rt.podSeqByVMIKey = make(map[string]uint64)
	}
	if rt.podSeqByVMIName == nil {
		rt.podSeqByVMIName = make(map[string]uint64)
	}
	if rt.everActiveVMI == nil {
		rt.everActiveVMI = make(map[string]bool)
	}
	if rt.everActiveVMIName == nil {
		rt.everActiveVMIName = make(map[string]bool)
	}
	if rt.everActivePod == nil {
		rt.everActivePod = make(map[string]bool)
	}
	if rt.vmiMetaByKey == nil {
		rt.vmiMetaByKey = make(map[string]vmiRuntimeMeta)
	}
	if rt.pendingFailures == nil {
		rt.pendingFailures = make(map[string]pendingRuntimeFailure)
	}
	return rt
}

func (s *ClusterSyncer) reevaluatePendingFailuresLocked(tenant, vmName string, rt *vmRuntimeState, excludeKey string) bool {
	if rt == nil || len(rt.pendingFailures) == 0 {
		return false
	}
	desiredIPs, desiredVCPU, _ := s.desiredVMSpecLocked(tenant, vmName, rt)
	flushed := false
	for k, pf := range rt.pendingFailures {
		if excludeKey != "" && k == excludeKey {
			continue
		}
		if rt.vmDeleted || isDeferredFailureSuperseded(rt, desiredIPs, desiredVCPU, pf) {
			delete(rt.pendingFailures, k)
			continue
		}
		if isFailureDeferrableByCandidatePod(
			rt,
			pf.vmiKey, pf.vmiName, pf.ownerVMUID, pf.creationTime, pf.vmGen, pf.liveIPs, pf.seq, pf.everActive,
			desiredIPs,
		) {
			continue
		}
		delete(rt.pendingFailures, k)
		flushed = true
	}
	return flushed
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
	storeHasSpec := false
	storeHasCommittedRev := false
	storeHasZeroNICs := false
	if s.store != nil {
		if w, ok := s.store.GetWorkloadRaw(tenant, vmName); ok && w != nil && w.Spec != nil {
			storeHasSpec = true
			storeHasCommittedRev = w.Revision != nil && strings.TrimSpace(w.Revision.Id) != ""
			storeHasZeroNICs = len(w.Spec.Nics) == 0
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
	synthesized := rt != nil && rt.synthesizedStoreNICs && sameIPSet(storeIPs, rt.synthesizedStoreIPs)
	if synthesized {
		storeIPs = nil
	}
	storeExplicitlyEmptyNICs := storeHasSpec && storeHasZeroNICs && !synthesized && (storeHasCommittedRev || (rt != nil && len(rt.desiredIPs) > 0))
	desiredIPs := rtIPs
	if storeExplicitlyEmptyNICs {
		desiredIPs = nil
	} else if len(storeIPs) > 0 {
		desiredIPs = storeIPs
	}
	desiredVCPU := rtVCPU
	if storeVCPU > 0 {
		desiredVCPU = storeVCPU
	}
	staleVMCallback := rt != nil &&
		((storeExplicitlyEmptyNICs && len(rtIPs) > 0) ||
			(len(storeIPs) > 0 && len(rtIPs) > 0 && !sameIPSet(storeIPs, rtIPs)) ||
			(storeVCPU > 0 && rtVCPU > 0 && storeVCPU != rtVCPU) ||
			(storeMem > 0 && rtMem > 0 && storeMem != rtMem) ||
			(storeImg != "" && rtImg != "" && storeImg != rtImg))
	return desiredIPs, desiredVCPU, staleVMCallback
}

func (s *ClusterSyncer) onVMUpsert(u *unstructured.Unstructured) {
	if u == nil || u.GetDeletionTimestamp() != nil {
		return
	}
	if s.store != nil && s.store.IsWorkloadDeleting(resourceTenant(u), u.GetName(), u.GetCreationTimestamp().Time) {
		return
	}
	id := resourceID(u)
	tenant := resourceTenant(u)
	statusStr, _, _ := unstructured.NestedString(u.Object, "status", "printableStatus")
	status, detail := mapVMStatus(statusStr, u)

	nodeName, _, _ := unstructured.NestedString(u.Object, "status", "nodeName")
	if nodeName == "" {
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "template", "spec", "nodeSelector", "kubernetes.io/hostname")
	}
	if nodeName == "" {
		nodeName = annString(u, "ark.cloud/node-name")
	}
	if nodeName == "" {
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "node_name")
	}
	vcpu := nestedUint32(u.Object, "spec", "vcpu")
	if vcpu == 0 {
		vcpu = annUint32(u, "ark.cloud/vcpu")
	}
	if vcpu == 0 {
		vcpu = nestedUint32(u.Object, "spec", "template", "spec", "domain", "cpu", "cores")
	}
	memMib := nestedUint64(u.Object, "spec", "memory_mib")
	if memMib == 0 {
		memMib = annUint64(u, "ark.cloud/memory-mib")
	}
	if memMib == 0 {
		if memStr, ok, _ := unstructured.NestedString(u.Object, "spec", "template", "spec", "domain", "memory", "guest"); ok {
			memMib = parseMemoryMiB(memStr)
		}
	}
	if memMib == 0 {
		if memStr, ok, _ := unstructured.NestedString(u.Object, "spec", "template", "spec", "domain", "resources", "requests", "memory"); ok {
			memMib = parseMemoryMiB(memStr)
		}
	}
	imgRef, _, _ := unstructured.NestedString(u.Object, "spec", "image_ref")
	if imgRef == "" {
		imgRef = annString(u, "ark.cloud/image-ref")
	}
	if imgRef == "" {
		imgRef = extractContainerDiskImage(u)
	}
	gpuProfile, _, _ := unstructured.NestedString(u.Object, "spec", "gpu_profile")
	if gpuProfile == "" {
		gpuProfile = annString(u, "ark.cloud/gpu-profile")
	}
	nics := extractSpecNicsOnly(u)
	vols := extractVolumeAttachments(u, true)
	imageID := annString(u, "ark.cloud/image-id")
	bootDiskGiB := annUint64(u, "ark.cloud/boot-disk-gib")
	bootPool := annString(u, "ark.cloud/boot-storage-pool")
	var ciRef *arkv1.CloudInitReference
	if ciSecret := extractVMCloudInitSecretName(u); ciSecret != "" {
		ciRef = &arkv1.CloudInitReference{
			SecretName: ciSecret,
		}
	}

	w := &arkv1.Workload{
		Id:           id,
		TenantId:     tenant,
		Name:         u.GetName(),
		Kind:         arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:       status,
		StatusDetail: detail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:            vcpu,
			MemoryMib:       memMib,
			ImageRef:        imgRef,
			GpuProfile:      gpuProfile,
			Nics:            nics,
			Volumes:         vols,
			ImageId:         imageID,
			BootDiskGib:     bootDiskGiB,
			BootStoragePool: bootPool,
			CloudInit:       ciRef,
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: s.extractWorkloadRelations(tenant, u, nodeName, nics, vols),
	}
	eventIPs := extractVMDesiredIPs(u)
	var prev *arkv1.Workload
	if s.store != nil {
		if cur, ok := s.store.GetWorkloadRaw(tenant, u.GetName()); ok && cur != nil {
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
		prevCommittedRev := prev.Revision != nil && strings.TrimSpace(prev.Revision.Id) != ""
		prevZeroNICs := len(prev.Spec.Nics) == 0
		incomingHasNICs := len(eventIPs) > 0 || len(w.Spec.Nics) > 0
		if (len(prevIPs) > 0 && len(eventIPs) > 0 && !sameIPSet(prevIPs, eventIPs)) ||
			(prevZeroNICs && incomingHasNICs && (prevCommittedRev || (rtExisting != nil && len(rtExisting.desiredIPs) > 0))) ||
			(!prevZeroNICs && len(w.Spec.Nics) == 0 && len(eventIPs) == 0 && prevCommittedRev) ||
			(prev.Spec.Vcpu > 0 && vcpu > 0 && prev.Spec.Vcpu != vcpu) ||
			(prev.Spec.MemoryMib > 0 && memMib > 0 && prev.Spec.MemoryMib != memMib) ||
			(prev.Spec.ImageRef != "" && imgRef != "" && prev.Spec.ImageRef != imgRef) {
			storeDiffersFromIncoming = true
		}
	}
	preserveExistingSpec := !prevIsSynthesized && (olderGen || (incomingMatchesPrevRT && storeDiffersFromIncoming))
	s.mu.Unlock()

	preserveWorkloadFields(s.store, w, preserveExistingSpec, prevIsSynthesized)
	s.store.UpsertWorkloadFromInformer(w, 0, u.GetCreationTimestamp().Time)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, u.GetName())
	rt.ownerID = id
	sameUID := rt.vmUID == "" || u.GetUID() == "" || string(u.GetUID()) == rt.vmUID
	skipOlderRTUpdate := sameUID && rt.vmGeneration > 0 && u.GetGeneration() > 0 && u.GetGeneration() < rt.vmGeneration
	if !skipOlderRTUpdate {
		rt.vmUID = string(u.GetUID())
		rt.vmGeneration = u.GetGeneration()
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
		} else if !preserveExistingSpec {
			rt.desiredIPs = nil
		}
	}
	rt.vmPresent = true
	rt.vmDeleted = false
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, u.GetName(), rt, "")
	_, _, _, _, aggIPs := summarizeVMRuntimeLocked(rt)
	fatalVM := isFatalVMStatusString(detail)
	var traceAdapter *informerTraceAdapter
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, u.GetName()) {
		traceAdapter = s.traceAdapter
		s.traceAdapter.recordVMUpsertLocked(
			rt, sameUID, string(u.GetUID()), u.GetGeneration(), eventIPs,
			fatalVM, flushedPending && s.batchObserver != nil,
		)
	}
	s.mu.Unlock()

	if traceAdapter != nil {
		_ = s.flushInformerTrace(traceAdapter)
	}

	if obs := s.getBatchObserver(); obs != nil {
		if flushedPending {
			obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
				TenantID:     tenant,
				Name:         u.GetName(),
				OwnerID:      id,
				Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
				StatusDetail: "Failed",
				LiveIPs:      aggIPs,
			})
		}
		if fatalVM {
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
	s.recomputeLiveImageAndSecretRefs()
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
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "nodeSelector", "kubernetes.io/hostname")
	}
	if nodeName == "" {
		nodeName = annString(u, "ark.cloud/node-name")
	}
	if nodeName == "" {
		nodeName, _, _ = unstructured.NestedString(u.Object, "spec", "node_name")
	}
	imgRef, _, _ := unstructured.NestedString(u.Object, "spec", "image_ref")
	if imgRef == "" {
		imgRef = annString(u, "ark.cloud/image-ref")
	}
	gpuProfile, _, _ := unstructured.NestedString(u.Object, "spec", "gpu_profile")
	if gpuProfile == "" {
		gpuProfile = annString(u, "ark.cloud/gpu-profile")
	}
	var observedMilliCPU int64
	var observedMemBytes uint64
	if containers, ok, _ := unstructured.NestedSlice(u.Object, "spec", "containers"); ok && len(containers) > 0 {
		for i, item := range containers {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if i == 0 && imgRef == "" {
				imgRef, _ = c["image"].(string)
			}
			if cpuStr, ok, _ := unstructured.NestedString(c, "resources", "requests", "cpu"); ok && strings.TrimSpace(cpuStr) != "" {
				observedMilliCPU += parseCPUMilli(cpuStr)
			}
			if memStr, ok, _ := unstructured.NestedString(c, "resources", "requests", "memory"); ok && strings.TrimSpace(memStr) != "" {
				observedMemBytes += parseMemoryBytes(memStr)
			}
		}
	}
	if initContainers, ok, _ := unstructured.NestedSlice(u.Object, "spec", "initContainers"); ok && len(initContainers) > 0 {
		var restartableInitCPU int64
		var restartableInitMemBytes uint64
		var maxInitCPU int64
		var maxInitMemBytes uint64
		for _, item := range initContainers {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			restartPolicy, _, _ := unstructured.NestedString(c, "restartPolicy")
			isSidecar := strings.EqualFold(strings.TrimSpace(restartPolicy), "Always")
			var cCPU int64
			if cpuStr, ok, _ := unstructured.NestedString(c, "resources", "requests", "cpu"); ok && strings.TrimSpace(cpuStr) != "" {
				cCPU = parseCPUMilli(cpuStr)
			}
			var cMemBytes uint64
			if memStr, ok, _ := unstructured.NestedString(c, "resources", "requests", "memory"); ok && strings.TrimSpace(memStr) != "" {
				cMemBytes = parseMemoryBytes(memStr)
			}
			if isSidecar {
				observedMilliCPU += cCPU
				observedMemBytes += cMemBytes
				restartableInitCPU += cCPU
				restartableInitMemBytes += cMemBytes
			} else {
				stageCPU := cCPU + restartableInitCPU
				if stageCPU > maxInitCPU {
					maxInitCPU = stageCPU
				}
				stageMemBytes := cMemBytes + restartableInitMemBytes
				if stageMemBytes > maxInitMemBytes {
					maxInitMemBytes = stageMemBytes
				}
			}
		}
		if maxInitCPU > observedMilliCPU {
			observedMilliCPU = maxInitCPU
		}
		if maxInitMemBytes > observedMemBytes {
			observedMemBytes = maxInitMemBytes
		}
	}
	observedMemMiB := observedMemBytes / (1024 * 1024)
	var vcpu uint32
	var milliCPU int64
	if observedMilliCPU > 0 {
		milliCPU = observedMilliCPU
		vcpu = uint32(observedMilliCPU / 1000)
	} else {
		vcpu = nestedUint32(u.Object, "spec", "vcpu")
		if vcpu == 0 {
			vcpu = annUint32(u, "ark.cloud/vcpu")
		}
		milliCPU = int64(vcpu) * 1000
	}
	var memMib uint64
	if observedMemMiB > 0 {
		memMib = observedMemMiB
	} else {
		memMib = nestedUint64(u.Object, "spec", "memory_mib")
		if memMib == 0 {
			memMib = annUint64(u, "ark.cloud/memory-mib")
		}
	}

	nics := extractSpecNicsOnly(u)
	vols := extractVolumeAttachments(u, false)
	w := &arkv1.Workload{
		Id:           id,
		TenantId:     tenant,
		Name:         u.GetName(),
		Kind:         arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Status:       status,
		StatusDetail: detail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:       vcpu,
			MemoryMib:  memMib,
			ImageRef:   imgRef,
			GpuProfile: gpuProfile,
			Nics:       nics,
			Volumes:    vols,
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: s.extractWorkloadRelations(tenant, u, nodeName, nics, vols),
	}
	preserveWorkloadFields(s.store, w, false, false)
	if observedMilliCPU > 0 {
		milliCPU = observedMilliCPU
		if w.Spec != nil {
			w.Spec.Vcpu = uint32(observedMilliCPU / 1000)
		}
	} else if w.Spec != nil && w.Spec.Vcpu != vcpu {
		milliCPU = int64(w.Spec.Vcpu) * 1000
	}
	if observedMemMiB > 0 && w.Spec != nil {
		w.Spec.MemoryMib = observedMemMiB
	}
	if s.store != nil {
		s.store.UpsertWorkloadFromInformer(w, milliCPU, u.GetCreationTimestamp().Time)
	}
	s.recordCSIPodUpsert(u)
	s.recordPluginPodUpsert(u)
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

func (s *ClusterSyncer) HandleVMUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMUpsert(u)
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

func (s *ClusterSyncer) HandleNamespaceUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onNamespaceUpsert(u)
	}
}

func (s *ClusterSyncer) HandleNamespaceDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onNamespaceDelete(u)
	}
}

func (s *ClusterSyncer) HandleStorageClassUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onStorageClassUpsert(u)
	}
}

func (s *ClusterSyncer) HandleStorageClassDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onStorageClassDelete(u)
	}
}

func (s *ClusterSyncer) HandlePVCUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onPVCUpsert(u)
	}
}

func (s *ClusterSyncer) HandlePVCDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onPVCDelete(u)
	}
}

func (s *ClusterSyncer) HandleHelmReleaseUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onHelmReleaseUpsert(u)
	}
}

func (s *ClusterSyncer) HandleHelmReleaseDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onHelmReleaseDelete(u)
	}
}

func (s *ClusterSyncer) onVMDelete(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	s.store.DeleteWorkload(id)
	s.store.ClearWorkloadDeleting(tenant, u.GetName())
	if id != "" && id != u.GetName() {
		s.store.ClearWorkloadDeleting(tenant, id)
	}

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, u.GetName())
	if id != "" {
		rt.ownerID = id
	}
	rt.vmPresent = false
	rt.vmDeleted = true
	rt.pendingFailures = make(map[string]pendingRuntimeFailure)
	hasActiveVMI, _, _, hasActivePods, _ := summarizeVMRuntimeLocked(rt)
	everHad := rt.everHadRuntime
	var traceAdapter *informerTraceAdapter
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, u.GetName()) {
		traceAdapter = s.traceAdapter
		s.traceAdapter.recordVMDeleteLocked(rt)
	}
	if !hasActiveVMI && !hasActivePods {
		delete(s.vmRuntime, tenant+"/"+u.GetName())
	}
	s.mu.Unlock()

	if traceAdapter != nil {
		_ = s.flushInformerTrace(traceAdapter)
	}

	if !hasActiveVMI && !hasActivePods {
		s.finishVMRuntimeDeletion(tenant, u.GetName(), id, s.getBatchObserver())
		s.recomputeLiveImageAndSecretRefs()
		return
	}
	s.recomputeLiveImageAndSecretRefs()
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
	s.recordCSIPodDelete(u)
	s.recordPluginPodDelete(u)
	s.onWorkloadDeleteKind(u, arkv1.ResourceKind_RESOURCE_KIND_POD)
	tenant := resourceTenant(u)
	id := resourceID(u)
	s.store.ClearWorkloadDeleting(tenant, u.GetName())
	if id != "" && id != u.GetName() {
		s.store.ClearWorkloadDeleting(tenant, id)
	}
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
	if u == nil {
		return
	}
	obs := s.getBatchObserver()
	pObs := s.getPluginRuntimeObserver()
	if obs == nil && pObs == nil {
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
	if obs != nil {
		obs.OnFluxKustomizationObserved(context.Background(), out)
	}
	if u.GetName() == DefaultFluxPluginsKustomizationName && out.Ready && pObs != nil {
		pObs.OnFluxPluginsKustomizationReady()
	}
}

func (s *ClusterSyncer) onFluxKustomizationDelete(_ *unstructured.Unstructured) {}

func isArkManagedObject(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	return u.GetLabels()["app.kubernetes.io/managed-by"] == "ark-control-plane"
}

func (s *ClusterSyncer) onVpcUpsert(u *unstructured.Unstructured) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	id := resourceID(u)
	tenant := resourceTenant(u)
	cidr, _, _ := unstructured.NestedString(u.Object, "spec", "cidr_block")
	if cidr == "" {
		cidr = annString(u, "ark.cloud/cidr-block")
	}
	if cidr == "" {
		cidr, _, _ = unstructured.NestedString(u.Object, "spec", "cidrBlock")
	}
	router, _, _ := unstructured.NestedString(u.Object, "spec", "router_name")
	if router == "" {
		router = annString(u, "ark.cloud/router-name")
	}
	if router == "" {
		router, _, _ = unstructured.NestedString(u.Object, "status", "router")
	}
	vni := nestedUint32(u.Object, "spec", "vni")
	if vni == 0 {
		vni = annUint32(u, "ark.cloud/vni")
	}
	mtu := nestedUint32(u.Object, "spec", "mtu")
	if mtu == 0 {
		mtu = annUint32(u, "ark.cloud/mtu")
	}
	synced := true
	if standby, found, _ := unstructured.NestedBool(u.Object, "status", "standby"); found {
		synced = standby
	}
	s.store.UpsertVpcWithManaged(&arkv1.Vpc{
		Id:         id,
		TenantId:   tenant,
		Name:       u.GetName(),
		CidrBlock:  cidr,
		RouterName: router,
		Vni:        vni,
		Mtu:        mtu,
		Synced:     synced,
	}, isArkManagedObject(u))
	s.recomputeSubnetsForVpcLocked(u.GetName(), id)
}

func (s *ClusterSyncer) onVpcDelete(u *unstructured.Unstructured) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	id := resourceID(u)
	s.store.DeleteVpc(id)
	s.recomputeSubnetsForVpcLocked(u.GetName(), id)
}

func subnetConditionReady(u *unstructured.Unstructured) bool {
	conditions, found, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	if !found {
		return false
	}
	for _, item := range conditions {
		cond, ok := item.(map[string]any)
		if !ok {
			continue
		}
		condType, _ := cond["type"].(string)
		condStatus, _ := cond["status"].(string)
		if condType == "Ready" {
			return strings.EqualFold(condStatus, "True")
		}
	}
	return false
}

func (s *ClusterSyncer) parentVpcExists(vpcID string) bool {
	trimmed := strings.TrimSpace(vpcID)
	if trimmed == "" || adapters.IsSharedVpcName(trimmed) {
		return true
	}
	_, ok := s.store.GetVpc("", trimmed)
	return ok
}

func (s *ClusterSyncer) recomputeSubnetsForVpcLocked(vpcIDs ...string) {
	targets := make(map[string]bool, len(vpcIDs))
	for _, id := range vpcIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			targets[trimmed] = true
		}
	}
	if len(targets) == 0 {
		return
	}
	s.mu.Lock()
	readyCopy := make(map[string]bool, len(s.subnetReady))
	for k, v := range s.subnetReady {
		readyCopy[k] = v
	}
	hook := s.afterSubnetListHook
	s.mu.Unlock()

	snaps := s.store.ListSubnetsWithGen()
	if hook != nil {
		hook()
	}

	for _, snap := range snaps {
		sub := snap.Subnet
		if sub == nil || !targets[strings.TrimSpace(sub.VpcId)] {
			continue
		}
		synced := readyCopy[sub.Id] && s.parentVpcExists(sub.VpcId)
		if sub.Synced != synced {
			s.store.UpdateSubnetSyncedIfGen(sub.Id, snap.Gen, sub.VpcId, synced)
		}
	}
}

func (s *ClusterSyncer) onSubnetUpsert(u *unstructured.Unstructured) {
	if u == nil || u.GetDeletionTimestamp() != nil {
		return
	}
	s.netMu.Lock()
	defer s.netMu.Unlock()
	id := resourceID(u)
	tenant := resourceTenant(u)
	vpcID, _, _ := unstructured.NestedString(u.Object, "spec", "vpc_id")
	if vpcID == "" {
		vpcID = annString(u, "ark.cloud/vpc-id")
	}
	if vpcID == "" {
		vpcID, _, _ = unstructured.NestedString(u.Object, "spec", "vpc")
	}
	cidr, _, _ := unstructured.NestedString(u.Object, "spec", "cidr_block")
	if cidr == "" {
		cidr = annString(u, "ark.cloud/cidr-block")
	}
	if cidr == "" {
		cidr, _, _ = unstructured.NestedString(u.Object, "spec", "cidrBlock")
	}
	gw, _, _ := unstructured.NestedString(u.Object, "spec", "gateway_ip")
	if gw == "" {
		gw = annString(u, "ark.cloud/gateway-ip")
	}
	if gw == "" {
		gw, _, _ = unstructured.NestedString(u.Object, "spec", "gateway")
	}
	vlan := nestedUint32(u.Object, "spec", "vlan_id")
	if vlan == 0 {
		vlan = annUint32(u, "ark.cloud/vlan-id")
	}
	if vlan == 0 {
		if vlanStr, _, _ := unstructured.NestedString(u.Object, "spec", "vlan"); vlanStr != "" {
			if parsed, err := strconv.ParseUint(strings.TrimSpace(vlanStr), 10, 32); err == nil {
				vlan = uint32(parsed)
			}
		} else {
			vlan = nestedUint32(u.Object, "spec", "vlan")
		}
	}
	mtu := nestedUint32(u.Object, "spec", "mtu")
	if mtu == 0 {
		mtu = annUint32(u, "ark.cloud/mtu")
	}
	nat, foundNat, _ := unstructured.NestedBool(u.Object, "spec", "nat_outgoing")
	if !foundNat {
		nat, foundNat, _ = unstructured.NestedBool(u.Object, "spec", "natOutgoing")
	}
	if !foundNat {
		if raw := annString(u, "ark.cloud/nat-outgoing"); raw != "" {
			nat = strings.EqualFold(raw, "true")
		}
	}
	usingIPs := nestedUint32(u.Object, "status", "v4usingIPs")
	availIPs := nestedUint32(u.Object, "status", "v4availableIPs")
	totalIPs := usingIPs + availIPs
	if totalIPs == 0 {
		totalIPs = 253
	}

	ready := subnetConditionReady(u)
	s.mu.Lock()
	if s.subnetReady == nil {
		s.subnetReady = make(map[string]bool)
	}
	s.subnetReady[id] = ready
	s.mu.Unlock()

	s.store.UpsertSubnetFromInformer(&arkv1.Subnet{
		Id:           id,
		TenantId:     tenant,
		VpcId:        vpcID,
		Name:         u.GetName(),
		CidrBlock:    cidr,
		GatewayIp:    gw,
		VlanId:       vlan,
		Mtu:          mtu,
		NatOutgoing:  nat,
		AllocatedIps: usingIPs,
		TotalIps:     totalIPs,
		Synced:       ready && s.parentVpcExists(vpcID),
		Relations:    &arkv1.ResourceRelations{VpcId: vpcID, SubnetId: id},
	}, isArkManagedObject(u), annUint64(u, "ark.cloud/update-seq"))
}

func (s *ClusterSyncer) onSubnetDelete(u *unstructured.Unstructured) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	id := resourceID(u)
	s.mu.Lock()
	delete(s.subnetReady, id)
	s.mu.Unlock()
	s.store.DeleteSubnet(id)
}

func (s *ClusterSyncer) onPVCUpsert(u *unstructured.Unstructured) {
	id := resourceID(u)
	tenant := resourceTenant(u)
	pool, _, _ := unstructured.NestedString(u.Object, "spec", "storageClassName")
	if pool == "" {
		pool = annString(u, "ark.cloud/pool-name")
	}
	if pool == "" {
		pool, _, _ = unstructured.NestedString(u.Object, "spec", "pool_name")
	}
	sizeGib := nestedUint64(u.Object, "spec", "size_gib")
	if sizeGib == 0 {
		sizeGib = annUint64(u, "ark.cloud/size-gib")
	}
	if sizeGib == 0 {
		if stor, ok, _ := unstructured.NestedString(u.Object, "spec", "resources", "requests", "storage"); ok {
			sizeGib = parseStorageGiB(stor)
		}
	}
	accessMode := arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO
	if strings.EqualFold(annString(u, "ark.cloud/access-mode"), "RWX") {
		accessMode = arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX
	} else if modes, ok, _ := unstructured.NestedStringSlice(u.Object, "spec", "accessModes"); ok {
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

	if s.store != nil {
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
	pvcKey := u.GetNamespace() + "/" + u.GetName()
	var changedPools []string
	s.mu.Lock()
	if s.pvcPoolByKey == nil {
		s.pvcPoolByKey = make(map[string]string)
	}
	if s.pvcCountByPool == nil {
		s.pvcCountByPool = make(map[string]uint32)
	}
	prevPool := s.pvcPoolByKey[pvcKey]
	if prevPool != pool {
		if prevPool != "" && s.pvcCountByPool[prevPool] > 0 {
			s.pvcCountByPool[prevPool]--
			changedPools = append(changedPools, prevPool)
		}
		if pool != "" {
			s.pvcPoolByKey[pvcKey] = pool
			s.pvcCountByPool[pool]++
			changedPools = append(changedPools, pool)
		} else {
			delete(s.pvcPoolByKey, pvcKey)
		}
	}
	s.mu.Unlock()
	for _, poolName := range changedPools {
		s.refreshStoragePoolBoundCount(poolName)
	}
}

func (s *ClusterSyncer) onPVCDelete(u *unstructured.Unstructured) {
	if s.store != nil {
		s.store.DeleteVolume(resourceID(u))
	}
	pvcKey := u.GetNamespace() + "/" + u.GetName()
	var affectedPool string
	s.mu.Lock()
	if prevPool, ok := s.pvcPoolByKey[pvcKey]; ok {
		delete(s.pvcPoolByKey, pvcKey)
		if prevPool != "" && s.pvcCountByPool[prevPool] > 0 {
			s.pvcCountByPool[prevPool]--
		}
		affectedPool = prevPool
	}
	s.mu.Unlock()
	if affectedPool != "" {
		s.refreshStoragePoolBoundCount(affectedPool)
	}
}

func (s *ClusterSyncer) onNodeUpsert(u *unstructured.Unstructured) {
	var internalIP string
	var internalIPs []string
	if addrs, ok, _ := unstructured.NestedSlice(u.Object, "status", "addresses"); ok {
		for _, item := range addrs {
			if m, ok := item.(map[string]any); ok && m["type"] == "InternalIP" {
				if addr, _ := m["address"].(string); strings.TrimSpace(addr) != "" {
					trimmed := strings.TrimSpace(addr)
					if internalIP == "" {
						internalIP = trimmed
					}
					internalIPs = append(internalIPs, trimmed)
				}
			}
		}
	}
	s.store.SetNodeInternalIPs(u.GetName(), internalIPs)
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

	var liveSeq uint64
	if anns != nil {
		if rawSeq := strings.TrimSpace(anns["ark.cloud/update-seq"]); rawSeq != "" {
			if parsed, err := strconv.ParseUint(rawSeq, 10, 64); err == nil {
				liveSeq = parsed
			}
		}
	}
	nodeRoles := extractNodeRoles(u.GetLabels(), anns)
	nodeMilli := parseCPUMilli(cpuStr)
	s.store.UpsertNodeFromInformer(&arkv1.Node{
		Name:           u.GetName(),
		InternalIp:     internalIP,
		TalosVersion:   talosVer,
		K8SVersion:     kubeletVer,
		ActiveSlot:     activeSlot,
		Roles:          nodeRoles,
		Ready:          ready,
		Cordoned:       cordoned,
		CpuCores:       uint32(nodeMilli / 1000),
		MemoryTotalMib: parseMemoryMiB(memStr),
	}, nodeMilli, liveSeq)
	s.store.SetSingleNodeCluster(len(s.store.ListNodes()) <= 1)
}

func (s *ClusterSyncer) onNodeDelete(u *unstructured.Unstructured) {
	s.store.DeleteNode(u.GetName())
	s.store.SetSingleNodeCluster(len(s.store.ListNodes()) <= 1)
}

func (s *ClusterSyncer) onNamespaceUpsert(u *unstructured.Unstructured) {
	if s.store == nil || u == nil {
		return
	}
	s.store.UpsertNamespace(u.GetName(), u.GetLabels(), u.GetAnnotations())
}

func (s *ClusterSyncer) onNamespaceDelete(u *unstructured.Unstructured) {
	if s.store == nil || u == nil {
		return
	}
	s.store.DeleteNamespace(u.GetName())
}

func (s *ClusterSyncer) onStorageClassUpsert(u *unstructured.Unstructured) {
	s.mu.Lock()
	if s.scRawByName == nil {
		s.scRawByName = make(map[string]*unstructured.Unstructured)
	}
	s.scRawByName[u.GetName()] = u.DeepCopy()
	boundCount := s.pvcCountByPool[u.GetName()]
	s.mu.Unlock()
	s.upsertStoragePoolFromUnstructured(u, boundCount)
}

func (s *ClusterSyncer) upsertStoragePoolFromUnstructured(u *unstructured.Unstructured, boundCount uint32) {
	if s.store == nil || u == nil {
		return
	}
	provisioner, _, _ := unstructured.NestedString(u.Object, "provisioner")
	if provisioner == "" {
		provisioner = u.GetName()
	}
	reclaimPolicy, _, _ := unstructured.NestedString(u.Object, "reclaimPolicy")
	bindingMode, _, _ := unstructured.NestedString(u.Object, "volumeBindingMode")
	params, _, _ := unstructured.NestedStringMap(u.Object, "parameters")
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
	backendID := ""
	draining := false
	if anns != nil {
		backendID = strings.TrimSpace(anns["ark.cloud/backend-id"])
		if backendID == "" {
			backendID = strings.TrimSpace(anns["ark.cloud/storage-backend"])
		}
		draining = strings.EqualFold(strings.TrimSpace(anns["ark.cloud/draining"]), "true")
	}
	s.store.UpsertStoragePool(&arkv1.StoragePool{
		Name:              u.GetName(),
		CsiDriver:         provisioner,
		SupportsRwx:       supportsRWX,
		DefaultPool:       isDefault,
		BackendId:         backendID,
		BoundPvcCount:     boundCount,
		ReclaimPolicy:     reclaimPolicy,
		VolumeBindingMode: bindingMode,
		Parameters:        params,
		Draining:          draining,
	})
}

func (s *ClusterSyncer) refreshStoragePoolBoundCount(poolName string) {
	if s.store == nil || poolName == "" {
		return
	}
	s.mu.Lock()
	rawSC := s.scRawByName[poolName]
	count := s.pvcCountByPool[poolName]
	s.mu.Unlock()
	if rawSC != nil {
		s.upsertStoragePoolFromUnstructured(rawSC, count)
		return
	}
	if existing, ok := s.store.GetStoragePool(poolName); ok && existing != nil {
		existing.BoundPvcCount = count
		s.store.UpsertStoragePool(existing)
	}
}

func (s *ClusterSyncer) onStorageClassDelete(u *unstructured.Unstructured) {
	s.mu.Lock()
	if s.scRawByName != nil {
		delete(s.scRawByName, u.GetName())
	}
	s.mu.Unlock()
	if s.store != nil {
		s.store.DeleteStoragePool(u.GetName())
	}
}

func csiBackendIDForNamespace(ns string) string {
	switch strings.TrimSpace(ns) {
	case "local-path-storage":
		return "local-path"
	case "csi-nfs":
		return "csi-driver-nfs"
	case "democratic-csi":
		return "democratic-csi"
	case "longhorn-system":
		return "longhorn"
	case "rook-ceph":
		return "rook-ceph"
	default:
		return ""
	}
}

func csiBackendIDForHelmRelease(ns, name string) string {
	switch strings.TrimSpace(ns) + "/" + strings.TrimSpace(name) {
	case "csi-nfs/csi-driver-nfs":
		return "csi-driver-nfs"
	case "democratic-csi/democratic-csi":
		return "democratic-csi"
	case "longhorn-system/longhorn":
		return "longhorn"
	case "rook-ceph/rook-ceph":
		return "rook-ceph"
	default:
		return ""
	}
}

func isPodConditionReady(u *unstructured.Unstructured) bool {
	if u == nil || u.GetDeletionTimestamp() != nil {
		return false
	}
	conds, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return false
	}
	for _, raw := range conds {
		m, _ := raw.(map[string]any)
		if m["type"] == "Ready" && m["status"] == "True" {
			return true
		}
	}
	return false
}

func hasOwnerKind(u *unstructured.Unstructured, kind string) bool {
	if u == nil {
		return false
	}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == kind {
			return true
		}
	}
	return false
}

func classifyCSIPod(u *unstructured.Unstructured) (string, string, bool) {
	if u == nil {
		return "", "", false
	}
	labels := u.GetLabels()
	switch strings.TrimSpace(u.GetNamespace()) {
	case "local-path-storage":
		if labels["app"] == "local-path-provisioner" && hasOwnerKind(u, "ReplicaSet") {
			return "local-path", "provisioner", true
		}
	case "csi-nfs":
		if (labels["app"] == "csi-nfs-controller" ||
			(labels["app.kubernetes.io/name"] == "csi-driver-nfs" && labels["app.kubernetes.io/component"] == "controller")) &&
			hasOwnerKind(u, "ReplicaSet") {
			return "csi-driver-nfs", "controller", true
		}
		if (labels["app"] == "csi-nfs-node" ||
			(labels["app.kubernetes.io/name"] == "csi-driver-nfs" && labels["app.kubernetes.io/component"] == "node")) &&
			hasOwnerKind(u, "DaemonSet") {
			return "csi-driver-nfs", "node", true
		}
	case "democratic-csi":
		isDem := labels["app.kubernetes.io/name"] == "democratic-csi" || labels["app.kubernetes.io/instance"] == "democratic-csi"
		if isDem && (labels["app.kubernetes.io/csi-role"] == "controller" || labels["app.kubernetes.io/component"] == "controller-linux") &&
			hasOwnerKind(u, "ReplicaSet") {
			return "democratic-csi", "controller", true
		}
		if isDem && (labels["app.kubernetes.io/csi-role"] == "node" || labels["app.kubernetes.io/component"] == "node-linux") &&
			hasOwnerKind(u, "DaemonSet") {
			return "democratic-csi", "node", true
		}
	case "longhorn-system":
		if labels["app"] == "longhorn-manager" && hasOwnerKind(u, "DaemonSet") {
			return "longhorn", "manager", true
		}
		if labels["app"] == "csi-provisioner" && hasOwnerKind(u, "ReplicaSet") {
			return "longhorn", "csi-provisioner", true
		}
		if labels["app"] == "longhorn-csi-plugin" && hasOwnerKind(u, "DaemonSet") {
			return "longhorn", "csi-plugin", true
		}
	case "rook-ceph":
		if labels["app"] == "rook-ceph-operator" && hasOwnerKind(u, "ReplicaSet") {
			return "rook-ceph", "operator", true
		}
		if labels["app"] == "csi-rbdplugin-provisioner" && hasOwnerKind(u, "ReplicaSet") {
			return "rook-ceph", "csi-provisioner", true
		}
		if labels["app"] == "csi-rbdplugin" && hasOwnerKind(u, "DaemonSet") {
			return "rook-ceph", "csi-node", true
		}
	}
	return "", "", false
}

func requiredCSIComponents(backendID string) []string {
	switch backendID {
	case "local-path":
		return []string{"provisioner"}
	case "csi-driver-nfs", "democratic-csi":
		return []string{"controller", "node"}
	case "longhorn":
		return []string{"manager", "csi-provisioner", "csi-plugin"}
	case "rook-ceph":
		return []string{"operator"}
	default:
		return nil
	}
}

func missingRequiredCSIComponents(backendID string, readyByComponent map[string]uint32) []string {
	var missing []string
	for _, comp := range requiredCSIComponents(backendID) {
		if readyByComponent[comp] == 0 {
			missing = append(missing, comp)
		}
	}
	return missing
}

func requiredDefaultPoolCSIComponents(backendID string) []string {
	if backendID == "rook-ceph" {
		return []string{"operator", "csi-provisioner", "csi-node"}
	}
	return requiredCSIComponents(backendID)
}

func missingRequiredDefaultPoolCSIComponents(backendID string, readyByComponent map[string]uint32) []string {
	var missing []string
	for _, comp := range requiredDefaultPoolCSIComponents(backendID) {
		if readyByComponent[comp] == 0 {
			missing = append(missing, comp)
		}
	}
	return missing
}

func computeBackendRuntimeLocked(backendID string, pods map[string]csiPodRuntimeEntry, hr helmReleaseRuntimeState) storageRuntimeNotification {
	desired := uint32(len(pods))
	var ready uint32
	readyByComponent := make(map[string]uint32)
	for _, entry := range pods {
		if entry.ready {
			ready++
			readyByComponent[entry.component]++
		}
	}
	missing := missingRequiredCSIComponents(backendID, readyByComponent)
	missingDefault := missingRequiredDefaultPoolCSIComponents(backendID, readyByComponent)
	if backendID == "local-path" {
		if len(missing) == 0 && ready > 0 && ready >= desired {
			return storageRuntimeNotification{backendID: backendID, status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, driverReady: true, readyPods: ready, desiredPods: desired}
		}
		if desired > 0 {
			return storageRuntimeNotification{
				backendID:   backendID,
				status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
				detail:      fmt.Sprintf("%d/%d pods ready", ready, desired),
				readyPods:   ready,
				desiredPods: desired,
			}
		}
		return storageRuntimeNotification{
			backendID: backendID,
			status:    arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
			detail:    "waiting for local-path-provisioner pod",
		}
	}
	if hr.present && hr.deleting {
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING,
			driverReady: false,
			detail:      "HelmRelease is terminating",
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	if hr.present && hr.suspended {
		if ready > 0 || desired > 0 {
			return storageRuntimeNotification{
				backendID:   backendID,
				status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING,
				detail:      fmt.Sprintf("draining %d pod(s)", desired),
				readyPods:   ready,
				desiredPods: desired,
			}
		}
		return storageRuntimeNotification{backendID: backendID, status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY}
	}
	if !hr.present {
		if desired > 0 {
			return storageRuntimeNotification{
				backendID:   backendID,
				status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
				detail:      "waiting for HelmRelease",
				readyPods:   ready,
				desiredPods: desired,
			}
		}
		return storageRuntimeNotification{backendID: backendID, status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY}
	}
	genCurrent := hr.generation == 0 || (hr.observedGeneration >= hr.generation && (hr.readyObservedGeneration == 0 || hr.readyObservedGeneration >= hr.generation))
	if !genCurrent {
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
			detail:      fmt.Sprintf("reconciling HelmRelease generation %d", hr.generation),
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	if hr.readyKnown && !hr.ready {
		detail := strings.TrimSpace(hr.message)
		if detail == "" {
			detail = strings.TrimSpace(hr.reason)
		}
		lowerReason := strings.ToLower(strings.TrimSpace(hr.reason))
		if lowerReason == "" || strings.Contains(lowerReason, "progress") || strings.Contains(lowerReason, "reconcil") ||
			lowerReason == "installinprogress" || lowerReason == "upgradeinprogress" {
			return storageRuntimeNotification{
				backendID:   backendID,
				status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
				detail:      detail,
				readyPods:   ready,
				desiredPods: desired,
			}
		}
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED,
			detail:      detail,
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	if !hr.readyKnown {
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
			detail:      strings.TrimSpace(hr.message),
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	if len(missing) == 0 && ready > 0 && ready >= desired {
		driverReady := len(missingDefault) == 0
		detail := ""
		if !driverReady {
			detail = "missing required CSI driver pod(s): " + strings.Join(missingDefault, ", ")
		}
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY,
			driverReady: driverReady,
			detail:      detail,
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	if len(missing) > 0 {
		return storageRuntimeNotification{
			backendID:   backendID,
			status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED,
			detail:      "missing required CSI component pod(s): " + strings.Join(missing, ", "),
			readyPods:   ready,
			desiredPods: desired,
		}
	}
	return storageRuntimeNotification{
		backendID:   backendID,
		status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING,
		detail:      fmt.Sprintf("%d/%d pods ready", ready, desired),
		readyPods:   ready,
		desiredPods: desired,
	}
}

func (s *ClusterSyncer) nextBackendRuntimeLocked(backendID string) storageRuntimeNotification {
	if s.csiRuntimeSeqByBackend == nil {
		s.csiRuntimeSeqByBackend = make(map[string]uint64)
	}
	s.csiRuntimeSeqByBackend[backendID]++
	note := computeBackendRuntimeLocked(backendID, s.csiPodsByBackend[backendID], s.csiHelmByBackend[backendID])
	note.seq = s.csiRuntimeSeqByBackend[backendID]
	return note
}

func (s *ClusterSyncer) setAfterStorageComputeHook(fn func(storageRuntimeNotification)) {
	s.mu.Lock()
	s.testAfterStorageComputeHook = fn
	s.mu.Unlock()
}

func (s *ClusterSyncer) getAfterStorageComputeHook() func(storageRuntimeNotification) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.testAfterStorageComputeHook
}

func (s *ClusterSyncer) emitBackendRuntimeNotification(note storageRuntimeNotification) {
	if hook := s.getAfterStorageComputeHook(); hook != nil {
		hook(note)
	}
	obs := s.getStorageRuntimeObserver()
	if obs == nil {
		return
	}
	s.storageEmitMu.Lock()
	defer s.storageEmitMu.Unlock()
	obs.UpdateBackendRuntimeState(note.backendID, note.seq, note.status, note.driverReady, note.detail, note.readyPods, note.desiredPods)
}

func (s *ClusterSyncer) recordCSIPodUpsert(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	nsBackendID := csiBackendIDForNamespace(u.GetNamespace())
	if nsBackendID == "" {
		return
	}
	backendID, component, matched := classifyCSIPod(u)
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	podKey := u.GetNamespace() + "/" + u.GetName()
	terminal := strings.EqualFold(phase, "Succeeded") || strings.EqualFold(phase, "Failed")

	s.mu.Lock()
	if !matched || terminal {
		pods := s.csiPodsByBackend[nsBackendID]
		if pods == nil {
			s.mu.Unlock()
			return
		}
		if _, existed := pods[podKey]; !existed {
			s.mu.Unlock()
			return
		}
		delete(pods, podKey)
		note := s.nextBackendRuntimeLocked(nsBackendID)
		s.mu.Unlock()
		s.emitBackendRuntimeNotification(note)
		return
	}
	if s.csiPodsByBackend == nil {
		s.csiPodsByBackend = make(map[string]map[string]csiPodRuntimeEntry)
	}
	pods := s.csiPodsByBackend[backendID]
	if pods == nil {
		pods = make(map[string]csiPodRuntimeEntry)
		s.csiPodsByBackend[backendID] = pods
	}
	pods[podKey] = csiPodRuntimeEntry{
		component: component,
		ready:     isPodConditionReady(u),
	}
	note := s.nextBackendRuntimeLocked(backendID)
	s.mu.Unlock()
	s.emitBackendRuntimeNotification(note)
}

func (s *ClusterSyncer) recordCSIPodDelete(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	backendID := csiBackendIDForNamespace(u.GetNamespace())
	if backendID == "" {
		return
	}
	podKey := u.GetNamespace() + "/" + u.GetName()
	s.mu.Lock()
	pods := s.csiPodsByBackend[backendID]
	if pods == nil {
		s.mu.Unlock()
		return
	}
	if _, existed := pods[podKey]; !existed {
		s.mu.Unlock()
		return
	}
	delete(pods, podKey)
	note := s.nextBackendRuntimeLocked(backendID)
	s.mu.Unlock()
	s.emitBackendRuntimeNotification(note)
}

func parseHelmReleaseRuntimeState(u *unstructured.Unstructured) helmReleaseRuntimeState {
	suspended, _, _ := unstructured.NestedBool(u.Object, "spec", "suspend")
	st := helmReleaseRuntimeState{
		present:            true,
		suspended:          suspended,
		deleting:           u.GetDeletionTimestamp() != nil,
		generation:         u.GetGeneration(),
		observedGeneration: nestedInt64(u.Object, "status", "observedGeneration"),
	}
	if conds, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions"); ok {
		for _, raw := range conds {
			m, _ := raw.(map[string]any)
			if m["type"] == "Ready" {
				st.readyKnown = true
				st.ready = m["status"] == "True"
				st.readyObservedGeneration = nestedInt64(m, "observedGeneration")
				st.reason, _ = m["reason"].(string)
				st.message, _ = m["message"].(string)
				break
			}
		}
	}
	return st
}

func (s *ClusterSyncer) onHelmReleaseUpsert(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	if u.GetNamespace() == "ark-plugins" {
		s.recordPluginHelmReleaseUpsert(u)
		return
	}
	backendID := csiBackendIDForHelmRelease(u.GetNamespace(), u.GetName())
	if backendID == "" {
		return
	}
	hrState := parseHelmReleaseRuntimeState(u)
	s.mu.Lock()
	if s.csiHelmByBackend == nil {
		s.csiHelmByBackend = make(map[string]helmReleaseRuntimeState)
	}
	s.csiHelmByBackend[backendID] = hrState
	note := s.nextBackendRuntimeLocked(backendID)
	s.mu.Unlock()
	s.emitBackendRuntimeNotification(note)
}

func (s *ClusterSyncer) onHelmReleaseDelete(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	if u.GetNamespace() == "ark-plugins" {
		s.recordPluginHelmReleaseDelete(u)
		return
	}
	backendID := csiBackendIDForHelmRelease(u.GetNamespace(), u.GetName())
	if backendID == "" {
		return
	}
	s.mu.Lock()
	if s.csiHelmByBackend != nil {
		delete(s.csiHelmByBackend, backendID)
	}
	note := s.nextBackendRuntimeLocked(backendID)
	s.mu.Unlock()
	s.emitBackendRuntimeNotification(note)
}

func (s *ClusterSyncer) ReconcileStorageRuntime() {
	backends := []string{"local-path", "csi-driver-nfs", "democratic-csi", "longhorn", "rook-ceph"}
	s.mu.Lock()
	notes := make([]storageRuntimeNotification, 0, len(backends))
	for _, bID := range backends {
		notes = append(notes, s.nextBackendRuntimeLocked(bID))
	}
	s.mu.Unlock()
	for _, note := range notes {
		s.emitBackendRuntimeNotification(note)
	}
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
	if anns := u.GetAnnotations(); anns != nil && strings.TrimSpace(anns["ark.cloud/tenant"]) != "" {
		return strings.TrimSpace(anns["ark.cloud/tenant"])
	}
	if ns := strings.TrimSpace(u.GetNamespace()); ns != "" {
		return ns
	}
	kind := u.GetKind()
	name := strings.TrimSpace(u.GetName())
	if (kind == "Vpc" || kind == "Subnet") && (name == "ovn-cluster" || name == "ovn-default" || name == "join") {
		return "system"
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
	if strings.EqualFold(annString(u, "ark.cloud/run-strategy"), "Halted") {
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

func (s *ClusterSyncer) extractWorkloadRelations(tenant string, u *unstructured.Unstructured, nodeName string, nics []*arkv1.NetworkAttachment, vols []*arkv1.VolumeAttachment) *arkv1.ResourceRelations {
	vpcID, _, _ := unstructured.NestedString(u.Object, "spec", "vpc_id")
	if vpcID == "" {
		vpcID = annString(u, "ark.cloud/vpc-id")
	}
	subnetID, _, _ := unstructured.NestedString(u.Object, "spec", "subnet_id")
	if subnetID == "" {
		subnetID = annString(u, "ark.cloud/subnet-id")
	}
	if subnetID == "" {
		if tmplLS, _, _ := unstructured.NestedString(u.Object, "spec", "template", "metadata", "annotations", "ovn.kubernetes.io/logical_switch"); tmplLS != "" {
			subnetID = tmplLS
		}
	}
	if subnetID == "" {
		subnetID = annString(u, "ovn.kubernetes.io/logical_switch")
	}
	if subnetID == "" && len(nics) > 0 {
		subnetID = nics[0].SubnetId
	}
	if vpcID == "" && subnetID != "" && s != nil && s.store != nil {
		if sub, ok := s.store.GetSubnet(tenant, subnetID); ok && sub != nil {
			vpcID = sub.VpcId
		}
	}
	var volIDs []string
	seenVol := make(map[string]bool)
	for _, v := range vols {
		if v != nil && v.VolumeId != "" && !seenVol[v.VolumeId] {
			seenVol[v.VolumeId] = true
			volIDs = append(volIDs, v.VolumeId)
		}
	}
	sort.Strings(volIDs)
	return &arkv1.ResourceRelations{
		VpcId:     vpcID,
		SubnetId:  subnetID,
		NodeId:    nodeName,
		VolumeIds: volIDs,
	}
}

func annString(u *unstructured.Unstructured, key string) string {
	if u == nil {
		return ""
	}
	anns := u.GetAnnotations()
	if anns == nil {
		return ""
	}
	return strings.TrimSpace(anns[key])
}

func annUint32(u *unstructured.Unstructured, key string) uint32 {
	raw := annString(u, key)
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

func annUint64(u *unstructured.Unstructured, key string) uint64 {
	raw := annString(u, key)
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func extractContainerDiskImage(u *unstructured.Unstructured) string {
	vols, ok, _ := unstructured.NestedSlice(u.Object, "spec", "template", "spec", "volumes")
	if !ok {
		return ""
	}
	for _, item := range vols {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if cd, ok := m["containerDisk"].(map[string]any); ok {
			if img, ok := cd["image"].(string); ok && strings.TrimSpace(img) != "" {
				return strings.TrimSpace(img)
			}
		}
	}
	return ""
}

func extractVolumeAttachments(u *unstructured.Unstructured, isVM bool) []*arkv1.VolumeAttachment {
	if u == nil {
		return nil
	}
	if rawJSON := annString(u, "ark.cloud/volumes"); rawJSON != "" {
		var items []map[string]any
		if json.Unmarshal([]byte(rawJSON), &items) == nil && len(items) > 0 {
			out := make([]*arkv1.VolumeAttachment, 0, len(items))
			for _, m := range items {
				vid := strings.TrimSpace(asString(m["volume_id"]))
				if vid == "" {
					continue
				}
				bootable, _ := m["bootable"].(bool)
				out = append(out, &arkv1.VolumeAttachment{
					VolumeId:    vid,
					StoragePool: strings.TrimSpace(asString(m["storage_pool"])),
					SizeGib:     asUint64(m["size_gib"]),
					MountPath:   strings.TrimSpace(asString(m["mount_path"])),
					Bootable:    bootable,
				})
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	var pathFields []string
	if isVM {
		pathFields = []string{"spec", "template", "spec", "volumes"}
	} else {
		pathFields = []string{"spec", "volumes"}
	}
	vols, ok, _ := unstructured.NestedSlice(u.Object, pathFields...)
	if !ok {
		return nil
	}
	var out []*arkv1.VolumeAttachment
	for _, item := range vols {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if pvc, ok := m["persistentVolumeClaim"].(map[string]any); ok {
			if claim := strings.TrimSpace(asString(pvc["claimName"])); claim != "" {
				out = append(out, &arkv1.VolumeAttachment{VolumeId: claim})
			}
		}
	}
	return out
}

func extractNodeRoles(labels, annotations map[string]string) []arkv1.NodeRole {
	if annotations != nil {
		if rawRoles := strings.TrimSpace(annotations["ark.cloud/roles"]); rawRoles != "" {
			var parsed []string
			if json.Unmarshal([]byte(rawRoles), &parsed) == nil {
				out := make([]arkv1.NodeRole, 0, len(parsed))
				seen := make(map[arkv1.NodeRole]bool, len(parsed))
				for _, r := range parsed {
					var role arkv1.NodeRole
					switch strings.ToUpper(strings.TrimSpace(r)) {
					case "CONTROLLER", "NODE_ROLE_CONTROLLER", "CONTROL-PLANE":
						role = arkv1.NodeRole_NODE_ROLE_CONTROLLER
					case "NETWORK_GW", "NODE_ROLE_NETWORK_GW", "NETWORK-GW":
						role = arkv1.NodeRole_NODE_ROLE_NETWORK_GW
					case "STORAGE", "NODE_ROLE_STORAGE":
						role = arkv1.NodeRole_NODE_ROLE_STORAGE
					case "COMPUTE", "NODE_ROLE_COMPUTE", "WORKER":
						role = arkv1.NodeRole_NODE_ROLE_COMPUTE
					default:
						continue
					}
					if !seen[role] {
						seen[role] = true
						out = append(out, role)
					}
				}
				return out
			}
		}
	}
	if len(labels) == 0 {
		return []arkv1.NodeRole{arkv1.NodeRole_NODE_ROLE_COMPUTE}
	}
	var roles []arkv1.NodeRole
	hasAny := func(keys ...string) bool {
		for _, k := range keys {
			if raw, ok := labels[k]; ok {
				v := strings.TrimSpace(strings.ToLower(raw))
				if v != "false" && v != "0" {
					return true
				}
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

func parseCPUMilli(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	q, err := resource.ParseQuantity(trimmed)
	if err != nil {
		return 0
	}
	milli := q.MilliValue()
	if milli <= 0 {
		return 0
	}
	return milli
}

func parseCPUCores(raw string) uint32 {
	return uint32(parseCPUMilli(raw) / 1000)
}

func parseMemoryBytes(raw string) uint64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	q, err := resource.ParseQuantity(trimmed)
	if err != nil {
		return 0
	}
	v := q.Value()
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func parseMemoryMiB(raw string) uint64 {
	return parseMemoryBytes(raw) / (1024 * 1024)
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

func isTerminatingObj(u *unstructured.Unstructured) bool {
	return u != nil && u.GetDeletionTimestamp() != nil && !u.GetDeletionTimestamp().IsZero()
}

func isCatalogLabeledObj(u *unstructured.Unstructured) bool {
	return u != nil && u.GetLabels()["ark.cloud/catalog-image"] == "true"
}

func isManagedCatalogObj(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	labels := u.GetLabels()
	if labels == nil {
		return false
	}
	return labels["ark.cloud/catalog-image"] == "true" &&
		labels["app.kubernetes.io/managed-by"] == "ark-control-plane"
}

func hasAbortedAnnotation(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	anns := u.GetAnnotations()
	return anns != nil && strings.EqualFold(strings.TrimSpace(anns["ark.cloud/image-aborted"]), "true")
}

func isInterruptedUploadPhase(phase string) bool {
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case "uploadready", "uploadscheduled", "importinprogress", "importscheduled", "pending", "pendingpopulation", "waitforfirstconsumer", "pvcbound":
		return true
	default:
		return false
	}
}

func ociImageIDFromConfigMapName(name string) (string, bool) {
	if !strings.HasPrefix(name, ociConfigMapPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(name, ociConfigMapPrefix)
	if id == "" || id != strings.TrimSpace(id) {
		return "", false
	}
	return id, true
}

func (s *ClusterSyncer) reconcileObservedOCIImage(id string, fallback *unstructured.Unstructured, isDelete bool) {
	if strings.TrimSpace(id) == "" {
		return
	}
	s.catalogImageMu.Lock()
	defer s.catalogImageMu.Unlock()
	obs := s.getImageObserver()
	if obs == nil {
		return
	}
	s.mu.Lock()
	cmStore := s.imageCMStore
	s.mu.Unlock()

	var cm *unstructured.Unstructured
	if cmStore != nil {
		if obj, exists, err := cmStore.GetByKey(images.ImagesNamespace + "/" + ociConfigMapPrefix + id); err == nil && exists {
			cm, _ = obj.(*unstructured.Unstructured)
		}
	} else if !isDelete {
		cm = fallback
	}

	if cm == nil {
		_, wasObserved := s.observedOCICatalogIDs[id]
		if !wasObserved {
			return
		}
		delete(s.observedOCICatalogIDs, id)
		if _, hasDVDS := s.observedCatalogIDs[id]; !hasDVDS {
			obs.RemoveObservedImage(id)
		}
		return
	}

	hasLabel := isCatalogLabeledObj(cm)
	_, wasObserved := s.observedOCICatalogIDs[id]
	if !hasLabel && !wasObserved {
		return
	}
	if s.observedOCICatalogIDs == nil {
		s.observedOCICatalogIDs = make(map[string]struct{})
	}
	s.observedOCICatalogIDs[id] = struct{}{}

	data, _, _ := unstructured.NestedStringMap(cm.Object, "data")
	dataID := strings.TrimSpace(data["id"])
	ociRef := strings.TrimSpace(data["oci_ref"])
	idMatches := dataID == id
	var minDiskGiB uint64
	if rawDisk := strings.TrimSpace(data["min_disk_gib"]); rawDisk != "" {
		if parsed, err := strconv.ParseUint(rawDisk, 10, 64); err == nil {
			minDiskGiB = parsed
		}
	}

	terminating := isTerminatingObj(cm)
	rawManaged := isManagedCatalogObj(cm)
	managed := rawManaged && idMatches

	status := arkv1.ImageStatus_IMAGE_STATUS_READY
	progress := uint32(100)
	detail := "OCI registry reference ready"
	switch {
	case terminating:
		status = arkv1.ImageStatus_IMAGE_STATUS_DELETING
		progress = 0
		detail = "Deleting catalog image"
	case !rawManaged:
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		progress = 0
		detail = "Unmanaged OCI catalog object"
	case !idMatches:
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		progress = 0
		detail = "OCI catalog ID mismatch"
	case ociRef == "":
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		progress = 0
		detail = "Missing OCI registry reference"
	}

	observedSourceRef := ociRef
	if !managed {
		observedSourceRef = ""
	}

	img := &arkv1.CatalogImage{
		Id:            id,
		Name:          strings.TrimSpace(data["name"]),
		OsFamily:      strings.TrimSpace(data["os_family"]),
		Arch:          strings.TrimSpace(data["arch"]),
		Format:        arkv1.ImageFormat_IMAGE_FORMAT_OCI,
		SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI,
		SourceRef:     observedSourceRef,
		Status:        status,
		ProgressPct:   progress,
		StatusMessage: detail,
		MinDiskGib:    minDiskGiB,
	}
	if !cm.GetCreationTimestamp().Time.IsZero() {
		img.CreatedAt = timestamppb.New(cm.GetCreationTimestamp().Time)
	}
	obs.UpsertObservedImage(img, images.ObservedImageMeta{
		Managed:     managed,
		Verified:    managed && ociRef != "" && !terminating,
		Terminating: terminating,
	})
}

func (s *ClusterSyncer) onImageConfigMapUpsert(u *unstructured.Unstructured) {
	if u == nil || u.GetNamespace() != images.ImagesNamespace {
		return
	}
	if id, ok := ociImageIDFromConfigMapName(u.GetName()); ok {
		s.reconcileObservedOCIImage(id, u, false)
	}
}

func (s *ClusterSyncer) onImageConfigMapDelete(u *unstructured.Unstructured) {
	if u == nil || u.GetNamespace() != images.ImagesNamespace {
		return
	}
	if id, ok := ociImageIDFromConfigMapName(u.GetName()); ok {
		s.reconcileObservedOCIImage(id, nil, true)
	}
}

func (s *ClusterSyncer) onDataVolumeUpsert(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	if u.GetNamespace() == "ark-images" {
		s.reconcileObservedCatalogImage(u.GetName())
		return
	}
	s.recomputeLiveImageAndSecretRefs()
}

func (s *ClusterSyncer) onDataVolumeDelete(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	if u.GetNamespace() == "ark-images" {
		s.reconcileObservedCatalogImage(u.GetName())
		return
	}
	s.recomputeLiveImageAndSecretRefs()
}

func (s *ClusterSyncer) onDataSourceUpsert(u *unstructured.Unstructured) {
	if u == nil || u.GetNamespace() != "ark-images" {
		return
	}
	s.reconcileObservedCatalogImage(u.GetName())
}

func (s *ClusterSyncer) onDataSourceDelete(u *unstructured.Unstructured) {
	if u == nil || u.GetNamespace() != "ark-images" {
		return
	}
	s.reconcileObservedCatalogImage(u.GetName())
}

func isDataSourceReadyObj(ds *unstructured.Unstructured) bool {
	if ds == nil {
		return false
	}
	conds, ok, _ := unstructured.NestedSlice(ds.Object, "status", "conditions")
	if !ok {
		return false
	}
	for _, item := range conds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cType, _ := m["type"].(string)
		status, _ := m["status"].(string)
		if cType == "Ready" && strings.EqualFold(status, "True") {
			return true
		}
	}
	return false
}

func hasVerifiedAnnotation(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	anns := u.GetAnnotations()
	return anns != nil && strings.EqualFold(strings.TrimSpace(anns["ark.cloud/image-verified"]), "true")
}

func (s *ClusterSyncer) reconcileObservedCatalogImage(id string) {
	s.catalogImageMu.Lock()
	defer s.catalogImageMu.Unlock()
	obs := s.getImageObserver()
	if obs == nil || strings.TrimSpace(id) == "" {
		return
	}
	s.mu.Lock()
	dvStore, dsStore := s.dvStore, s.dsStore
	hook := s.afterCatalogImageReadHook
	s.mu.Unlock()

	key := "ark-images/" + id
	var dv, ds *unstructured.Unstructured
	if dvStore != nil {
		if obj, exists, err := dvStore.GetByKey(key); err == nil && exists {
			dv, _ = obj.(*unstructured.Unstructured)
		}
	}
	if dsStore != nil {
		if obj, exists, err := dsStore.GetByKey(key); err == nil && exists {
			ds, _ = obj.(*unstructured.Unstructured)
		}
	}
	if dv == nil && ds == nil {
		if s.observedCatalogIDs != nil {
			delete(s.observedCatalogIDs, id)
		}
		if hook != nil {
			hook()
		}
		if _, hasOCI := s.observedOCICatalogIDs[id]; !hasOCI {
			obs.RemoveObservedImage(id)
		}
		return
	}
	hasCatalogLabel := isCatalogLabeledObj(dv) || isCatalogLabeledObj(ds)
	_, wasObserved := s.observedCatalogIDs[id]
	if !hasCatalogLabel && !wasObserved {
		return
	}
	if s.observedCatalogIDs == nil {
		s.observedCatalogIDs = make(map[string]struct{})
	}
	s.observedCatalogIDs[id] = struct{}{}

	dvTerminating := isTerminatingObj(dv)
	dsTerminating := isTerminatingObj(ds)
	terminating := dvTerminating || dsTerminating
	dvPhase := ""
	if dv != nil {
		dvPhase, _, _ = unstructured.NestedString(dv.Object, "status", "phase")
	}
	dsReady := isDataSourceReadyObj(ds)
	dvVerified := hasVerifiedAnnotation(dv)
	dsVerified := hasVerifiedAnnotation(ds)
	aborted := hasAbortedAnnotation(dv) || hasAbortedAnnotation(ds)
	managed := false
	switch {
	case dv != nil && ds != nil:
		managed = isManagedCatalogObj(dv) && isManagedCatalogObj(ds)
	case dv != nil:
		managed = isManagedCatalogObj(dv)
	case ds != nil:
		managed = isManagedCatalogObj(ds)
	}

	status := arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
	detail := dvPhase
	switch {
	case terminating:
		status = arkv1.ImageStatus_IMAGE_STATUS_DELETING
		detail = "Deleting catalog image"
	case !managed:
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		detail = "Unmanaged catalog object"
	case dv != nil && strings.EqualFold(dvPhase, "Failed"):
		status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
		detail = "DataVolume import failed"
	case dv != nil && strings.EqualFold(dvPhase, "Succeeded") && dsReady && dsVerified:
		status = arkv1.ImageStatus_IMAGE_STATUS_READY
		detail = "Ready"
	case dsVerified:
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		if dv == nil {
			detail = "Verified image awaiting DataVolume"
		} else {
			detail = "Verified image awaiting DataSource readiness"
		}
	case dv != nil && strings.EqualFold(dvPhase, "Succeeded"):
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		detail = "Awaiting verification and DataSource readiness"
	case dsReady:
		status = arkv1.ImageStatus_IMAGE_STATUS_IMPORTING
		detail = "Awaiting DataVolume verification"
	case strings.EqualFold(dvPhase, "UploadReady"):
		detail = "Awaiting upload stream"
	}

	metaSrc := ds
	if dv != nil {
		metaSrc = dv
	}
	img := catalogImageFromAnnotations(metaSrc, status, detail)
	if img == nil {
		if hook != nil {
			hook()
		}
		return
	}
	if ds != nil {
		dsImg := catalogImageFromAnnotations(ds, status, detail)
		if dsImg != nil {
			if img.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED {
				img.SourceType = dsImg.SourceType
			}
			if img.Sha256Checksum == "" {
				img.Sha256Checksum = dsImg.Sha256Checksum
			}
			if img.SizeBytes == 0 {
				img.SizeBytes = dsImg.SizeBytes
			}
			if img.VirtualDiskGib == 0 {
				img.VirtualDiskGib = dsImg.VirtualDiskGib
			}
		}
	}
	if dv != nil {
		if storageRaw, ok, _ := unstructured.NestedString(dv.Object, "spec", "storage", "resources", "requests", "storage"); ok {
			if gib := parseStorageGiB(storageRaw); gib > 0 && img.MinDiskGib == 0 {
				img.MinDiskGib = gib
			}
		}
		if sc, ok, _ := unstructured.NestedString(dv.Object, "spec", "storage", "storageClassName"); ok && img.StoragePool == "" {
			img.StoragePool = sc
		}
	}
	knownManagedSource := img.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD ||
		img.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL
	unverifiedOrphan := managed && knownManagedSource && !terminating && !dsVerified && dv != nil &&
		!(ds == nil && dvVerified) &&
		(isInterruptedUploadPhase(dvPhase) || (strings.EqualFold(dvPhase, "Succeeded") && ds != nil))
	confirmedFailed := managed && knownManagedSource && !terminating && !dsVerified && dv != nil &&
		strings.EqualFold(dvPhase, "Failed")
	obsMeta := images.ObservedImageMeta{
		Managed:          managed,
		Verified:         managed && dsVerified,
		Terminating:      terminating,
		ConfirmedAborted: managed && knownManagedSource && aborted && !dsVerified,
		ConfirmedFailed:  confirmedFailed,
		UnverifiedOrphan: unverifiedOrphan,
	}
	if hook != nil {
		hook()
	}
	obs.UpsertObservedImage(img, obsMeta)
}

func catalogImageFromAnnotations(u *unstructured.Unstructured, status arkv1.ImageStatus, detail string) *arkv1.CatalogImage {
	if u == nil || strings.TrimSpace(u.GetName()) == "" {
		return nil
	}
	anns := u.GetAnnotations()
	if anns == nil {
		anns = map[string]string{}
	}
	var fmtEnum arkv1.ImageFormat
	if rawFmt := strings.TrimSpace(anns["ark.cloud/image-format"]); rawFmt != "" {
		if v, ok := arkv1.ImageFormat_value[rawFmt]; ok {
			fmtEnum = arkv1.ImageFormat(v)
		}
	}
	var srcEnum arkv1.ImageSourceType
	if rawSrc := strings.TrimSpace(anns["ark.cloud/image-source"]); rawSrc != "" {
		if v, ok := arkv1.ImageSourceType_value[rawSrc]; ok {
			srcEnum = arkv1.ImageSourceType(v)
		}
	}
	var sizeBytes uint64
	if rawSize := strings.TrimSpace(anns["ark.cloud/image-size-bytes"]); rawSize != "" {
		if parsed, err := strconv.ParseUint(rawSize, 10, 64); err == nil {
			sizeBytes = parsed
		}
	}
	var virtGiB uint64
	if rawVirt := strings.TrimSpace(anns["ark.cloud/image-virtual-gib"]); rawVirt != "" {
		if parsed, err := strconv.ParseUint(rawVirt, 10, 64); err == nil {
			virtGiB = parsed
		}
	}
	var progressPct uint32
	if status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		progressPct = 100
	}
	img := &arkv1.CatalogImage{
		Id:             u.GetName(),
		Name:           strings.TrimSpace(anns["ark.cloud/image-name"]),
		OsFamily:       strings.TrimSpace(anns["ark.cloud/image-os"]),
		Arch:           strings.TrimSpace(anns["ark.cloud/image-arch"]),
		Format:         fmtEnum,
		SourceType:     srcEnum,
		StoragePool:    strings.TrimSpace(anns["ark.cloud/storage-pool"]),
		SizeBytes:      sizeBytes,
		VirtualDiskGib: virtGiB,
		Sha256Checksum: strings.TrimSpace(anns["ark.cloud/image-sha256"]),
		Status:         status,
		ProgressPct:    progressPct,
		StatusMessage:  detail,
	}
	if img.Name == "" {
		img.Name = u.GetName()
	}
	if !u.GetCreationTimestamp().Time.IsZero() {
		img.CreatedAt = timestamppb.New(u.GetCreationTimestamp().Time)
	}
	return img
}

func (s *ClusterSyncer) ReconcileObservedCatalogImages() {
	s.mu.Lock()
	dvStore, dsStore, cmStore := s.dvStore, s.dsStore, s.imageCMStore
	s.mu.Unlock()

	seen := make(map[string]struct{})
	collect := func(st k8scache.Store) {
		if st == nil {
			return
		}
		for _, obj := range st.List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok || u == nil || u.GetNamespace() != "ark-images" {
				continue
			}
			if u.GetLabels()["ark.cloud/catalog-image"] != "true" {
				continue
			}
			if id := strings.TrimSpace(u.GetName()); id != "" {
				seen[id] = struct{}{}
			}
		}
	}
	collect(dvStore)
	collect(dsStore)
	s.catalogImageMu.Lock()
	for id := range s.observedCatalogIDs {
		seen[id] = struct{}{}
	}
	s.catalogImageMu.Unlock()

	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s.reconcileObservedCatalogImage(id)
	}
	ociSeen := make(map[string]struct{})
	if cmStore != nil {
		for _, obj := range cmStore.List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok || u == nil || u.GetNamespace() != images.ImagesNamespace {
				continue
			}
			if !isCatalogLabeledObj(u) {
				continue
			}
			if id, ok := ociImageIDFromConfigMapName(u.GetName()); ok {
				ociSeen[id] = struct{}{}
			}
		}
	}
	s.catalogImageMu.Lock()
	for id := range s.observedOCICatalogIDs {
		ociSeen[id] = struct{}{}
	}
	s.catalogImageMu.Unlock()
	ociIDs := make([]string, 0, len(ociSeen))
	for id := range ociSeen {
		ociIDs = append(ociIDs, id)
	}
	sort.Strings(ociIDs)
	for _, id := range ociIDs {
		s.reconcileObservedOCIImage(id, nil, false)
	}
	s.recomputeLiveImageAndSecretRefs()
}

func (s *ClusterSyncer) recomputeLiveImageAndSecretRefs() {
	s.liveRefMu.Lock()
	defer s.liveRefMu.Unlock()
	obs := s.getImageObserver()
	if obs == nil {
		return
	}
	s.mu.Lock()
	vmStore, vmiStore, dvStore := s.vmStore, s.vmiStore, s.dvStore
	hook := s.afterLiveRefListHook
	s.mu.Unlock()

	liveImageRefs := make(map[string]map[string]struct{})
	liveSecretRefs := make(map[string]map[string]struct{})

	addImageRef := func(imageID, ownerKey string) {
		if imageID == "" || ownerKey == "" {
			return
		}
		if liveImageRefs[imageID] == nil {
			liveImageRefs[imageID] = make(map[string]struct{})
		}
		liveImageRefs[imageID][ownerKey] = struct{}{}
	}
	addSecretRef := func(tenant, secretName string) {
		if tenant == "" || secretName == "" {
			return
		}
		if liveSecretRefs[tenant] == nil {
			liveSecretRefs[tenant] = make(map[string]struct{})
		}
		liveSecretRefs[tenant][secretName] = struct{}{}
	}

	if vmStore != nil {
		for _, obj := range vmStore.List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok || u == nil {
				continue
			}
			tenant := resourceTenant(u)
			ownerKey := tenant + "/" + u.GetName()
			for _, id := range extractVMDataSourceImageIDs(u) {
				addImageRef(id, ownerKey)
			}
			if sec := extractVMCloudInitSecretName(u); sec != "" {
				addSecretRef(strings.TrimSpace(u.GetNamespace()), sec)
			}
		}
	}
	if vmiStore != nil {
		for _, obj := range vmiStore.List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok || u == nil {
				continue
			}
			tenant := resourceTenant(u)
			vmName := vmiOwnerVMName(u)
			ownerKey := tenant + "/" + vmName
			if id := annString(u, "ark.cloud/image-id"); id != "" {
				addImageRef(id, ownerKey)
			}
			if sec := extractVMIOrDiskSecretName(u, "spec", "volumes"); sec != "" {
				addSecretRef(strings.TrimSpace(u.GetNamespace()), sec)
			}
		}
	}
	if dvStore != nil {
		for _, obj := range dvStore.List() {
			u, ok := obj.(*unstructured.Unstructured)
			if !ok || u == nil || u.GetNamespace() == "ark-images" {
				continue
			}
			tenant := resourceTenant(u)
			ownerKey := tenant + "/dv-" + u.GetName()
			kind, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "kind")
			srcNS, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "namespace")
			srcName, _, _ := unstructured.NestedString(u.Object, "spec", "sourceRef", "name")
			if kind == "DataSource" && srcNS == "ark-images" && strings.TrimSpace(srcName) != "" {
				addImageRef(strings.TrimSpace(srcName), ownerKey)
			}
		}
	}

	if hook != nil {
		hook()
	}
	obs.SyncLiveReferences(liveImageRefs)
	obs.SyncLiveSecretRefs(liveSecretRefs)
}

func extractVMCloudInitSecretName(u *unstructured.Unstructured) string {
	return extractVMIOrDiskSecretName(u, "spec", "template", "spec", "volumes")
}

func extractVMIOrDiskSecretName(u *unstructured.Unstructured, volPath ...string) string {
	if u == nil {
		return ""
	}
	vols, ok, _ := unstructured.NestedSlice(u.Object, volPath...)
	if !ok {
		return ""
	}
	for _, item := range vols {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		secName, _, _ := unstructured.NestedString(m, "cloudInitNoCloud", "secretRef", "name")
		if strings.TrimSpace(secName) != "" {
			return strings.TrimSpace(secName)
		}
	}
	return ""
}

func extractVMDataSourceImageIDs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	add(annString(u, "ark.cloud/image-id"))
	if dvTemplates, ok, _ := unstructured.NestedSlice(u.Object, "spec", "dataVolumeTemplates"); ok {
		for _, item := range dvTemplates {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			kind, _, _ := unstructured.NestedString(m, "spec", "sourceRef", "kind")
			ns, _, _ := unstructured.NestedString(m, "spec", "sourceRef", "namespace")
			name, _, _ := unstructured.NestedString(m, "spec", "sourceRef", "name")
			if kind == "DataSource" && ns == "ark-images" {
				add(name)
			}
		}
	}
	return out
}
