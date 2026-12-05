package k8s

import (
	"context"
	"fmt"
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

var (
	gvrVM                = schema.GroupVersionResource{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachines"}
	gvrPod               = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	gvrVpc               = schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "vpcs"}
	gvrSubnet            = schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "subnets"}
	gvrPVC               = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}
	gvrNode              = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}
	gvrStorageClass      = schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}
	gvrFluxKustomization = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
)

type ClusterSyncer struct {
	client        dynamic.Interface
	disc          discovery.DiscoveryInterface
	namespace     string
	factory       dynamicinformer.DynamicSharedInformerFactory
	store         *cache.Store
	synced        []k8scache.InformerSynced
	mu            sync.Mutex
	extraFactory  dynamicinformer.DynamicSharedInformerFactory
	pendingCRDs   []string
	batchObserver watchdog.RuntimeEventObserver
}

func (s *ClusterSyncer) SetBatchObserver(obs watchdog.RuntimeEventObserver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchObserver = obs
}

func (s *ClusterSyncer) getBatchObserver() watchdog.RuntimeEventObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.batchObserver
}

func NewClusterSyncer(client dynamic.Interface, store *cache.Store, namespace string) *ClusterSyncer {
	s := &ClusterSyncer{
		client:    client,
		namespace: namespace,
		store:     store,
	}
	if client == nil {
		return s
	}
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, namespace, nil)
	s.factory = factory
	s.registerCore(factory)
	s.register(factory, gvrVM, s.onVMUpsert, s.onVMDelete)
	s.register(factory, gvrVpc, s.onVpcUpsert, s.onVpcDelete)
	s.register(factory, gvrSubnet, s.onSubnetUpsert, s.onSubnetDelete)
	s.register(factory, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
	return s
}

func NewClusterSyncerWithDiscovery(
	client dynamic.Interface,
	disc discovery.DiscoveryInterface,
	store *cache.Store,
	namespace string,
) *ClusterSyncer {
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, namespace, nil)
	s := &ClusterSyncer{
		client:    client,
		disc:      disc,
		namespace: namespace,
		factory:   factory,
		store:     store,
	}

	s.registerCore(factory)
	if hasGroupVersion(disc, "kubevirt.io/v1") {
		s.register(factory, gvrVM, s.onVMUpsert, s.onVMDelete)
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
		s.register(factory, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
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

func (s *ClusterSyncer) register(
	factory dynamicinformer.DynamicSharedInformerFactory,
	gvr schema.GroupVersionResource,
	upsert func(*unstructured.Unstructured),
	del func(*unstructured.Unstructured),
) {
	inf := factory.ForResource(gvr).Informer()
	_, _ = inf.AddEventHandler(k8scache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if u := toUnstructured(obj); u != nil {
				upsert(u)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if u := toUnstructured(newObj); u != nil {
				upsert(u)
			}
		},
		DeleteFunc: func(obj any) {
			if u := toUnstructured(obj); u != nil {
				del(u)
			}
		},
	})
	s.mu.Lock()
	s.synced = append(s.synced, inf.HasSynced)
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
	if !k8scache.WaitForCacheSync(syncCtx.Done(), s.synced...) {
		if syncCtx.Err() != nil {
			return syncCtx.Err()
		}
		return fmt.Errorf("failed to sync cluster informers")
	}
	if len(s.pendingCRDs) > 0 && s.disc != nil {
		go s.watchPendingCRDs(runCtx)
	}
	return nil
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
				f := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, s.namespace, nil)
				switch gv {
				case "kubevirt.io/v1":
					s.register(f, gvrVM, s.onVMUpsert, s.onVMDelete)
				case "kubeovn.io/v1":
					s.register(f, gvrVpc, s.onVpcUpsert, s.onVpcDelete)
					s.register(f, gvrSubnet, s.onSubnetUpsert, s.onSubnetDelete)
				case "kustomize.toolkit.fluxcd.io/v1":
					s.register(f, gvrFluxKustomization, s.onFluxKustomizationUpsert, s.onFluxKustomizationDelete)
				}
				s.mu.Lock()
				s.extraFactory = f
				s.mu.Unlock()
				f.Start(ctx.Done())
			}
			pending = remaining
		}
	}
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
			Nics:      extractNics(u),
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: extractRelations(u, nodeName),
	}
	preserveWorkloadFields(s.store, w)
	s.store.UpsertWorkload(w)
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         u.GetName(),
			OwnerID:      id,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       status,
			StatusDetail: detail,
			LiveIPs:      extractObservedLiveIPs(u),
		})
	}
}

func (s *ClusterSyncer) onPodUpsert(u *unstructured.Unstructured) {
	if isVirtLauncherPod(u) {
		return
	}
	id := resourceID(u)
	tenant := resourceTenant(u)
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	status, detail := mapPodStatus(phase)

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
			Nics:      extractNics(u),
		},
		CreatedAt: timestamppb.New(u.GetCreationTimestamp().Time),
		Relations: extractRelations(u, nodeName),
	}
	preserveWorkloadFields(s.store, w)
	s.store.UpsertWorkload(w)
	if obs := s.getBatchObserver(); obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         u.GetName(),
			OwnerID:      id,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_POD,
			Status:       status,
			StatusDetail: detail,
			LiveIPs:      extractObservedLiveIPs(u),
		})
	}
}

func preserveWorkloadFields(store *cache.Store, w *arkv1.Workload) {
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
	if w.Relations != nil && prev.Relations != nil {
		if w.Relations.VpcId == "" {
			w.Relations.VpcId = prev.Relations.VpcId
		}
		if w.Relations.SubnetId == "" {
			w.Relations.SubnetId = prev.Relations.SubnetId
		}
		if w.Relations.NodeId == "" {
			w.Relations.NodeId = prev.Relations.NodeId
		}
	}
	if w.Spec != nil && prev.Spec != nil {
		if w.Spec.GpuProfile == "" {
			w.Spec.GpuProfile = prev.Spec.GpuProfile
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

func (s *ClusterSyncer) onVMDelete(u *unstructured.Unstructured) {
	s.onWorkloadDeleteKind(u, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE)
}

func (s *ClusterSyncer) onPodDelete(u *unstructured.Unstructured) {
	if isVirtLauncherPod(u) {
		return
	}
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
	applied, _, _ := unstructured.NestedString(u.Object, "status", "lastAppliedRevision")
	attempted, _, _ := unstructured.NestedString(u.Object, "status", "lastAttemptedRevision")
	out := watchdog.FluxReconcileObservation{
		Name:              u.GetName(),
		Namespace:         u.GetNamespace(),
		AppliedRevision:   applied,
		AttemptedRevision: attempted,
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

func extractObservedLiveIPs(u *unstructured.Unstructured) []string {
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

func extractNics(u *unstructured.Unstructured) []*arkv1.NetworkAttachment {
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
	if len(nics) == 0 {
		if anns := u.GetAnnotations(); anns != nil && anns["ovn.kubernetes.io/ip_address"] != "" {
			nics = append(nics, &arkv1.NetworkAttachment{
				NicName:    "eth0",
				SubnetId:   anns["ovn.kubernetes.io/logical_switch"],
				IpAddress:  strings.Split(anns["ovn.kubernetes.io/ip_address"], "/")[0],
				MacAddress: anns["ovn.kubernetes.io/mac_address"],
			})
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
