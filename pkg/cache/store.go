package cache

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const DefaultTenant = "prod-core"

type NamespaceInfo struct {
	Name        string
	Labels      map[string]string
	Annotations map[string]string
}

type Store struct {
	mu                 sync.RWMutex
	singleNodeCluster  bool
	workloads          map[string]*arkv1.Workload
	workloadMilliCPU   map[string]int64
	workloadRuntimeIPs map[string]map[string]string
	deletingWorkloads  map[string]time.Time
	vpcs               map[string]*arkv1.Vpc
	arkManagedVpcs     map[string]bool
	subnets            map[string]*arkv1.Subnet
	arkManagedSubnets  map[string]bool
	subnetGen          map[string]uint64
	subnetUpdateSeq    map[string]uint64
	nextSubnetGen      uint64
	volumes            map[string]*arkv1.Volume
	snapshots          map[string]*arkv1.VolumeSnapshot
	pools              map[string]*arkv1.StoragePool
	nodes              map[string]*arkv1.Node
	nodeMilliCPU       map[string]int64
	nodeInternalIPs    map[string][]string
	nodeRoleSeq        map[string]uint64
	nodeRoleCommitted  map[string][]arkv1.NodeRole
	namespaces         map[string]NamespaceInfo
	plugins            map[string]*arkv1.PluginManifest
	activities         []*arkv1.ActivityEvent

	ipMu                 sync.Mutex
	ipLocks              map[string]string
	ipPendingTokens      map[string]uint64
	ipHandoffHoldCount   map[string]int
	ipDeferredReleases   map[string]string
	ipProtectEpoch       uint64
	nextIPToken          uint64
	activeBatchIPChecker func(ip string) bool

	broker *Broker
}

type topologySub struct {
	tenantID string
	vpcID    string
	ch       chan *arkv1.WatchTopologyResponse
}

type Broker struct {
	mu           sync.Mutex
	workloadSubs map[uint64]chan *arkv1.WatchWorkloadsResponse
	topologySubs map[uint64]topologySub
	storageSubs  map[uint64]chan *arkv1.WatchStorageResponse
	activitySubs map[uint64]chan *arkv1.WatchActivitiesResponse
	pluginSubs   map[uint64]chan *arkv1.WatchPluginsResponse
	upgradeSubs  map[uint64]chan *arkv1.WatchNodeUpgradeResponse
	nextID       uint64
}

func newBroker() *Broker {
	return &Broker{
		workloadSubs: make(map[uint64]chan *arkv1.WatchWorkloadsResponse),
		topologySubs: make(map[uint64]topologySub),
		storageSubs:  make(map[uint64]chan *arkv1.WatchStorageResponse),
		activitySubs: make(map[uint64]chan *arkv1.WatchActivitiesResponse),
		pluginSubs:   make(map[uint64]chan *arkv1.WatchPluginsResponse),
		upgradeSubs:  make(map[uint64]chan *arkv1.WatchNodeUpgradeResponse),
	}
}

func NewStore(singleNode bool) *Store {
	return &Store{
		singleNodeCluster:  singleNode,
		workloads:          make(map[string]*arkv1.Workload),
		workloadMilliCPU:   make(map[string]int64),
		workloadRuntimeIPs: make(map[string]map[string]string),
		deletingWorkloads:  make(map[string]time.Time),
		vpcs:               make(map[string]*arkv1.Vpc),
		arkManagedVpcs:     make(map[string]bool),
		subnets:            make(map[string]*arkv1.Subnet),
		arkManagedSubnets:  make(map[string]bool),
		subnetGen:          make(map[string]uint64),
		subnetUpdateSeq:    make(map[string]uint64),
		volumes:            make(map[string]*arkv1.Volume),
		snapshots:          make(map[string]*arkv1.VolumeSnapshot),
		pools:              make(map[string]*arkv1.StoragePool),
		nodes:              make(map[string]*arkv1.Node),
		nodeMilliCPU:       make(map[string]int64),
		nodeInternalIPs:    make(map[string][]string),
		nodeRoleSeq:        make(map[string]uint64),
		nodeRoleCommitted:  make(map[string][]arkv1.NodeRole),
		namespaces:         make(map[string]NamespaceInfo),
		plugins:            make(map[string]*arkv1.PluginManifest),
		ipLocks:            make(map[string]string),
		ipPendingTokens:    make(map[string]uint64),
		ipHandoffHoldCount: make(map[string]int),
		ipDeferredReleases: make(map[string]string),
		broker:             newBroker(),
	}
}

func (s *Store) SingleNodeCluster() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.singleNodeCluster
}

func (s *Store) SetSingleNodeCluster(single bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.singleNodeCluster = single
}

func (s *Store) ReserveIP(ip, owner string) error {
	if strings.TrimSpace(ip) == "" {
		return nil
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if s.ipPendingTokens[ip] != 0 {
		return fmt.Errorf("ip %s already reserved by in-flight batch", ip)
	}
	if existing, ok := s.ipLocks[ip]; ok && existing != owner {
		return fmt.Errorf("ip %s already allocated to %s", ip, existing)
	}
	s.ipLocks[ip] = owner
	if s.ipDeferredReleases != nil {
		delete(s.ipDeferredReleases, ip)
	}
	return nil
}

func (s *Store) SetActiveBatchIPChecker(fn func(ip string) bool) {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	s.activeBatchIPChecker = fn
}

func (s *Store) hasActiveBatchIPChecker() bool {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	return s.activeBatchIPChecker != nil
}

func (s *Store) isIPProtectedLocked(ip string) bool {
	return s.ipPendingTokens[ip] != 0 || s.ipHandoffHoldCount[ip] > 0
}

func (s *Store) deferIPReleaseLocked(ip, owner string) {
	curOwner, ok := s.ipLocks[ip]
	if !ok {
		return
	}
	if owner == "" || curOwner == owner {
		if s.ipDeferredReleases == nil {
			s.ipDeferredReleases = make(map[string]string)
		}
		s.ipDeferredReleases[ip] = curOwner
	}
}

func (s *Store) ReleaseIP(ip, owner string) {
	if strings.TrimSpace(ip) == "" {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if s.isIPProtectedLocked(ip) {
		s.deferIPReleaseLocked(ip, owner)
		return
	}
	if owner == "" || s.ipLocks[ip] == owner {
		delete(s.ipLocks, ip)
		if s.ipDeferredReleases != nil {
			delete(s.ipDeferredReleases, ip)
		}
	}
}

func (s *Store) FlushDeferredIPReleases(isProtected func(ip string) bool) {
	s.ipMu.Lock()
	if len(s.ipDeferredReleases) == 0 {
		s.ipMu.Unlock()
		return
	}
	epoch := s.ipProtectEpoch
	check := make(map[string]string, len(s.ipDeferredReleases))
	for ip, deferredOwner := range s.ipDeferredReleases {
		curOwner, ok := s.ipLocks[ip]
		if !ok || curOwner != deferredOwner {
			delete(s.ipDeferredReleases, ip)
			continue
		}
		if !s.isIPProtectedLocked(ip) {
			check[ip] = deferredOwner
		}
	}
	s.ipMu.Unlock()
	if len(check) == 0 {
		return
	}
	for {
		toDelete := make(map[string]string, len(check))
		for ip, deferredOwner := range check {
			if isProtected == nil || !isProtected(ip) {
				toDelete[ip] = deferredOwner
			}
		}
		if len(toDelete) == 0 {
			return
		}
		s.ipMu.Lock()
		if s.ipProtectEpoch == epoch {
			for ip, deferredOwner := range toDelete {
				if s.isIPProtectedLocked(ip) {
					continue
				}
				if s.ipDeferredReleases[ip] == deferredOwner && s.ipLocks[ip] == deferredOwner {
					delete(s.ipLocks, ip)
					delete(s.ipDeferredReleases, ip)
				}
			}
			s.ipMu.Unlock()
			return
		}
		epoch = s.ipProtectEpoch
		retry := make(map[string]string, len(toDelete))
		for ip, deferredOwner := range toDelete {
			if s.isIPProtectedLocked(ip) {
				continue
			}
			if s.ipDeferredReleases[ip] == deferredOwner && s.ipLocks[ip] == deferredOwner {
				retry[ip] = deferredOwner
			}
		}
		s.ipMu.Unlock()
		if len(retry) == 0 {
			return
		}
		check = retry
	}
}

func (s *Store) ReleaseObservedPriorIP(ownerID, ip string) {
	s.ReleaseIP(ip, ownerID)
}

func (s *Store) ReleaseObservedWorkloadIPs(ownerID, name string) {
	s.ReleaseUnprotectedWorkloadIPs(ownerID, name, nil)
}

func (s *Store) ReleaseUnprotectedWorkloadIPs(ownerID, name string, isProtected func(ip string) bool) {
	if ownerID == "" && name == "" {
		return
	}
	s.ipMu.Lock()
	var candidates []string
	for ip, lockedOwner := range s.ipLocks {
		if (ownerID != "" && lockedOwner == ownerID) || (name != "" && lockedOwner == name) {
			candidates = append(candidates, ip)
		}
	}
	if len(candidates) == 0 {
		s.ipMu.Unlock()
		return
	}
	epoch := s.ipProtectEpoch
	var check []string
	for _, ip := range candidates {
		if !s.isIPProtectedLocked(ip) {
			check = append(check, ip)
		}
	}
	s.ipMu.Unlock()
	if len(check) == 0 {
		return
	}
	for {
		var toDelete []string
		for _, ip := range check {
			if isProtected == nil || !isProtected(ip) {
				toDelete = append(toDelete, ip)
			}
		}
		if len(toDelete) == 0 {
			return
		}
		s.ipMu.Lock()
		if s.ipProtectEpoch == epoch {
			for _, ip := range toDelete {
				if s.isIPProtectedLocked(ip) {
					continue
				}
				if lockedOwner, ok := s.ipLocks[ip]; ok {
					if (ownerID != "" && lockedOwner == ownerID) || (name != "" && lockedOwner == name) {
						delete(s.ipLocks, ip)
					}
				}
			}
			s.ipMu.Unlock()
			return
		}
		epoch = s.ipProtectEpoch
		var retry []string
		for _, ip := range toDelete {
			if lockedOwner, ok := s.ipLocks[ip]; ok {
				if (ownerID != "" && lockedOwner == ownerID) || (name != "" && lockedOwner == name) {
					if !s.isIPProtectedLocked(ip) {
						retry = append(retry, ip)
					}
				}
			}
		}
		s.ipMu.Unlock()
		if len(retry) == 0 {
			return
		}
		check = retry
	}
}

func (s *Store) ReleaseIPsByOwner(owner string) {
	if owner == "" {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	for ip, lockedOwner := range s.ipLocks {
		if s.isIPProtectedLocked(ip) {
			if lockedOwner == owner {
				s.deferIPReleaseLocked(ip, owner)
			}
			continue
		}
		if lockedOwner == owner {
			delete(s.ipLocks, ip)
			if s.ipDeferredReleases != nil {
				delete(s.ipDeferredReleases, ip)
			}
		}
	}
}

func (s *Store) HasIP(ip string) (string, bool) {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	owner, ok := s.ipLocks[ip]
	return owner, ok
}

func (s *Store) ListIPs() map[string]string {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	out := make(map[string]string, len(s.ipLocks))
	for k, v := range s.ipLocks {
		out[k] = v
	}
	return out
}

func (s *Store) effectiveWorkloadLocked(w *arkv1.Workload) *arkv1.Workload {
	clone := proto.Clone(w).(*arkv1.Workload)
	if clone.Spec == nil || len(s.workloadRuntimeIPs) == 0 {
		return clone
	}
	liveIPs := s.workloadRuntimeIPs[clone.Id]
	if len(liveIPs) == 0 {
		return clone
	}
	for i, nic := range clone.Spec.Nics {
		if nic == nil || strings.TrimSpace(nic.IpAddress) != "" {
			continue
		}
		if ip := strings.TrimSpace(liveIPs[nic.NicName]); ip != "" {
			nic.IpAddress = ip
		} else if i == 0 {
			if ip := strings.TrimSpace(liveIPs["default"]); ip != "" {
				nic.IpAddress = ip
			}
		}
	}
	return clone
}

func (s *Store) ListWorkloads(tenant string, kind arkv1.WorkloadKind, query string) []*arkv1.Workload {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]*arkv1.Workload, 0, len(s.workloads))
	for _, w := range s.workloads {
		if tenant != "" && w.TenantId != tenant {
			continue
		}
		if kind != arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED && w.Kind != kind {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(w.Name), q) && !strings.Contains(strings.ToLower(w.Id), q) {
			continue
		}
		out = append(out, s.effectiveWorkloadLocked(w))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetWorkload(tenant, id string) (*arkv1.Workload, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, w := range s.workloads {
		if (tenant == "" || w.TenantId == tenant) && (w.Id == id || w.Name == id) {
			return s.effectiveWorkloadLocked(w), true
		}
	}
	return nil, false
}

func (s *Store) GetWorkloadRaw(tenant, id string) (*arkv1.Workload, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, w := range s.workloads {
		if (tenant == "" || w.TenantId == tenant) && (w.Id == id || w.Name == id) {
			return proto.Clone(w).(*arkv1.Workload), true
		}
	}
	return nil, false
}

func (s *Store) UpdateWorkloadRuntime(tenant, name, nodeName string, nicLiveIPs map[string]string, clearIPs bool) bool {
	s.mu.Lock()
	var target *arkv1.Workload
	for _, w := range s.workloads {
		if (tenant == "" || w.TenantId == tenant) && (w.Id == name || w.Name == name) {
			target = w
			break
		}
	}
	if target == nil {
		s.mu.Unlock()
		return false
	}
	changed := false
	if nodeName != "" && target.NodeName != nodeName {
		target.NodeName = nodeName
		changed = true
	}
	if nodeName != "" && target.Relations != nil && target.Relations.NodeId != nodeName {
		target.Relations.NodeId = nodeName
		changed = true
	}
	if s.workloadRuntimeIPs == nil {
		s.workloadRuntimeIPs = make(map[string]map[string]string)
	}
	if clearIPs {
		if _, exists := s.workloadRuntimeIPs[target.Id]; exists {
			delete(s.workloadRuntimeIPs, target.Id)
			changed = true
		}
	} else if len(nicLiveIPs) > 0 {
		copied := make(map[string]string, len(nicLiveIPs))
		for k, v := range nicLiveIPs {
			if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
				copied[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		if len(copied) > 0 {
			prev := s.workloadRuntimeIPs[target.Id]
			same := len(prev) == len(copied)
			if same {
				for k, v := range copied {
					if prev[k] != v {
						same = false
						break
					}
				}
			}
			if !same {
				s.workloadRuntimeIPs[target.Id] = copied
				changed = true
			}
		}
	}
	if !changed {
		s.mu.Unlock()
		return false
	}
	s.recomputeNodeCountsLocked()
	eff := s.effectiveWorkloadLocked(target)
	vpcID := ""
	if target.Relations != nil {
		vpcID = target.Relations.VpcId
	}
	tenantID := target.TenantId
	s.mu.Unlock()
	s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, eff, "")
	if vpcID != "" {
		s.PublishTopology(tenantID, vpcID)
	}
	return true
}

func (s *Store) SynthesizeWorkloadNICsIfUncommitted(tenant, name, nodeName string, vmiIPs []string) bool {
	if len(vmiIPs) == 0 {
		return false
	}
	s.mu.Lock()
	var target *arkv1.Workload
	for _, w := range s.workloads {
		if (tenant == "" || w.TenantId == tenant) && (w.Id == name || w.Name == name) {
			target = w
			break
		}
	}
	if target == nil {
		s.mu.Unlock()
		return false
	}
	if target.Revision != nil && strings.TrimSpace(target.Revision.Id) != "" {
		s.mu.Unlock()
		return false
	}
	if target.Spec != nil && len(target.Spec.Nics) > 0 {
		s.mu.Unlock()
		return false
	}
	if target.Spec == nil {
		target.Spec = &arkv1.WorkloadSpec{}
	}
	for idx, ip := range vmiIPs {
		target.Spec.Nics = append(target.Spec.Nics, &arkv1.NetworkAttachment{
			NicName:   fmt.Sprintf("eth%d", idx),
			IpAddress: ip,
		})
	}
	if nodeName != "" {
		target.NodeName = nodeName
		if target.Relations != nil {
			target.Relations.NodeId = nodeName
		}
	}
	s.recomputeSubnetCountsLocked()
	s.recomputeNodeCountsLocked()
	eff := s.effectiveWorkloadLocked(target)
	vpcID := ""
	if target.Relations != nil {
		vpcID = target.Relations.VpcId
	}
	tenantID := target.TenantId
	s.mu.Unlock()
	s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, eff, "")
	if vpcID != "" {
		s.PublishTopology(tenantID, vpcID)
	}
	return true
}

func workloadDeleteKey(tenant, name string) string {
	t := strings.ToLower(strings.TrimSpace(tenant))
	if t == "" {
		t = DefaultTenant
	}
	return t + "/" + strings.ToLower(strings.TrimSpace(name))
}

func (s *Store) isWorkloadDeletingLocked(tenant, name string, createdAt time.Time) bool {
	if strings.TrimSpace(name) == "" || len(s.deletingWorkloads) == 0 {
		return false
	}
	key := workloadDeleteKey(tenant, name)
	deletedAt, exists := s.deletingWorkloads[key]
	if !exists {
		return false
	}
	if !createdAt.IsZero() && createdAt.After(deletedAt) {
		delete(s.deletingWorkloads, key)
		return false
	}
	return true
}

func (s *Store) IsWorkloadDeleting(tenant, name string, createdAt time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isWorkloadDeletingLocked(tenant, name, createdAt)
}

func (s *Store) ClearWorkloadDeleting(tenant, name string) {
	if strings.TrimSpace(name) == "" {
		return
	}
	s.mu.Lock()
	delete(s.deletingWorkloads, workloadDeleteKey(tenant, name))
	s.mu.Unlock()
}

func (s *Store) MarkWorkloadDeleting(tenant, name, id string) bool {
	now := time.Now().UTC()
	var removed *arkv1.Workload
	ok := false
	s.mu.Lock()
	if s.deletingWorkloads == nil {
		s.deletingWorkloads = make(map[string]time.Time)
	}
	if strings.TrimSpace(name) != "" {
		s.deletingWorkloads[workloadDeleteKey(tenant, name)] = now
	}
	if strings.TrimSpace(id) != "" && id != name {
		s.deletingWorkloads[workloadDeleteKey(tenant, id)] = now
	}
	if strings.TrimSpace(id) != "" {
		if w, exists := s.workloads[id]; exists {
			removed = w
			ok = true
			delete(s.workloads, id)
			delete(s.workloadMilliCPU, id)
			delete(s.workloadRuntimeIPs, id)
			s.recomputeSubnetCountsLocked()
			s.recomputeNodeCountsLocked()
		}
	}
	s.mu.Unlock()
	if ok {
		s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, removed.Id)
		if removed.Relations != nil {
			s.PublishTopology(removed.TenantId, removed.Relations.VpcId)
		}
	}
	return ok
}

func (s *Store) UpsertWorkload(w *arkv1.Workload) {
	s.UpsertWorkloadWithMilliCPU(w, 0)
}

func (s *Store) UpsertWorkloadWithMilliCPU(w *arkv1.Workload, milliCPU int64) {
	s.upsertWorkloadInternal(w, milliCPU, time.Time{}, true)
}

func (s *Store) UpsertWorkloadFromInformer(w *arkv1.Workload, milliCPU int64, createdAt time.Time) bool {
	return s.upsertWorkloadInternal(w, milliCPU, createdAt, false)
}

func (s *Store) upsertWorkloadInternal(w *arkv1.Workload, milliCPU int64, createdAt time.Time, clearDeleting bool) bool {
	if w == nil {
		return false
	}
	clone := proto.Clone(w).(*arkv1.Workload)
	var prevVpcID string
	s.mu.Lock()
	if clearDeleting {
		delete(s.deletingWorkloads, workloadDeleteKey(clone.TenantId, clone.Name))
		if clone.Id != "" && clone.Id != clone.Name {
			delete(s.deletingWorkloads, workloadDeleteKey(clone.TenantId, clone.Id))
		}
	} else if s.isWorkloadDeletingLocked(clone.TenantId, clone.Name, createdAt) ||
		(clone.Id != "" && s.isWorkloadDeletingLocked(clone.TenantId, clone.Id, createdAt)) {
		s.mu.Unlock()
		return false
	}
	if prev, ok := s.workloads[clone.Id]; ok && prev != nil && prev.Relations != nil {
		prevVpcID = prev.Relations.VpcId
	}
	s.workloads[clone.Id] = clone
	if milliCPU > 0 {
		if s.workloadMilliCPU == nil {
			s.workloadMilliCPU = make(map[string]int64)
		}
		s.workloadMilliCPU[clone.Id] = milliCPU
	} else {
		delete(s.workloadMilliCPU, clone.Id)
	}
	s.recomputeSubnetCountsLocked()
	s.recomputeNodeCountsLocked()
	eff := s.effectiveWorkloadLocked(clone)
	s.mu.Unlock()
	s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, eff, "")
	var curVpcID string
	if clone.Relations != nil {
		curVpcID = clone.Relations.VpcId
		s.PublishTopology(clone.TenantId, curVpcID)
	}
	if prevVpcID != "" && prevVpcID != curVpcID {
		s.PublishTopology(clone.TenantId, prevVpcID)
	}
	return true
}

func (s *Store) WorkloadCPUMilli(w *arkv1.Workload) int64 {
	if w == nil {
		return 0
	}
	s.mu.RLock()
	m, ok := s.workloadMilliCPU[w.Id]
	s.mu.RUnlock()
	if ok && m > 0 {
		return m
	}
	if w.Spec != nil {
		return int64(w.Spec.Vcpu) * 1000
	}
	return 0
}

func (s *Store) DeleteWorkload(id string) bool {
	s.mu.Lock()
	w, ok := s.workloads[id]
	if ok {
		delete(s.workloads, id)
		delete(s.workloadMilliCPU, id)
		delete(s.workloadRuntimeIPs, id)
		s.recomputeSubnetCountsLocked()
		s.recomputeNodeCountsLocked()
	}
	s.mu.Unlock()
	if ok {
		s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, w.Id)
		if w.Relations != nil {
			s.PublishTopology(w.TenantId, w.Relations.VpcId)
		}
	}
	return ok
}

func (s *Store) ListVpcs(tenant string) []*arkv1.Vpc {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.Vpc, 0, len(s.vpcs))
	for _, v := range s.vpcs {
		if tenant != "" && v.TenantId != tenant {
			continue
		}
		out = append(out, proto.Clone(v).(*arkv1.Vpc))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetVpc(tenant, id string) (*arkv1.Vpc, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.vpcs {
		if (tenant == "" || v.TenantId == tenant) && (v.Id == id || v.Name == id) {
			return proto.Clone(v).(*arkv1.Vpc), true
		}
	}
	return nil, false
}

func (s *Store) UpsertVpc(v *arkv1.Vpc) {
	s.UpsertVpcWithManaged(v, false)
}

func (s *Store) UpsertVpcWithManaged(v *arkv1.Vpc, arkManaged bool) {
	clone := proto.Clone(v).(*arkv1.Vpc)
	s.mu.Lock()
	s.vpcs[clone.Id] = clone
	if s.arkManagedVpcs == nil {
		s.arkManagedVpcs = make(map[string]bool)
	}
	s.arkManagedVpcs[clone.Id] = arkManaged
	s.mu.Unlock()
	s.PublishTopology(clone.TenantId, clone.Id)
}

func (s *Store) IsArkManagedVpc(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.arkManagedVpcs[id]
}

func (s *Store) DeleteVpc(id string) bool {
	s.mu.Lock()
	v, ok := s.vpcs[id]
	if ok {
		delete(s.vpcs, id)
		delete(s.arkManagedVpcs, id)
	}
	s.mu.Unlock()
	if ok {
		s.PublishTopology(v.TenantId, v.Id)
	}
	return ok
}

type SubnetSnapshot struct {
	Subnet *arkv1.Subnet
	Gen    uint64
}

func (s *Store) ListSubnetsWithGen() []SubnetSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SubnetSnapshot, 0, len(s.subnets))
	for _, sub := range s.subnets {
		out = append(out, SubnetSnapshot{
			Subnet: proto.Clone(sub).(*arkv1.Subnet),
			Gen:    s.subnetGen[sub.Id],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subnet.Name < out[j].Subnet.Name })
	return out
}

func (s *Store) ListSubnets(tenant, vpcID string) []*arkv1.Subnet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.Subnet, 0, len(s.subnets))
	for _, sub := range s.subnets {
		if tenant != "" && sub.TenantId != tenant {
			continue
		}
		if vpcID != "" && sub.VpcId != vpcID {
			continue
		}
		out = append(out, proto.Clone(sub).(*arkv1.Subnet))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetSubnet(tenant, id string) (*arkv1.Subnet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sub := range s.subnets {
		if (tenant == "" || sub.TenantId == tenant) && (sub.Id == id || sub.Name == id) {
			return proto.Clone(sub).(*arkv1.Subnet), true
		}
	}
	return nil, false
}

func (s *Store) UpsertSubnet(sub *arkv1.Subnet) {
	s.UpsertSubnetWithManaged(sub, false)
}

func (s *Store) UpsertSubnetWithManaged(sub *arkv1.Subnet, arkManaged bool) {
	s.upsertSubnetInternal(sub, arkManaged, 0, false)
}

func (s *Store) UpsertSubnetWithSeq(sub *arkv1.Subnet, arkManaged bool, updateSeq uint64) {
	s.upsertSubnetInternal(sub, arkManaged, updateSeq, true)
}

func (s *Store) UpsertSubnetFromInformer(sub *arkv1.Subnet, arkManaged bool, updateSeq uint64) {
	s.upsertSubnetInternal(sub, arkManaged, updateSeq, false)
}

func (s *Store) upsertSubnetInternal(sub *arkv1.Subnet, arkManaged bool, updateSeq uint64, authoritative bool) {
	clone := proto.Clone(sub).(*arkv1.Subnet)
	s.mu.Lock()
	if s.subnetUpdateSeq == nil {
		s.subnetUpdateSeq = make(map[string]uint64)
	}
	curSeq := s.subnetUpdateSeq[clone.Id]
	if authoritative {
		if curSeq > 0 && updateSeq < curSeq {
			s.mu.Unlock()
			return
		}
		if updateSeq > curSeq {
			s.subnetUpdateSeq[clone.Id] = updateSeq
		}
	} else if curSeq > updateSeq {
		if prev, ok := s.subnets[clone.Id]; ok && prev != nil {
			clone.NatOutgoing = prev.NatOutgoing
			if len(prev.SecurityRules) > 0 {
				clone.SecurityRules = make([]*arkv1.SecurityRule, len(prev.SecurityRules))
				for i, r := range prev.SecurityRules {
					if r != nil {
						clone.SecurityRules[i] = proto.Clone(r).(*arkv1.SecurityRule)
					}
				}
			} else {
				clone.SecurityRules = nil
			}
		}
	} else if updateSeq > curSeq {
		s.subnetUpdateSeq[clone.Id] = updateSeq
	}
	s.subnets[clone.Id] = clone
	if s.arkManagedSubnets == nil {
		s.arkManagedSubnets = make(map[string]bool)
	}
	s.arkManagedSubnets[clone.Id] = arkManaged
	if s.subnetGen == nil {
		s.subnetGen = make(map[string]uint64)
	}
	s.nextSubnetGen++
	s.subnetGen[clone.Id] = s.nextSubnetGen
	s.recomputeSubnetCountsLocked()
	s.mu.Unlock()
	s.PublishTopology(clone.TenantId, clone.VpcId)
}

func (s *Store) IsArkManagedSubnet(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.arkManagedSubnets[id]
}

func (s *Store) UpdateSubnetSyncedIfGen(id string, expectedGen uint64, expectedVpcID string, synced bool) bool {
	s.mu.Lock()
	cur, ok := s.subnets[id]
	if !ok || s.subnetGen[id] != expectedGen || strings.TrimSpace(cur.VpcId) != strings.TrimSpace(expectedVpcID) || cur.Synced == synced {
		s.mu.Unlock()
		return false
	}
	cur.Synced = synced
	s.nextSubnetGen++
	s.subnetGen[id] = s.nextSubnetGen
	tenantID := cur.TenantId
	vpcID := cur.VpcId
	s.mu.Unlock()
	s.PublishTopology(tenantID, vpcID)
	return true
}

func (s *Store) DeleteSubnet(id string) bool {
	s.mu.Lock()
	sub, ok := s.subnets[id]
	if ok {
		delete(s.subnets, id)
		delete(s.arkManagedSubnets, id)
		delete(s.subnetGen, id)
		delete(s.subnetUpdateSeq, id)
	}
	s.mu.Unlock()
	if ok {
		s.PublishTopology(sub.TenantId, sub.VpcId)
	}
	return ok
}

func (s *Store) ListStoragePools() []*arkv1.StoragePool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.StoragePool, 0, len(s.pools))
	for _, p := range s.pools {
		out = append(out, proto.Clone(p).(*arkv1.StoragePool))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetStoragePool(name string) (*arkv1.StoragePool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pools[name]
	if !ok {
		return nil, false
	}
	return proto.Clone(p).(*arkv1.StoragePool), true
}

func (s *Store) UpsertStoragePool(p *arkv1.StoragePool) {
	if p == nil || strings.TrimSpace(p.Name) == "" {
		return
	}
	s.mu.Lock()
	s.pools[p.Name] = proto.Clone(p).(*arkv1.StoragePool)
	s.mu.Unlock()
}

func (s *Store) DeleteStoragePool(name string) {
	s.mu.Lock()
	delete(s.pools, name)
	s.mu.Unlock()
}

func (s *Store) ListVolumes(tenant string) []*arkv1.Volume {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.Volume, 0, len(s.volumes))
	for _, v := range s.volumes {
		if tenant != "" && v.TenantId != tenant {
			continue
		}
		out = append(out, proto.Clone(v).(*arkv1.Volume))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetVolume(tenant, id string) (*arkv1.Volume, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.volumes {
		if (tenant == "" || v.TenantId == tenant) && (v.Id == id || v.Name == id) {
			return proto.Clone(v).(*arkv1.Volume), true
		}
	}
	return nil, false
}

func (s *Store) UpsertVolume(v *arkv1.Volume) {
	clone := proto.Clone(v).(*arkv1.Volume)
	s.mu.Lock()
	s.volumes[clone.Id] = clone
	s.mu.Unlock()
	s.PublishStorage(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, clone, "")
}

func (s *Store) DeleteVolume(id string) bool {
	s.mu.Lock()
	_, ok := s.volumes[id]
	if ok {
		delete(s.volumes, id)
	}
	s.mu.Unlock()
	if ok {
		s.PublishStorage(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, id)
	}
	return ok
}

func (s *Store) UpsertSnapshot(snap *arkv1.VolumeSnapshot) {
	clone := proto.Clone(snap).(*arkv1.VolumeSnapshot)
	s.mu.Lock()
	s.snapshots[clone.Id] = clone
	s.mu.Unlock()
}

func (s *Store) ListNodes() []*arkv1.Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, proto.Clone(n).(*arkv1.Node))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) GetNode(name string) (*arkv1.Node, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.nodes[name]
	if !ok {
		return nil, false
	}
	return proto.Clone(n).(*arkv1.Node), true
}

func (s *Store) UpsertNode(n *arkv1.Node) {
	s.UpsertNodeWithMilliCPU(n, 0)
}

func (s *Store) UpsertNodeWithMilliCPU(n *arkv1.Node, milliCPU int64) {
	s.upsertNodeInternal(n, milliCPU, 0, true)
}

func (s *Store) UpsertNodeFromInformer(n *arkv1.Node, milliCPU int64, updateSeq uint64) {
	s.upsertNodeInternal(n, milliCPU, updateSeq, false)
}

func (s *Store) UpsertNodeRolesWithSeq(name string, roles []arkv1.NodeRole, updateSeq uint64) {
	rolesCopy := append([]arkv1.NodeRole(nil), roles...)
	s.mu.Lock()
	if s.nodeRoleSeq == nil {
		s.nodeRoleSeq = make(map[string]uint64)
	}
	if s.nodeRoleCommitted == nil {
		s.nodeRoleCommitted = make(map[string][]arkv1.NodeRole)
	}
	curSeq := s.nodeRoleSeq[name]
	if curSeq > 0 && updateSeq < curSeq {
		s.mu.Unlock()
		return
	}
	if updateSeq > curSeq {
		s.nodeRoleSeq[name] = updateSeq
	}
	s.nodeRoleCommitted[name] = rolesCopy
	if n, ok := s.nodes[name]; ok && n != nil {
		n.Roles = append([]arkv1.NodeRole(nil), rolesCopy...)
	}
	s.recomputeNodeCountsLocked()
	s.mu.Unlock()
}

func (s *Store) GetNodeRoleUpdateSeq(name string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nodeRoleSeq[name]
}

func (s *Store) upsertNodeInternal(n *arkv1.Node, milliCPU int64, updateSeq uint64, authoritative bool) {
	clone := proto.Clone(n).(*arkv1.Node)
	s.mu.Lock()
	if s.nodeRoleSeq == nil {
		s.nodeRoleSeq = make(map[string]uint64)
	}
	if s.nodeRoleCommitted == nil {
		s.nodeRoleCommitted = make(map[string][]arkv1.NodeRole)
	}
	curSeq := s.nodeRoleSeq[clone.Name]
	if !authoritative {
		if committed, hasCommitted := s.nodeRoleCommitted[clone.Name]; hasCommitted && curSeq >= updateSeq {
			clone.Roles = append([]arkv1.NodeRole(nil), committed...)
		} else if curSeq > updateSeq {
			if prev, ok := s.nodes[clone.Name]; ok && prev != nil {
				clone.Roles = append([]arkv1.NodeRole(nil), prev.Roles...)
			}
		} else if updateSeq > curSeq {
			s.nodeRoleSeq[clone.Name] = updateSeq
			s.nodeRoleCommitted[clone.Name] = append([]arkv1.NodeRole(nil), clone.Roles...)
		}
	} else if updateSeq > curSeq {
		s.nodeRoleSeq[clone.Name] = updateSeq
		s.nodeRoleCommitted[clone.Name] = append([]arkv1.NodeRole(nil), clone.Roles...)
	}
	s.nodes[clone.Name] = clone
	if milliCPU > 0 {
		if s.nodeMilliCPU == nil {
			s.nodeMilliCPU = make(map[string]int64)
		}
		s.nodeMilliCPU[clone.Name] = milliCPU
	} else {
		delete(s.nodeMilliCPU, clone.Name)
	}
	s.recomputeNodeCountsLocked()
	s.mu.Unlock()
}

func (s *Store) NodeCPUMilli(n *arkv1.Node) int64 {
	if n == nil {
		return 0
	}
	s.mu.RLock()
	m, ok := s.nodeMilliCPU[n.Name]
	s.mu.RUnlock()
	if ok && m > 0 {
		return m
	}
	return int64(n.CpuCores) * 1000
}

func (s *Store) SetNodeInternalIPs(nodeName string, ips []string) {
	trimmedName := strings.TrimSpace(nodeName)
	if trimmedName == "" {
		return
	}
	seen := make(map[string]bool)
	var cleaned []string
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		cleaned = append(cleaned, ip)
	}
	s.mu.Lock()
	if s.nodeInternalIPs == nil {
		s.nodeInternalIPs = make(map[string][]string)
	}
	if len(cleaned) == 0 {
		delete(s.nodeInternalIPs, trimmedName)
	} else {
		s.nodeInternalIPs[trimmedName] = cleaned
	}
	s.mu.Unlock()
}

func (s *Store) ListAllNodeInternalIPs() []net.IP {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]bool)
	var out []net.IP
	addIP := func(raw string) {
		parsed := net.ParseIP(strings.TrimSpace(raw))
		if parsed == nil {
			return
		}
		canon := parsed.String()
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, parsed)
	}
	for name, n := range s.nodes {
		if ips := s.nodeInternalIPs[name]; len(ips) > 0 {
			for _, ip := range ips {
				addIP(ip)
			}
			continue
		}
		if n != nil && n.InternalIp != "" {
			addIP(n.InternalIp)
		}
	}
	for _, ips := range s.nodeInternalIPs {
		for _, ip := range ips {
			addIP(ip)
		}
	}
	return out
}

func (s *Store) DeleteNode(name string) bool {
	s.mu.Lock()
	_, ok := s.nodes[name]
	if ok {
		delete(s.nodes, name)
		delete(s.nodeMilliCPU, name)
	}
	delete(s.nodeInternalIPs, name)
	s.mu.Unlock()
	return ok
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Store) UpsertNamespace(name string, labels, annotations map[string]string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return
	}
	info := NamespaceInfo{
		Name:        trimmed,
		Labels:      cloneStringMap(labels),
		Annotations: cloneStringMap(annotations),
	}
	s.mu.Lock()
	if s.namespaces == nil {
		s.namespaces = make(map[string]NamespaceInfo)
	}
	s.namespaces[trimmed] = info
	s.mu.Unlock()
}

func (s *Store) DeleteNamespace(name string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return
	}
	s.mu.Lock()
	delete(s.namespaces, trimmed)
	s.mu.Unlock()
}

func (s *Store) GetNamespace(name string) (NamespaceInfo, bool) {
	trimmed := strings.TrimSpace(name)
	s.mu.RLock()
	info, ok := s.namespaces[trimmed]
	s.mu.RUnlock()
	if !ok {
		return NamespaceInfo{}, false
	}
	return NamespaceInfo{
		Name:        info.Name,
		Labels:      cloneStringMap(info.Labels),
		Annotations: cloneStringMap(info.Annotations),
	}, true
}

func (s *Store) IsExternalNamespace(name string) bool {
	info, ok := s.GetNamespace(name)
	if !ok {
		return false
	}
	return info.Labels["app.kubernetes.io/managed-by"] != "ark-control-plane" ||
		info.Labels["ark.cloud/tenant"] != info.Name
}

func (s *Store) ListPlugins() []*arkv1.PluginManifest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*arkv1.PluginManifest, 0, len(s.plugins))
	for _, p := range s.plugins {
		out = append(out, proto.Clone(p).(*arkv1.PluginManifest))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

func (s *Store) GetPlugin(id string) (*arkv1.PluginManifest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plugins[id]
	if !ok {
		return nil, false
	}
	return proto.Clone(p).(*arkv1.PluginManifest), true
}

func (s *Store) UpsertPlugin(p *arkv1.PluginManifest) {
	clone := proto.Clone(p).(*arkv1.PluginManifest)
	s.mu.Lock()
	s.plugins[clone.Id] = clone
	s.mu.Unlock()
	s.PublishPlugin(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, clone)
}

func (s *Store) RecordActivity(ev *arkv1.ActivityEvent) {
	if ev == nil {
		return
	}
	clone := proto.Clone(ev).(*arkv1.ActivityEvent)
	s.mu.Lock()
	s.activities = append([]*arkv1.ActivityEvent{clone}, s.activities...)
	s.mu.Unlock()
	s.PublishActivity(clone)
}

func (s *Store) UpdateActivityStatusByRevision(revisionID string, status arkv1.ActivityStatus, stateLabel string) bool {
	rev := strings.TrimSpace(revisionID)
	if rev == "" {
		return false
	}
	var updated []*arkv1.ActivityEvent
	s.mu.Lock()
	for _, ev := range s.activities {
		if ev == nil || strings.TrimSpace(ev.RevisionId) != rev {
			continue
		}
		if ev.Status == arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED && status == arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
			continue
		}
		if ev.Status == status && stateLabel == "" {
			continue
		}
		ev.Status = status
		if stateLabel != "" {
			for _, a := range ev.Actions {
				if a != nil {
					a.StateLabel = stateLabel
				}
			}
		}
		updated = append(updated, proto.Clone(ev).(*arkv1.ActivityEvent))
	}
	s.mu.Unlock()
	for _, clone := range updated {
		s.PublishActivity(clone)
	}
	return len(updated) > 0
}

func (s *Store) ReconcileResolvedActivityStatuses(resolved map[string]arkv1.ActivityStatus) int {
	if len(resolved) == 0 {
		return 0
	}
	var updated []*arkv1.ActivityEvent
	s.mu.Lock()
	for _, ev := range s.activities {
		if ev == nil || ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
			continue
		}
		rev := strings.TrimSpace(ev.RevisionId)
		nextStatus, ok := resolved[rev]
		if !ok {
			continue
		}
		label := "Synced"
		if nextStatus == arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
			label = "Auto-Reverted"
		} else if nextStatus != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
			continue
		}
		ev.Status = nextStatus
		for _, a := range ev.Actions {
			if a != nil {
				a.StateLabel = label
			}
		}
		updated = append(updated, proto.Clone(ev).(*arkv1.ActivityEvent))
	}
	s.mu.Unlock()
	for _, clone := range updated {
		s.PublishActivity(clone)
	}
	return len(updated)
}

func (s *Store) ListActivities(tenant, query string, filter arkv1.ActionType, limit uint32) []*arkv1.ActivityEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(query))
	var out []*arkv1.ActivityEvent
	for _, ev := range s.activities {
		if tenant != "" && ev.TenantId != tenant {
			continue
		}
		if filter != arkv1.ActionType_ACTION_TYPE_UNSPECIFIED {
			matched := false
			for _, a := range ev.Actions {
				if a.ActionType == filter {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if q != "" {
			haystack := strings.ToLower(ev.Title + " " + ev.Actor + " " + ev.Id)
			for _, a := range ev.Actions {
				haystack += " " + strings.ToLower(a.TargetName+" "+a.TargetKind+" "+a.Summary)
			}
			if !strings.Contains(haystack, q) {
				continue
			}
		}
		out = append(out, proto.Clone(ev).(*arkv1.ActivityEvent))
		if limit > 0 && len(out) >= int(limit) {
			break
		}
	}
	return out
}

func (s *Store) BuildTopology(tenant, vpcID string) *arkv1.NetworkTopology {
	s.mu.RLock()
	defer s.mu.RUnlock()
	topo := &arkv1.NetworkTopology{}
	includedVpcs := make(map[string]bool)
	for _, v := range s.vpcs {
		if tenant != "" && v.TenantId != tenant {
			continue
		}
		if vpcID != "" && v.Id != vpcID {
			continue
		}
		includedVpcs[v.Id] = true
		topo.Nodes = append(topo.Nodes, &arkv1.TopologyNode{
			Id:            v.Id,
			Kind:          "vpc",
			Label:         v.Name,
			PrimaryAddr:   v.CidrBlock,
			SecondaryAddr: v.RouterName,
			Status:        "Synced",
			Metadata: map[string]string{
				"vni": fmt.Sprintf("%d", v.Vni),
				"mtu": fmt.Sprintf("%d", v.Mtu),
			},
			Relations: &arkv1.ResourceRelations{VpcId: v.Id},
		})
	}
	includedSubnets := make(map[string]bool)
	subnetByID := make(map[string]*arkv1.Subnet)
	for _, sub := range s.subnets {
		if tenant != "" && sub.TenantId != tenant {
			continue
		}
		if vpcID != "" && sub.VpcId != vpcID {
			continue
		}
		includedSubnets[sub.Id] = true
		subnetByID[sub.Id] = sub
		topo.Nodes = append(topo.Nodes, &arkv1.TopologyNode{
			Id:            sub.Id,
			Kind:          "subnet",
			Label:         sub.Name,
			PrimaryAddr:   sub.CidrBlock,
			SecondaryAddr: sub.GatewayIp,
			Status:        "Synced",
			Metadata: map[string]string{
				"vlan": fmt.Sprintf("%d", sub.VlanId),
				"nat":  fmt.Sprintf("%v", sub.NatOutgoing),
			},
			Relations: &arkv1.ResourceRelations{VpcId: sub.VpcId, SubnetId: sub.Id},
		})
		if includedVpcs[sub.VpcId] {
			topo.Edges = append(topo.Edges, &arkv1.TopologyEdge{
				Id:       fmt.Sprintf("edge-%s-%s", sub.VpcId, sub.Id),
				SourceId: sub.VpcId,
				TargetId: sub.Id,
				Label:    fmt.Sprintf("VLAN %d", sub.VlanId),
				VlanId:   sub.VlanId,
			})
		}
	}
	for _, rawW := range s.workloads {
		if tenant != "" && rawW.TenantId != tenant {
			continue
		}
		w := s.effectiveWorkloadLocked(rawW)
		if w.Spec == nil {
			continue
		}
		primaryIP := ""
		floatingIP := ""
		connected := false
		for _, nic := range w.Spec.Nics {
			if primaryIP == "" {
				primaryIP = nic.IpAddress
			}
			if floatingIP == "" {
				floatingIP = nic.FloatingIp
			}
			if includedSubnets[nic.SubnetId] {
				connected = true
				vlan := nic.VlanId
				if vlan == 0 {
					if sub, ok := subnetByID[nic.SubnetId]; ok {
						vlan = sub.VlanId
					}
				}
				topo.Edges = append(topo.Edges, &arkv1.TopologyEdge{
					Id:       fmt.Sprintf("edge-%s-%s-%s", nic.SubnetId, w.Id, nic.NicName),
					SourceId: nic.SubnetId,
					TargetId: w.Id,
					Label:    nic.IpAddress,
					NicName:  nic.NicName,
					VlanId:   vlan,
				})
			}
		}
		if vpcID != "" && !connected {
			continue
		}
		kindStr := "vm"
		if w.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
			kindStr = "pod"
		}
		topo.Nodes = append(topo.Nodes, &arkv1.TopologyNode{
			Id:            w.Id,
			Kind:          kindStr,
			Label:         w.Name,
			PrimaryAddr:   primaryIP,
			SecondaryAddr: floatingIP,
			Status:        w.Status.String(),
			Relations:     w.Relations,
		})
	}
	sort.Slice(topo.Nodes, func(i, j int) bool { return topo.Nodes[i].Id < topo.Nodes[j].Id })
	sort.Slice(topo.Edges, func(i, j int) bool { return topo.Edges[i].Id < topo.Edges[j].Id })
	return topo
}

func (s *Store) SubscribeWorkloads(ctx context.Context) <-chan *arkv1.WatchWorkloadsResponse {
	ch := make(chan *arkv1.WatchWorkloadsResponse, 64)
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.workloadSubs[id] = ch
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.workloadSubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishWorkload(evType arkv1.WatchEventType, w *arkv1.Workload, deletedID string) {
	var clone *arkv1.Workload
	if w != nil {
		clone = proto.Clone(w).(*arkv1.Workload)
	}
	msg := &arkv1.WatchWorkloadsResponse{
		EventType: evType,
		Workload:  clone,
		DeletedId: deletedID,
	}
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, ch := range s.broker.workloadSubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

type topologyScope struct {
	tenantID string
	vpcID    string
}

func (s *Store) SubscribeTopology(ctx context.Context, tenantID, vpcID string) <-chan *arkv1.WatchTopologyResponse {
	ch := make(chan *arkv1.WatchTopologyResponse, 64)
	sub := topologySub{
		tenantID: strings.TrimSpace(tenantID),
		vpcID:    strings.TrimSpace(vpcID),
		ch:       ch,
	}
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.topologySubs[id] = sub
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.topologySubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishTopology(tenantID, vpcID string) {
	changedTenant := strings.TrimSpace(tenantID)
	changedVPC := strings.TrimSpace(vpcID)

	s.broker.mu.Lock()
	scopes := make(map[topologyScope]struct{})
	for _, sub := range s.broker.topologySubs {
		if sub.tenantID != "" && changedTenant != "" && sub.tenantID != changedTenant {
			continue
		}
		if sub.vpcID != "" && changedVPC != "" && sub.vpcID != changedVPC {
			continue
		}
		scopes[topologyScope{tenantID: sub.tenantID, vpcID: sub.vpcID}] = struct{}{}
	}
	s.broker.mu.Unlock()

	if len(scopes) == 0 {
		return
	}

	built := make(map[topologyScope]*arkv1.WatchTopologyResponse, len(scopes))
	for sc := range scopes {
		built[sc] = &arkv1.WatchTopologyResponse{
			Topology: s.BuildTopology(sc.tenantID, sc.vpcID),
		}
	}

	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, sub := range s.broker.topologySubs {
		sc := topologyScope{tenantID: sub.tenantID, vpcID: sub.vpcID}
		msg, ok := built[sc]
		if !ok {
			continue
		}
		select {
		case sub.ch <- msg:
		default:
		}
	}
}

func (s *Store) SubscribeStorage(ctx context.Context) <-chan *arkv1.WatchStorageResponse {
	ch := make(chan *arkv1.WatchStorageResponse, 64)
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.storageSubs[id] = ch
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.storageSubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishStorage(evType arkv1.WatchEventType, v *arkv1.Volume, deletedID string) {
	var clone *arkv1.Volume
	if v != nil {
		clone = proto.Clone(v).(*arkv1.Volume)
	}
	msg := &arkv1.WatchStorageResponse{
		EventType: evType,
		Volume:    clone,
		DeletedId: deletedID,
	}
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, ch := range s.broker.storageSubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Store) SubscribeActivities(ctx context.Context) <-chan *arkv1.WatchActivitiesResponse {
	ch := make(chan *arkv1.WatchActivitiesResponse, 64)
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.activitySubs[id] = ch
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.activitySubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishActivity(ev *arkv1.ActivityEvent) {
	if ev == nil {
		return
	}
	msg := &arkv1.WatchActivitiesResponse{Event: proto.Clone(ev).(*arkv1.ActivityEvent)}
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, ch := range s.broker.activitySubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Store) SubscribePlugins(ctx context.Context) <-chan *arkv1.WatchPluginsResponse {
	ch := make(chan *arkv1.WatchPluginsResponse, 64)
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.pluginSubs[id] = ch
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.pluginSubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishPlugin(evType arkv1.WatchEventType, p *arkv1.PluginManifest) {
	if p == nil {
		return
	}
	msg := &arkv1.WatchPluginsResponse{
		EventType: evType,
		Plugin:    proto.Clone(p).(*arkv1.PluginManifest),
	}
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, ch := range s.broker.pluginSubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Store) SubscribeNodeUpgrade(ctx context.Context) <-chan *arkv1.WatchNodeUpgradeResponse {
	ch := make(chan *arkv1.WatchNodeUpgradeResponse, 64)
	s.broker.mu.Lock()
	s.broker.nextID++
	id := s.broker.nextID
	s.broker.upgradeSubs[id] = ch
	s.broker.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.broker.mu.Lock()
		delete(s.broker.upgradeSubs, id)
		close(ch)
		s.broker.mu.Unlock()
	}()
	return ch
}

func (s *Store) PublishUpgradeEvent(ev *arkv1.UpgradeStatusEvent) {
	if ev == nil {
		return
	}
	msg := &arkv1.WatchNodeUpgradeResponse{Event: proto.Clone(ev).(*arkv1.UpgradeStatusEvent)}
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	for _, ch := range s.broker.upgradeSubs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Store) Seed(ctx context.Context, engine *gitengine.Engine) error {
	now := timestamppb.New(time.Now().UTC())

	s.mu.Lock()
	s.pools["ceph-nvme-block"] = &arkv1.StoragePool{
		Name:        "ceph-nvme-block",
		CsiDriver:   "rook-ceph.rbd.csi.ceph.com",
		TotalBytes:  4 * 1024 * 1024 * 1024 * 1024,
		UsedBytes:   320 * 1024 * 1024 * 1024,
		SupportsRwx: false,
		DefaultPool: true,
	}
	s.pools["longhorn-rwx"] = &arkv1.StoragePool{
		Name:        "longhorn-rwx",
		CsiDriver:   "driver.longhorn.io",
		TotalBytes:  2 * 1024 * 1024 * 1024 * 1024,
		UsedBytes:   120 * 1024 * 1024 * 1024,
		SupportsRwx: true,
		DefaultPool: false,
	}

	s.nodes["ark-node-01"] = &arkv1.Node{
		Name:           "ark-node-01",
		InternalIp:     "192.168.10.11",
		TalosVersion:   "v1.9.1",
		K8SVersion:     "v1.32.2",
		ActiveSlot:     "A",
		Roles:          []arkv1.NodeRole{arkv1.NodeRole_NODE_ROLE_CONTROLLER, arkv1.NodeRole_NODE_ROLE_NETWORK_GW, arkv1.NodeRole_NODE_ROLE_COMPUTE, arkv1.NodeRole_NODE_ROLE_STORAGE},
		Ready:          true,
		Cordoned:       false,
		CpuCores:       32,
		CpuUsedPercent: 28.5,
		MemoryTotalMib: 131072,
		MemoryUsedMib:  24576,
		RunningVms:     3,
		RunningPods:    2,
	}

	vpc := &arkv1.Vpc{
		Id:         "prod-vpc",
		TenantId:   DefaultTenant,
		Name:       "prod-vpc",
		CidrBlock:  "10.20.0.0/16",
		RouterName: "prod-router",
		Vni:        1001,
		Mtu:        1450,
		Synced:     true,
	}
	s.vpcs[vpc.Id] = vpc

	subnetApp := &arkv1.Subnet{
		Id:          "subnet-app",
		TenantId:    DefaultTenant,
		VpcId:       "prod-vpc",
		Name:        "subnet-app",
		CidrBlock:   "10.20.1.0/24",
		GatewayIp:   "10.20.1.1",
		VlanId:      20,
		Mtu:         1450,
		NatOutgoing: true,
		TotalIps:    253,
		Synced:      true,
		Relations:   &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-app"},
		SecurityRules: []*arkv1.SecurityRule{
			{Id: "rule-https", Direction: arkv1.RuleDirection_RULE_DIRECTION_INGRESS, Verdict: arkv1.RuleVerdict_RULE_VERDICT_ALLOW, Protocol: "tcp", PortRange: "443", Cidr: "0.0.0.0/0", Description: "Allow HTTPS ingress"},
		},
	}
	subnetDB := &arkv1.Subnet{
		Id:          "subnet-db",
		TenantId:    DefaultTenant,
		VpcId:       "prod-vpc",
		Name:        "subnet-db",
		CidrBlock:   "10.20.2.0/24",
		GatewayIp:   "10.20.2.1",
		VlanId:      30,
		Mtu:         1450,
		NatOutgoing: false,
		TotalIps:    253,
		Synced:      true,
		Relations:   &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-db"},
		SecurityRules: []*arkv1.SecurityRule{
			{Id: "rule-pg", Direction: arkv1.RuleDirection_RULE_DIRECTION_INGRESS, Verdict: arkv1.RuleVerdict_RULE_VERDICT_ALLOW, Protocol: "tcp", PortRange: "5432", Cidr: "10.20.1.0/24", Description: "Allow app subnet PostgreSQL"},
		},
	}
	s.subnets[subnetApp.Id] = subnetApp
	s.subnets[subnetDB.Id] = subnetDB

	vols := []*arkv1.Volume{
		{Id: "vol-api-boot", TenantId: DefaultTenant, Name: "vol-api-boot", PoolName: "ceph-nvme-block", SizeGib: 40, AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO, Status: arkv1.VolumeStatus_VOLUME_STATUS_IN_USE, AttachedWorkloadId: "api-gateway-01", ImportProgressPct: 100, CreatedAt: now, Relations: &arkv1.ResourceRelations{NodeId: "ark-node-01", VolumeIds: []string{"vol-api-boot"}}},
		{Id: "vol-worker-boot", TenantId: DefaultTenant, Name: "vol-worker-boot", PoolName: "ceph-nvme-block", SizeGib: 80, AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO, Status: arkv1.VolumeStatus_VOLUME_STATUS_IN_USE, AttachedWorkloadId: "worker-node-01", ImportProgressPct: 100, CreatedAt: now, Relations: &arkv1.ResourceRelations{NodeId: "ark-node-01", VolumeIds: []string{"vol-worker-boot"}}},
		{Id: "vol-pg-data", TenantId: DefaultTenant, Name: "vol-pg-data", PoolName: "ceph-nvme-block", SizeGib: 200, AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO, Status: arkv1.VolumeStatus_VOLUME_STATUS_IN_USE, AttachedWorkloadId: "postgres-primary", ImportProgressPct: 100, CreatedAt: now, Relations: &arkv1.ResourceRelations{NodeId: "ark-node-01", VolumeIds: []string{"vol-pg-data"}}},
		{Id: "vol-redis-data", TenantId: DefaultTenant, Name: "vol-redis-data", PoolName: "longhorn-rwx", SizeGib: 20, AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX, Status: arkv1.VolumeStatus_VOLUME_STATUS_IN_USE, AttachedWorkloadId: "redis-cache", ImportProgressPct: 100, CreatedAt: now, Relations: &arkv1.ResourceRelations{NodeId: "ark-node-01", VolumeIds: []string{"vol-redis-data"}}},
		{Id: "vol-shared-media", TenantId: DefaultTenant, Name: "vol-shared-media", PoolName: "longhorn-rwx", SizeGib: 500, AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX, Status: arkv1.VolumeStatus_VOLUME_STATUS_BOUND, ImportProgressPct: 100, CreatedAt: now, Relations: &arkv1.ResourceRelations{NodeId: "ark-node-01", VolumeIds: []string{"vol-shared-media"}}},
	}
	for _, vol := range vols {
		s.volumes[vol.Id] = vol
	}

	workloads := []*arkv1.Workload{
		{
			Id: "api-gateway-01", TenantId: DefaultTenant, Name: "api-gateway-01",
			Kind: arkv1.WorkloadKind_WORKLOAD_KIND_VM, Status: arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, StatusDetail: "Healthy", NodeName: "ark-node-01", CreatedAt: now,
			Spec: &arkv1.WorkloadSpec{
				Vcpu: 4, MemoryMib: 8192, ImageRef: "ghcr.io/ark-cloud-os/ubuntu-24.04:latest",
				Nics:    []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.10", MacAddress: "52:54:00:10:20:01", FloatingIp: "203.0.113.10", VlanId: 20}},
				Volumes: []*arkv1.VolumeAttachment{{VolumeId: "vol-api-boot", StoragePool: "ceph-nvme-block", SizeGib: 40, MountPath: "/dev/vda", Bootable: true}},
			},
			Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 22.4, MemoryUsedMib: 3840, DiskIops: 420, NetRxBps: 1840000, NetTxBps: 2910000},
			Relations: &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-app", NodeId: "ark-node-01", VolumeIds: []string{"vol-api-boot"}},
		},
		{
			Id: "worker-node-01", TenantId: DefaultTenant, Name: "worker-node-01",
			Kind: arkv1.WorkloadKind_WORKLOAD_KIND_VM, Status: arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, StatusDetail: "Healthy", NodeName: "ark-node-01", CreatedAt: now,
			Spec: &arkv1.WorkloadSpec{
				Vcpu: 8, MemoryMib: 16384, ImageRef: "ghcr.io/ark-cloud-os/ubuntu-24.04:latest",
				Nics:    []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.11", MacAddress: "52:54:00:10:20:02", VlanId: 20}},
				Volumes: []*arkv1.VolumeAttachment{{VolumeId: "vol-worker-boot", StoragePool: "ceph-nvme-block", SizeGib: 80, MountPath: "/dev/vda", Bootable: true}},
			},
			Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 48.1, MemoryUsedMib: 11200, DiskIops: 980, NetRxBps: 4210000, NetTxBps: 3100000},
			Relations: &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-app", NodeId: "ark-node-01", VolumeIds: []string{"vol-worker-boot"}},
		},
		{
			Id: "postgres-primary", TenantId: DefaultTenant, Name: "postgres-primary",
			Kind: arkv1.WorkloadKind_WORKLOAD_KIND_VM, Status: arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, StatusDetail: "Healthy", NodeName: "ark-node-01", CreatedAt: now,
			Spec: &arkv1.WorkloadSpec{
				Vcpu: 8, MemoryMib: 32768, ImageRef: "ghcr.io/ark-cloud-os/debian-12:latest",
				Nics:    []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-db", IpAddress: "10.20.2.10", MacAddress: "52:54:00:10:20:03", VlanId: 30}},
				Volumes: []*arkv1.VolumeAttachment{{VolumeId: "vol-pg-data", StoragePool: "ceph-nvme-block", SizeGib: 200, MountPath: "/var/lib/postgresql", Bootable: true}},
			},
			Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 31.0, MemoryUsedMib: 21504, DiskIops: 2400, NetRxBps: 6100000, NetTxBps: 5900000},
			Relations: &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-db", NodeId: "ark-node-01", VolumeIds: []string{"vol-pg-data"}},
		},
		{
			Id: "redis-cache", TenantId: DefaultTenant, Name: "redis-cache",
			Kind: arkv1.WorkloadKind_WORKLOAD_KIND_POD, Status: arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, StatusDetail: "Ready 1/1", NodeName: "ark-node-01", CreatedAt: now,
			Spec: &arkv1.WorkloadSpec{
				Vcpu: 2, MemoryMib: 4096, ImageRef: "redis:7.4-alpine",
				Nics:    []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.20", MacAddress: "52:54:00:10:20:04", VlanId: 20}},
				Volumes: []*arkv1.VolumeAttachment{{VolumeId: "vol-redis-data", StoragePool: "longhorn-rwx", SizeGib: 20, MountPath: "/data"}},
			},
			Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 9.2, MemoryUsedMib: 1420, DiskIops: 110, NetRxBps: 980000, NetTxBps: 970000},
			Relations: &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-app", NodeId: "ark-node-01", VolumeIds: []string{"vol-redis-data"}},
		},
		{
			Id: "ingress-envoy", TenantId: DefaultTenant, Name: "ingress-envoy",
			Kind: arkv1.WorkloadKind_WORKLOAD_KIND_POD, Status: arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, StatusDetail: "Ready 1/1", NodeName: "ark-node-01", CreatedAt: now,
			Spec: &arkv1.WorkloadSpec{
				Vcpu: 2, MemoryMib: 2048, ImageRef: "envoyproxy/envoy:v1.32-latest",
				Nics: []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.21", MacAddress: "52:54:00:10:20:05", FloatingIp: "203.0.113.11", VlanId: 20}},
			},
			Telemetry: &arkv1.WorkloadTelemetry{CpuPercent: 14.8, MemoryUsedMib: 896, DiskIops: 24, NetRxBps: 8400000, NetTxBps: 8100000},
			Relations: &arkv1.ResourceRelations{VpcId: "prod-vpc", SubnetId: "subnet-app", NodeId: "ark-node-01"},
		},
	}
	for _, w := range workloads {
		s.workloads[w.Id] = w
	}

	s.plugins["ext-dns-dhcp"] = &arkv1.PluginManifest{
		Id:                   "ext-dns-dhcp",
		DisplayName:          "External DNS & DHCP",
		Version:              "1.4.0",
		Description:          "Automated CoreDNS & KEA DHCP lease synchronization for Ark tenant subnets.",
		ChartRef:             "oci://ghcr.io/ark-cloud-os/charts/ext-dns-dhcp:1.4.0",
		Status:               arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE,
		RequiredCapabilities: []string{"network.subnet.read", "network.dhcp.manage"},
		ConfigJson:           `{"domain":"prod.ark.internal","leaseSeconds":3600}`,
		UiHooks: &arkv1.PluginUiHooks{
			SidebarMenu: []*arkv1.SidebarMenuHook{
				{Id: "dns-zones", Label: "DNS & DHCP", Icon: "globe", RoutePath: "/plugins/ext-dns-dhcp", Order: 40},
			},
			InspectorTabs: []*arkv1.InspectorTabHook{
				{Id: "subnet-leases", TargetDomain: "subnet", Label: "DHCP Leases", SchemaRef: "ark.plugins.dns.leases.v1"},
			},
			SettingsSchemaJson: `{"type":"object","properties":{"domain":{"type":"string"},"leaseSeconds":{"type":"integer"}}}`,
		},
	}
	s.plugins["faas-kata"] = &arkv1.PluginManifest{
		Id:                   "faas-kata",
		DisplayName:          "Kata Serverless FaaS",
		Version:              "0.9.2",
		Description:          "MicroVM-isolated serverless functions powered by Kata Containers.",
		ChartRef:             "oci://ghcr.io/ark-cloud-os/charts/faas-kata:0.9.2",
		Status:               arkv1.PluginStatus_PLUGIN_STATUS_AVAILABLE,
		RequiredCapabilities: []string{"workload.pod.create", "runtime.kata"},
		ConfigJson:           `{"idleTimeoutSec":60}`,
	}

	s.recomputeSubnetCountsLocked()
	s.recomputeNodeCountsLocked()
	s.mu.Unlock()

	for _, w := range workloads {
		for _, nic := range w.Spec.Nics {
			_ = s.ReserveIP(nic.IpAddress, w.Id)
			if nic.FloatingIp != "" {
				_ = s.ReserveIP(nic.FloatingIp, w.Id)
			}
		}
	}

	if engine == nil {
		return nil
	}
	headRev, err := engine.HeadRevision()
	if err != nil {
		return err
	}
	if headRev != "" {
		acts, err := engine.ListActivities("", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 100)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.activities = acts
		s.mu.Unlock()
		return nil
	}
	return s.seedInitialCommits(ctx, engine, vpc, []*arkv1.Subnet{subnetApp, subnetDB}, vols, workloads)
}

func (s *Store) seedInitialCommits(
	ctx context.Context,
	engine *gitengine.Engine,
	vpc *arkv1.Vpc,
	subnets []*arkv1.Subnet,
	vols []*arkv1.Volume,
	workloads []*arkv1.Workload,
) error {
	var ops1 []gitengine.BundleOp
	var actions1 []*arkv1.ActionItem

	vpcPath, _ := adapters.ManifestPath(DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_VPC, vpc.Name)
	vpcYAML, err := adapters.BuildVpcYAML(DefaultTenant, vpc.Name, map[string]any{
		"id": vpc.Id, "cidr_block": vpc.CidrBlock, "router_name": vpc.RouterName, "vni": vpc.Vni, "mtu": vpc.Mtu,
	})
	if err != nil {
		return err
	}
	ops1 = append(ops1, gitengine.BundleOp{Path: vpcPath, Content: vpcYAML})
	actions1 = append(actions1, &arkv1.ActionItem{
		ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_NETWORK,
		BadgeLabel: "CREATE VPC",
		TargetKind: "Vpc",
		TargetName: vpc.Name,
		Summary:    fmt.Sprintf("Provisioned VPC %s (%s)", vpc.Name, vpc.CidrBlock),
		StateLabel: "Synced",
	})

	for _, sub := range subnets {
		p, _ := adapters.ManifestPath(DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, sub.Name)
		y, yErr := adapters.BuildSubnetYAML(DefaultTenant, sub.Name, map[string]any{
			"id": sub.Id, "vpc_id": sub.VpcId, "cidr_block": sub.CidrBlock, "gateway_ip": sub.GatewayIp, "vlan_id": sub.VlanId, "mtu": sub.Mtu, "nat_outgoing": sub.NatOutgoing,
		})
		if yErr != nil {
			return yErr
		}
		ops1 = append(ops1, gitengine.BundleOp{Path: p, Content: y})
		actions1 = append(actions1, &arkv1.ActionItem{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_NETWORK,
			BadgeLabel: "CREATE SUBNET",
			TargetKind: "Subnet",
			TargetName: sub.Name,
			Summary:    fmt.Sprintf("Created subnet %s (%s, VLAN %d)", sub.Name, sub.CidrBlock, sub.VlanId),
			StateLabel: "Synced",
		})
	}

	for _, vol := range vols {
		p, _ := adapters.ManifestPath(DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_VOLUME, vol.Name)
		y, yErr := adapters.BuildVolumeYAML(DefaultTenant, vol.Name, map[string]any{
			"id": vol.Id, "pool_name": vol.PoolName, "size_gib": vol.SizeGib, "access_mode": vol.AccessMode.String(),
		})
		if yErr != nil {
			return yErr
		}
		ops1 = append(ops1, gitengine.BundleOp{Path: p, Content: y})
		actions1 = append(actions1, &arkv1.ActionItem{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VOLUME,
			BadgeLabel: "CREATE VOLUME",
			TargetKind: "Volume",
			TargetName: vol.Name,
			Summary:    fmt.Sprintf("Provisioned %d GiB volume %s on %s", vol.SizeGib, vol.Name, vol.PoolName),
			StateLabel: "Bound",
		})
	}

	nodePath, _ := adapters.ManifestPath("system", arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, "ark-node-01")
	nodeYAML, err := adapters.BuildNodeRolesYAML("system", "ark-node-01", map[string]any{
		"id": "ark-node-01", "roles": []string{"CONTROLLER", "NETWORK_GW", "COMPUTE", "STORAGE"},
	})
	if err != nil {
		return err
	}
	ops1 = append(ops1, gitengine.BundleOp{Path: nodePath, Content: nodeYAML})

	pluginPath, _ := adapters.ManifestPath("system", arkv1.ResourceKind_RESOURCE_KIND_PLUGIN, "ext-dns-dhcp")
	pluginYAML, err := adapters.BuildPluginYAML("system", "ext-dns-dhcp", map[string]any{
		"id": "ext-dns-dhcp", "status": "ACTIVE",
	})
	if err != nil {
		return err
	}
	ops1 = append(ops1, gitengine.BundleOp{Path: pluginPath, Content: pluginYAML})

	ev1, rev1, err := engine.CommitBundle(ctx, "admin@ark", "127.0.0.1", DefaultTenant, "Bootstrap core VPC, subnets, and CSI storage", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", &arkv1.ValidationTiming{PreflightUs: 180, DryRunMs: 11, ReconcileMs: 25}, actions1, ops1)
	if err != nil {
		return err
	}

	var ops2 []gitengine.BundleOp
	var actions2 []*arkv1.ActionItem
	for _, w := range workloads {
		if w.Name == "postgres-primary" || w.Name == "redis-cache" {
			op, act, err := workloadSeedEntry(w)
			if err != nil {
				return err
			}
			ops2 = append(ops2, op)
			actions2 = append(actions2, act)
		}
	}
	ev2, rev2, err := engine.CommitBundle(ctx, "admin@ark", "127.0.0.1", DefaultTenant, "Deploy data tier (postgres-primary, redis-cache)", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", &arkv1.ValidationTiming{PreflightUs: 210, DryRunMs: 14, ReconcileMs: 42}, actions2, ops2)
	if err != nil {
		return err
	}

	var ops3 []gitengine.BundleOp
	var actions3 []*arkv1.ActionItem
	for _, w := range workloads {
		if w.Name != "postgres-primary" && w.Name != "redis-cache" {
			op, act, err := workloadSeedEntry(w)
			if err != nil {
				return err
			}
			ops3 = append(ops3, op)
			actions3 = append(actions3, act)
		}
	}
	ev3, rev3, err := engine.CommitBundle(ctx, "admin@ark", "127.0.0.1", DefaultTenant, "Deploy application workloads (api-gateway-01, worker-node-01, ingress-envoy)", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", &arkv1.ValidationTiming{PreflightUs: 240, DryRunMs: 15, ReconcileMs: 38}, actions3, ops3)
	if err != nil {
		return err
	}

	s.mu.Lock()
	for _, w := range s.workloads {
		if w.Name == "postgres-primary" || w.Name == "redis-cache" {
			w.Revision = rev2
		} else {
			w.Revision = rev3
		}
	}
	_ = rev1
	s.activities = []*arkv1.ActivityEvent{ev3, ev2, ev1}
	s.mu.Unlock()
	return nil
}

func workloadSeedEntry(w *arkv1.Workload) (gitengine.BundleOp, *arkv1.ActionItem, error) {
	kind := arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	if w.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
		kind = arkv1.ResourceKind_RESOURCE_KIND_POD
	}
	p, err := adapters.ManifestPath(w.TenantId, kind, w.Name)
	if err != nil {
		return gitengine.BundleOp{}, nil, err
	}
	specMap := WorkloadToSpecMap(w)
	y, err := adapters.BuildManifest(kind, w.TenantId, w.Name, specMap)
	if err != nil {
		return gitengine.BundleOp{}, nil, err
	}
	return gitengine.BundleOp{Path: p, Content: y}, &arkv1.ActionItem{
		ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VM,
		BadgeLabel: "CREATE " + strings.ToUpper(adapters.KindDisplayName(kind)),
		TargetKind: adapters.KindDisplayName(kind),
		TargetName: w.Name,
		Summary:    fmt.Sprintf("Deployed %s %s (%d vCPU, %d MiB)", adapters.KindDisplayName(kind), w.Name, w.Spec.Vcpu, w.Spec.MemoryMib),
		StateLabel: "Running",
	}, nil
}

func WorkloadToSpecMap(w *arkv1.Workload) map[string]any {
	nics := make([]any, 0, len(w.Spec.Nics))
	for _, n := range w.Spec.Nics {
		nics = append(nics, map[string]any{
			"nic_name":    n.NicName,
			"subnet_id":   n.SubnetId,
			"ip_address":  n.IpAddress,
			"mac_address": n.MacAddress,
			"floating_ip": n.FloatingIp,
			"vlan_id":     n.VlanId,
		})
	}
	vols := make([]any, 0, len(w.Spec.Volumes))
	for _, v := range w.Spec.Volumes {
		vols = append(vols, map[string]any{
			"volume_id":    v.VolumeId,
			"storage_pool": v.StoragePool,
			"size_gib":     v.SizeGib,
			"mount_path":   v.MountPath,
			"bootable":     v.Bootable,
		})
	}
	vpcID := ""
	subnetID := ""
	if w.Relations != nil {
		vpcID = w.Relations.VpcId
		subnetID = w.Relations.SubnetId
	}
	return map[string]any{
		"id":          w.Id,
		"vcpu":        w.Spec.Vcpu,
		"memory_mib":  w.Spec.MemoryMib,
		"image_ref":   w.Spec.ImageRef,
		"gpu_profile": w.Spec.GpuProfile,
		"node_name":   w.NodeName,
		"vpc_id":      vpcID,
		"subnet_id":   subnetID,
		"nics":        nics,
		"volumes":     vols,
	}
}

func (s *Store) SyncFromGitTree(files map[string][]byte, rev *arkv1.RevisionRef) error {
	manifests, err := adapters.ParseValidatedTreeManifests(files)
	if err != nil {
		return err
	}

	newWorkloads := make(map[string]*arkv1.Workload)
	newVpcs := make(map[string]*arkv1.Vpc)
	newSubnets := make(map[string]*arkv1.Subnet)
	newSubnetSeq := make(map[string]uint64)
	newNodeRoleSeq := make(map[string]uint64)
	newNodeRoleCommitted := make(map[string][]arkv1.NodeRole)
	newVolumes := make(map[string]*arkv1.Volume)
	newIPLocks := make(map[string]string)

	s.mu.RLock()
	oldWorkloads := s.workloads
	oldSubnets := s.subnets
	oldVolumes := s.volumes
	s.mu.RUnlock()

	for _, m := range manifests {
		doc := m.Doc
		id := m.ResourceID
		normTenant := m.Tenant
		switch doc.Kind {
		case "VirtualMachine", "Pod":
			w := workloadFromDoc(doc, id, normTenant, oldWorkloads[id], rev)
			newWorkloads[w.Id] = w
			if w.Spec != nil {
				for _, nic := range w.Spec.Nics {
					if nic.IpAddress != "" {
						newIPLocks[nic.IpAddress] = w.Id
					}
					if nic.FloatingIp != "" {
						newIPLocks[nic.FloatingIp] = w.Id
					}
				}
			}
		case "Vpc":
			newVpcs[id] = &arkv1.Vpc{
				Id:         id,
				TenantId:   normTenant,
				Name:       doc.Metadata.Name,
				CidrBlock:  asString(doc.Spec["cidr_block"]),
				RouterName: asString(doc.Spec["router_name"]),
				Vni:        uint32(asUint64(doc.Spec["vni"])),
				Mtu:        uint32(asUint64(doc.Spec["mtu"])),
				Synced:     true,
			}
		case "Subnet":
			vpcID := asString(doc.Spec["vpc_id"])
			rel := adapters.ExtractRelations(doc)
			if rel == nil {
				rel = &arkv1.ResourceRelations{}
			}
			if rel.VpcId == "" {
				rel.VpcId = vpcID
			}
			if rel.SubnetId == "" {
				rel.SubnetId = id
			}
			cidr := asString(doc.Spec["cidr_block"])
			if cidr == "" {
				cidr = asString(doc.Spec["cidrBlock"])
			}
			if cidr == "" && doc.Metadata.Annotations != nil {
				cidr = doc.Metadata.Annotations["ark.cloud/cidr-block"]
			}
			gw := asString(doc.Spec["gateway_ip"])
			if gw == "" {
				gw = asString(doc.Spec["gateway"])
			}
			if gw == "" && doc.Metadata.Annotations != nil {
				gw = doc.Metadata.Annotations["ark.cloud/gateway-ip"]
			}
			natOut := asBool(doc.Spec["nat_outgoing"])
			if _, ok := doc.Spec["nat_outgoing"]; !ok {
				if v, okCamel := doc.Spec["natOutgoing"]; okCamel {
					natOut = asBool(v)
				} else if doc.Metadata.Annotations != nil {
					if rawNat := doc.Metadata.Annotations["ark.cloud/nat-outgoing"]; rawNat != "" {
						natOut = strings.EqualFold(rawNat, "true")
					}
				}
			}
			sub := &arkv1.Subnet{
				Id:          id,
				TenantId:    normTenant,
				VpcId:       vpcID,
				Name:        doc.Metadata.Name,
				CidrBlock:   cidr,
				GatewayIp:   gw,
				VlanId:      uint32(asUint64(doc.Spec["vlan_id"])),
				Mtu:         uint32(asUint64(doc.Spec["mtu"])),
				NatOutgoing: natOut,
				TotalIps:    253,
				Synced:      true,
				Relations:   rel,
			}
			if prev, ok := oldSubnets[id]; ok && prev != nil && prev.Id == id && adapters.NormalizeTenant(prev.TenantId) == normTenant && len(prev.SecurityRules) > 0 {
				sub.SecurityRules = make([]*arkv1.SecurityRule, len(prev.SecurityRules))
				for i, rule := range prev.SecurityRules {
					if rule != nil {
						sub.SecurityRules[i] = proto.Clone(rule).(*arkv1.SecurityRule)
					}
				}
			}
			if doc.Metadata.Annotations != nil {
				if rawSeq := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/update-seq"]); rawSeq != "" {
					parsed, pErr := strconv.ParseUint(rawSeq, 10, 64)
					if pErr != nil || parsed == 0 {
						return fmt.Errorf("subnet %s invalid ark.cloud/update-seq %q: %v", id, rawSeq, pErr)
					}
					newSubnetSeq[id] = parsed
				}
			}
			newSubnets[id] = sub
		case "Volume", "PersistentVolumeClaim":
			accessMode := adapters.ParseVolumeAccessMode(asString(doc.Spec["access_mode"]))
			poolName := asString(doc.Spec["pool_name"])
			vol := &arkv1.Volume{
				Id:                id,
				TenantId:          normTenant,
				Name:              doc.Metadata.Name,
				PoolName:          poolName,
				SizeGib:           asUint64(doc.Spec["size_gib"]),
				AccessMode:        accessMode,
				Status:            arkv1.VolumeStatus_VOLUME_STATUS_BOUND,
				ImportProgressPct: 100,
				Relations:         adapters.ExtractRelations(doc),
			}
			if prev, ok := oldVolumes[id]; ok && prev != nil && prev.Id == id && adapters.NormalizeTenant(prev.TenantId) == normTenant {
				if prev.CreatedAt != nil {
					vol.CreatedAt = proto.Clone(prev.CreatedAt).(*timestamppb.Timestamp)
				}
				if prev.ImportProgressPct > 0 {
					vol.ImportProgressPct = prev.ImportProgressPct
				}
				if prev.Status != arkv1.VolumeStatus_VOLUME_STATUS_UNSPECIFIED {
					vol.Status = prev.Status
				}
				vol.AttachedWorkloadId = prev.AttachedWorkloadId
			}
			newVolumes[id] = vol
		case "FloatingIP", "IP":
			if fip := asString(doc.Spec["floating_ip"]); fip != "" {
				owner := asString(doc.Spec["workload_id"])
				if owner == "" {
					owner = id
				}
				newIPLocks[fip] = owner
			}
		case "NodeRoles", "Node":
			nodeName := strings.TrimSpace(doc.Metadata.Name)
			if nodeName == "" {
				nodeName = id
			}
			var parsedSeq uint64
			if doc.Metadata.Annotations != nil {
				if rawSeq := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/update-seq"]); rawSeq != "" {
					p, pErr := strconv.ParseUint(rawSeq, 10, 64)
					if pErr != nil || p == 0 {
						return fmt.Errorf("node-roles %s invalid ark.cloud/update-seq %q: %v", nodeName, rawSeq, pErr)
					}
					parsedSeq = p
				}
			}
			if rawRoles, exists := doc.Spec["roles"]; exists {
				if roleStrs, ok := rawRoles.([]any); ok {
					roles := make([]arkv1.NodeRole, 0, len(roleStrs))
					seen := make(map[arkv1.NodeRole]bool, len(roleStrs))
					for _, item := range roleStrs {
						var role arkv1.NodeRole
						switch strings.ToUpper(strings.TrimSpace(asString(item))) {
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
							roles = append(roles, role)
						}
					}
					newNodeRoleCommitted[nodeName] = roles
				}
			}
			if parsedSeq > 0 {
				newNodeRoleSeq[nodeName] = parsedSeq
			}
		}
	}

	for _, vol := range newVolumes {
		if vol.AttachedWorkloadId != "" {
			w, exists := newWorkloads[vol.AttachedWorkloadId]
			if !exists || adapters.NormalizeTenant(w.TenantId) != adapters.NormalizeTenant(vol.TenantId) {
				vol.AttachedWorkloadId = ""
				if vol.Status == arkv1.VolumeStatus_VOLUME_STATUS_IN_USE {
					vol.Status = arkv1.VolumeStatus_VOLUME_STATUS_BOUND
				}
			}
		}
	}

	s.mu.Lock()
	s.workloads = newWorkloads
	for _, w := range newWorkloads {
		if w == nil {
			continue
		}
		delete(s.deletingWorkloads, workloadDeleteKey(w.TenantId, w.Name))
		if w.Id != "" && w.Id != w.Name {
			delete(s.deletingWorkloads, workloadDeleteKey(w.TenantId, w.Id))
		}
	}
	for id := range s.workloadRuntimeIPs {
		if _, exists := newWorkloads[id]; !exists {
			delete(s.workloadRuntimeIPs, id)
		}
	}
	s.vpcs = newVpcs
	s.subnets = newSubnets
	s.subnetUpdateSeq = newSubnetSeq
	s.nodeRoleSeq = newNodeRoleSeq
	s.nodeRoleCommitted = newNodeRoleCommitted
	for name, roles := range newNodeRoleCommitted {
		if n, ok := s.nodes[name]; ok && n != nil {
			n.Roles = append([]arkv1.NodeRole(nil), roles...)
		}
	}
	s.volumes = newVolumes
	s.recomputeSubnetCountsLocked()
	s.recomputeNodeCountsLocked()
	s.mu.Unlock()

	s.ipMu.Lock()
	s.ipLocks = newIPLocks
	s.ipMu.Unlock()

	for _, w := range newWorkloads {
		s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, w, "")
	}
	for id := range oldWorkloads {
		if _, exists := newWorkloads[id]; !exists {
			s.PublishWorkload(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, id)
		}
	}
	s.PublishTopology(DefaultTenant, "")
	return nil
}

func WorkloadFromDocument(doc *adapters.ManifestDocument, id string, prev *arkv1.Workload, rev *arkv1.RevisionRef) *arkv1.Workload {
	return workloadFromDoc(doc, id, doc.EffectiveTenant(), prev, rev)
}

func WorkloadFromDocumentWithTenant(doc *adapters.ManifestDocument, id, tenant string, prev *arkv1.Workload, rev *arkv1.RevisionRef) *arkv1.Workload {
	return workloadFromDoc(doc, id, adapters.NormalizeTenant(tenant), prev, rev)
}

func workloadFromDoc(doc *adapters.ManifestDocument, id, tenant string, prev *arkv1.Workload, rev *arkv1.RevisionRef) *arkv1.Workload {
	kind := arkv1.WorkloadKind_WORKLOAD_KIND_VM
	if doc.Kind == "Pod" {
		kind = arkv1.WorkloadKind_WORKLOAD_KIND_POD
	}
	var nics []*arkv1.NetworkAttachment
	if rawNics, ok := doc.Spec["nics"].([]any); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:    asString(m["nic_name"]),
					SubnetId:   asString(m["subnet_id"]),
					IpAddress:  asString(m["ip_address"]),
					MacAddress: asString(m["mac_address"]),
					FloatingIp: asString(m["floating_ip"]),
					VlanId:     uint32(asUint64(m["vlan_id"])),
				})
			}
		}
	}
	var vols []*arkv1.VolumeAttachment
	if rawVols, ok := doc.Spec["volumes"].([]any); ok {
		for _, item := range rawVols {
			if m, ok := item.(map[string]any); ok {
				vols = append(vols, &arkv1.VolumeAttachment{
					VolumeId:    asString(m["volume_id"]),
					StoragePool: asString(m["storage_pool"]),
					SizeGib:     asUint64(m["size_gib"]),
					MountPath:   asString(m["mount_path"]),
					Bootable:    asBool(m["bootable"]),
				})
			}
		}
	}
	normTenant := adapters.NormalizeTenant(tenant)
	createdAt := timestamppb.Now()
	var telemetry *arkv1.WorkloadTelemetry
	if prev != nil && prev.Id == id && adapters.NormalizeTenant(prev.TenantId) == normTenant && prev.Kind == kind {
		if prev.CreatedAt != nil {
			createdAt = proto.Clone(prev.CreatedAt).(*timestamppb.Timestamp)
		}
		if prev.Telemetry != nil {
			telemetry = proto.Clone(prev.Telemetry).(*arkv1.WorkloadTelemetry)
		}
	}
	nodeName := asString(doc.Spec["node_name"])
	status := arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
	statusDetail := "Healthy"
	if strings.EqualFold(asString(doc.Spec["run_strategy"]), "Halted") {
		status = arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED
		statusDetail = "Stopped"
	} else if asBool(doc.Spec["paused"]) {
		status = arkv1.WorkloadStatus_WORKLOAD_STATUS_PAUSED
		statusDetail = "Paused"
	}
	return &arkv1.Workload{
		Id:           id,
		TenantId:     adapters.NormalizeTenant(tenant),
		Name:         doc.Metadata.Name,
		Kind:         kind,
		Status:       status,
		StatusDetail: statusDetail,
		NodeName:     nodeName,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:       uint32(asUint64(doc.Spec["vcpu"])),
			MemoryMib:  asUint64(doc.Spec["memory_mib"]),
			ImageRef:   asString(doc.Spec["image_ref"]),
			GpuProfile: asString(doc.Spec["gpu_profile"]),
			Nics:       nics,
			Volumes:    vols,
		},
		Telemetry: telemetry,
		Revision:  rev,
		CreatedAt: createdAt,
		Relations: adapters.ExtractRelations(doc),
	}
}

func (s *Store) recomputeSubnetCountsLocked() {
	counts := make(map[string]uint32)
	for _, w := range s.workloads {
		if w.Spec == nil {
			continue
		}
		for _, nic := range w.Spec.Nics {
			counts[nic.SubnetId]++
		}
	}
	for id, sub := range s.subnets {
		sub.AllocatedIps = counts[id]
	}
}

func (s *Store) recomputeNodeCountsLocked() {
	vmCounts := make(map[string]uint32)
	podCounts := make(map[string]uint32)
	for _, w := range s.workloads {
		if w.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED {
			continue
		}
		if w.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
			podCounts[w.NodeName]++
		} else {
			vmCounts[w.NodeName]++
		}
	}
	for name, node := range s.nodes {
		node.RunningVms = vmCounts[name]
		node.RunningPods = podCounts[name]
	}
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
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

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}
