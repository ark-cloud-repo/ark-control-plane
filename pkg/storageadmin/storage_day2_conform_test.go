package storageadmin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type storageDay2TraceRecorder struct {
	mu             sync.Mutex
	lines          []string
	state          map[string]any
	onFencePartial func(string)
}

func newStorageDay2TraceRecorder(singleNode bool) *storageDay2TraceRecorder {
	st := map[string]any{
		"singleNodeCluster":           singleNode,
		"talosApiConfigured":          !singleNode,
		"quiescenceVerifiable":        true,
		"probeOnline":                 true,
		"cachedReportAuthor":          map[string]string{"n1": "n1", "n2": "n2"},
		"sysPvcBound":                 true,
		"gitBackendEnabled":           map[string]bool{"local-path": true, "nfs": false, "longhorn": false, "rook-ceph": false},
		"liveBackendState":            map[string]string{"local-path": "Ready", "nfs": "Standby", "longhorn": "Standby", "rook-ceph": "Standby"},
		"crdInstalled":                map[string]bool{"local-path": true, "nfs": true, "longhorn": false, "rook-ceph": false},
		"gitPoolState":                map[string]string{"local-path": "Active", "nfs-nas": "Absent", "longhorn-rwx": "Absent", "ceph-rbd": "Absent"},
		"livePoolExists":              map[string]bool{"local-path": true, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"gitDefaultPool":              "local-path",
		"liveDefaultPools":            []string{"local-path"},
		"fenceState":                  map[string]string{"local-path": "None", "nfs-nas": "None", "longhorn-rwx": "None", "ceph-rbd": "None"},
		"createVerified":              map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"deleteVerified":              map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"pvcAdmittedInFlight":         map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"pvcWriteState":               map[string]string{"local-path": "Clean", "nfs-nas": "Clean", "longhorn-rwx": "Clean", "ceph-rbd": "Clean"},
		"admittedWithoutActivePool":   map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"pvcPending":                  map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"pvcCreatedWithoutActivePool": map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"pvcBound":                    map[string]bool{"local-path": false, "nfs-nas": false, "longhorn-rwx": false, "ceph-rbd": false},
		"inFlightAllocPool":           "None",
		"arkAllocClass":               "None",
		"liveSlotDisk":                map[string]string{"sda_os": "id_os", "sdb": "id_d1", "sdc": "id_d2", "sdd": "id_nostable"},
		"cachedSlotDisk":              map[string]string{"sda_os": "id_os", "sdb": "id_d1", "sdc": "id_d2", "sdd": "id_nostable"},
		"physDiskState":               map[string]string{"id_os": "OS", "id_d1": "Raw", "id_d2": "Raw", "id_foreign": "ForeignData", "id_nostable": "RawNoStableId"},
		"gitDiskClaim":                map[string]string{"id_os": "None", "id_d1": "None", "id_d2": "None", "id_foreign": "None", "id_nostable": "None"},
		"gitDiskSelector":             map[string]string{"id_os": "None", "id_d1": "None", "id_d2": "None", "id_foreign": "None", "id_nostable": "None"},
		"diskClaimPhase":              map[string]string{"id_os": "Unclaimed", "id_d1": "Unclaimed", "id_d2": "Unclaimed", "id_foreign": "Unclaimed", "id_nostable": "Unclaimed"},
		"cephClusterApplied":          false,
		"cephClusterDevices":          []string{},
		"cephReplicaSize":             0,
		"infraSynced":                 true,
		"clustersSynced":              true,
	}
	rec := &storageDay2TraceRecorder{state: st}
	rec.recordLocked("", nil)
	return rec
}

func (r *storageDay2TraceRecorder) recordLocked(action string, params []any) {
	entry := map[string]any{"state": r.state}
	if action != "" {
		entry["action"] = action
		if len(params) > 0 {
			entry["params"] = params
		}
	}
	raw, _ := json.Marshal(entry)
	r.lines = append(r.lines, string(raw))
}

func strMap(m any) map[string]string { return m.(map[string]string) }
func boolMap(m any) map[string]bool  { return m.(map[string]bool) }

func tlaDiskAlias(stableID string) string {
	switch {
	case strings.Contains(stableID, "c3d4"):
		return "id_d1"
	case strings.Contains(stableID, "c3d5"):
		return "id_d2"
	default:
		return "id_d1"
	}
}

func tlaDiskSlot(alias string) string {
	if alias == "id_d2" {
		return "sdc"
	}
	return "sdb"
}

func (r *storageDay2TraceRecorder) OnBeginCreatePool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["gitPoolState"])[poolName] = "Creating"
	boolMap(r.state["createVerified"])[poolName] = false
	if poolName == "nfs-nas" {
		r.recordLocked("BeginCreateNfsPool", nil)
	} else {
		r.recordLocked("BeginCreateHciPool", []any{poolName})
	}
}

func (r *storageDay2TraceRecorder) OnFencePartial(poolName string) {
	r.mu.Lock()
	strMap(r.state["fenceState"])[poolName] = "Partial"
	boolMap(r.state["createVerified"])[poolName] = false
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.recordLocked("PropagateFencePartial", []any{poolName})
	cb := r.onFencePartial
	r.mu.Unlock()
	if cb != nil {
		cb(poolName)
	}
}

func (r *storageDay2TraceRecorder) OnAllEnforced(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["fenceState"])[poolName] = "AllEnforced"
	boolMap(r.state["createVerified"])[poolName] = false
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.recordLocked("ConfirmAllApiServersEnforced", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnWaitTimerExpired(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["fenceState"])[poolName] = "WaitElapsed"
	r.recordLocked("ExpireFenceWaitTimer", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnInFlightZeroObserved(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["fenceState"])[poolName] = "InFlightZeroObserved"
	r.recordLocked("ObserveFenceInFlightZero", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnQuiesced(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["fenceState"])[poolName] = "Quiesced"
	r.recordLocked("VerifyFenceQuiesced", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnVerifyZeroOrphanPVCs(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	boolMap(r.state["createVerified"])[poolName] = true
	r.recordLocked("VerifyZeroOrphanPVCsForCreate", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnCommitCreatePool(poolName, _ string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if poolName == "nfs-nas" {
		boolMap(r.state["gitBackendEnabled"])["nfs"] = true
		strMap(r.state["gitPoolState"])["nfs-nas"] = "Active"
		boolMap(r.state["createVerified"])["nfs-nas"] = false
		r.state["infraSynced"] = false
		r.recordLocked("CommitCreateNfsPoolToGit", nil)
	}
}

func (r *storageDay2TraceRecorder) OnAbortCreatePool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["gitPoolState"])[poolName] = "Absent"
	strMap(r.state["fenceState"])[poolName] = "None"
	boolMap(r.state["createVerified"])[poolName] = false
	if poolName == "nfs-nas" {
		r.recordLocked("AbortCreateNfsPool", nil)
	} else {
		r.recordLocked("AbortCreateHciPool", []any{poolName})
	}
}

func (r *storageDay2TraceRecorder) OnReleaseCreateFence(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["fenceState"])[poolName] = "None"
	r.recordLocked("ReleaseCreateFenceAfterLiveSC", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnBeginDrainPool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["gitPoolState"])[poolName] = "Draining"
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.state["infraSynced"] = false
	r.recordLocked("BeginDrainPool", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnFenceLiveSC(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	boolMap(r.state["livePoolExists"])[poolName] = false
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.state["infraSynced"] = false
	r.recordLocked("FenceLivePoolStorageClass", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnVerifyZeroPVCsForDelete(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	boolMap(r.state["deleteVerified"])[poolName] = true
	r.recordLocked("VerifyZeroPVCsBeforeCommit", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnCommitDeletePool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["gitPoolState"])[poolName] = "Tombstoned"
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.state["infraSynced"] = false
	r.recordLocked("CommitDeletePoolToGit", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnAbortDrainPool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["gitPoolState"])[poolName] = "Active"
	strMap(r.state["fenceState"])[poolName] = "None"
	boolMap(r.state["deleteVerified"])[poolName] = false
	r.state["infraSynced"] = false
	r.recordLocked("AbortDrainPool", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnSetDefaultPool(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state["gitDefaultPool"] = poolName
	r.state["infraSynced"] = false
	r.recordLocked("SetDefaultStoragePool", []any{poolName})
}

func (r *storageDay2TraceRecorder) OnEnableBackend(backendID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if backendID == "csi-driver-nfs" {
		boolMap(r.state["gitBackendEnabled"])["nfs"] = true
		r.state["infraSynced"] = false
		r.recordLocked("EnableBackend", []any{"nfs"})
	}
}

func (r *storageDay2TraceRecorder) OnDisableBackend(backendID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	bName := backendID
	if backendID == "csi-driver-nfs" {
		bName = "nfs"
	}
	boolMap(r.state["gitBackendEnabled"])[bName] = false
	r.state["infraSynced"] = false
	r.recordLocked("DisableBackend", []any{bName})
}

func (r *storageDay2TraceRecorder) OnReportNodeDisks(podNode, targetNode string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["cachedReportAuthor"])[targetNode] = podNode
	r.recordLocked("ReportNodeDisks", []any{podNode, targetNode})
}

func (r *storageDay2TraceRecorder) OnProvisionDiskLonghorn(_, stableID, poolName string, autoTalos bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	alias := tlaDiskAlias(stableID)
	slot := tlaDiskSlot(alias)
	strMap(r.state["gitDiskClaim"])[alias] = "Longhorn"
	strMap(r.state["gitDiskSelector"])[alias] = "HwById"
	boolMap(r.state["gitBackendEnabled"])["longhorn"] = true
	strMap(r.state["gitPoolState"])[poolName] = "Active"
	boolMap(r.state["createVerified"])[poolName] = false
	if autoTalos {
		strMap(r.state["physDiskState"])[alias] = "FormattedMounted"
		strMap(r.state["diskClaimPhase"])[alias] = "Provisioning"
	} else {
		strMap(r.state["diskClaimPhase"])[alias] = "AwaitingTalosMount"
	}
	r.state["infraSynced"] = false
	r.state["clustersSynced"] = false
	r.recordLocked("ProvisionDiskForLonghorn", []any{slot, alias})
}

func (r *storageDay2TraceRecorder) OnProvisionDiskRookCeph(_, stableID, poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	alias := tlaDiskAlias(stableID)
	slot := tlaDiskSlot(alias)
	strMap(r.state["gitDiskClaim"])[alias] = "RookCeph"
	strMap(r.state["gitDiskSelector"])[alias] = "HwById"
	strMap(r.state["diskClaimPhase"])[alias] = "Provisioning"
	boolMap(r.state["gitBackendEnabled"])["rook-ceph"] = true
	strMap(r.state["gitPoolState"])[poolName] = "Active"
	boolMap(r.state["createVerified"])[poolName] = false
	r.state["infraSynced"] = false
	r.state["clustersSynced"] = false
	r.recordLocked("ProvisionDiskForRookCeph", []any{slot, alias})
}

func (r *storageDay2TraceRecorder) OnDiskSwappedDegraded(_, _ string) {}
func (r *storageDay2TraceRecorder) OnDiskMountedReady(_, _ string)    {}

func (r *storageDay2TraceRecorder) ReconcileInfra() {
	r.mu.Lock()
	defer r.mu.Unlock()
	gps := strMap(r.state["gitPoolState"])
	lpe := boolMap(r.state["livePoolExists"])
	for _, p := range []string{"local-path", "nfs-nas", "longhorn-rwx", "ceph-rbd"} {
		switch gps[p] {
		case "Active":
			lpe[p] = true
		case "Absent", "Creating", "Tombstoned":
			lpe[p] = false
		}
	}
	r.state["liveDefaultPools"] = []string{r.state["gitDefaultPool"].(string)}
	gbe := boolMap(r.state["gitBackendEnabled"])
	lbs := strMap(r.state["liveBackendState"])
	allNotDraining := true
	for _, b := range []string{"local-path", "nfs", "longhorn", "rook-ceph"} {
		if b == "local-path" {
			lbs[b] = "Ready"
		} else if !gbe[b] {
			lbs[b] = "Standby"
		} else if lbs[b] == "Standby" {
			lbs[b] = "Activating"
		}
	}
	for _, p := range []string{"local-path", "nfs-nas", "longhorn-rwx", "ceph-rbd"} {
		if gps[p] == "Draining" {
			allNotDraining = false
		}
	}
	r.state["infraSynced"] = allNotDraining
	r.recordLocked("ReconcileStorageInfra", nil)
}

func (r *storageDay2TraceRecorder) CompleteBackendReady(b string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	strMap(r.state["liveBackendState"])[b] = "Ready"
	boolMap(r.state["crdInstalled"])[b] = true
	r.recordLocked("CompleteBackendActivation", []any{b})
}

func (r *storageDay2TraceRecorder) ReconcileClusters(cephIDs []string, singleNode bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(cephIDs) > 0 {
		r.state["cephClusterApplied"] = true
		r.state["cephClusterDevices"] = cephIDs
		if singleNode {
			r.state["cephReplicaSize"] = 1
		} else {
			r.state["cephReplicaSize"] = 3
		}
		for _, id := range cephIDs {
			strMap(r.state["physDiskState"])[id] = "CephBlueStore"
			strMap(r.state["diskClaimPhase"])[id] = "Ready"
		}
	}
	for id, claim := range strMap(r.state["gitDiskClaim"]) {
		if claim == "Longhorn" && strMap(r.state["liveBackendState"])["longhorn"] == "Ready" && strMap(r.state["physDiskState"])[id] == "FormattedMounted" {
			strMap(r.state["diskClaimPhase"])[id] = "Ready"
		}
	}
	r.state["clustersSynced"] = true
	r.recordLocked("ReconcileStorageClusters", nil)
}

func (r *storageDay2TraceRecorder) SimulateIndeterminatePatchAndRestore(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	boolMap(r.state["pvcAdmittedInFlight"])[poolName] = true
	strMap(r.state["pvcWriteState"])[poolName] = "ExecutingPatch"
	boolMap(r.state["admittedWithoutActivePool"])[poolName] = strMap(r.state["gitPoolState"])[poolName] != "Active"
	r.recordLocked("AdmitExternalPVC", []any{poolName, "ApplyPatch"})

	strMap(r.state["pvcWriteState"])[poolName] = "TimedOutIndeterminatePatch"
	r.recordLocked("TimeoutAdmittedPVCIndeterminate", []any{poolName})
}

func (r *storageDay2TraceRecorder) ResolveDroppedIndeterminate(poolName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	boolMap(r.state["pvcAdmittedInFlight"])[poolName] = false
	strMap(r.state["pvcWriteState"])[poolName] = "Clean"
	boolMap(r.state["admittedWithoutActivePool"])[poolName] = false
	r.recordLocked("ResolveDroppedIndeterminatePVC", []any{poolName})
}

func (r *storageDay2TraceRecorder) WriteFile(t *testing.T) string {
	t.Helper()
	r.mu.Lock()
	content := strings.Join(r.lines, "\n") + "\n"
	r.mu.Unlock()
	p := filepath.Join(t.TempDir(), "storage_day2_runtime.ndjson")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	return p
}

func storageDay2TLAPaths(t *testing.T) (string, string) {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "..", "ark-planning", "specs", "tla"),
		filepath.Join("..", "..", "..", "ark-planning-doc-sync", "specs", "tla"),
		filepath.Join("..", "..", "..", "ark-planning-day2-storage", "specs", "tla"),
	}
	for _, dir := range candidates {
		tla := filepath.Join(dir, "StorageDay2.tla")
		cfg := filepath.Join(dir, "StorageDay2.cfg")
		if _, err := os.Stat(tla); err == nil {
			if _, cErr := os.Stat(cfg); cErr == nil {
				return cfg, tla
			}
		}
	}
	t.Fatalf("StorageDay2.tla not found in candidate planning directories %v", candidates)
	return "", ""
}

func assertEverystateStorageConform(t *testing.T, cfgPath, tlaPath, tracePath string) {
	t.Helper()
	cmd := exec.Command("everystate", "conform", "-config", cfgPath, "-trace", tracePath, tlaPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		raw, _ := os.ReadFile(tracePath)
		t.Fatalf("everystate conform failed: %v\n%s\ntrace:\n%s", err, string(out), string(raw))
	}
}

func TestStorageDay2ConformScenarios(t *testing.T) {
	cfgPath, tlaPath := storageDay2TLAPaths(t)

	t.Run("scenario_1_nfs_prefence_default_switch_and_tombstone", func(t *testing.T) {
		ctx := context.Background()
		rec := newStorageDay2TraceRecorder(true)
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoConvergeEng = eng
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     fc,
			PollTimeout:     150 * time.Millisecond,
			LiveSCWaitLimit: 20 * time.Millisecond,
			SingleNode:      true,
			Trace:           rec,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}

		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}

		fc.mu.Lock()
		fc.liveSCs["nfs-nas"] = &StorageClassSummary{
			Name:            "nfs-nas",
			UID:             "sc-uid-nfs-nas",
			ResourceVersion: "1",
			Provisioner:     "nfs.csi.k8s.io",
			Labels:          map[string]string{LabelManagedByArk: "true"},
			Annotations:     map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"},
		}
		fc.mu.Unlock()
		rec.ReconcileInfra()
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}

		rec.CompleteBackendReady("nfs")
		mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)

		if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); err != nil {
			t.Fatal(err)
		}
		rec.ReconcileInfra()

		if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "local-path"}); err != nil {
			t.Fatal(err)
		}
		rec.ReconcileInfra()

		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err != nil {
			t.Fatal(err)
		}
		rec.ReconcileInfra()
		if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
			BackendId: "csi-driver-nfs",
			Enabled:   false,
		}); err != nil {
			t.Fatal(err)
		}
		rec.ReconcileInfra()

		assertEverystateStorageConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})

	t.Run("scenario_2_ha_auto_talos_longhorn_and_rook_ceph", func(t *testing.T) {
		ctx := context.Background()
		rec := newStorageDay2TraceRecorder(false)
		store := cache.NewStore(false)
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "probe-n1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		nowTS := timestamppb.New(time.Now().UTC())
		osDisk := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_HARDDISK_OS", Serial: "OS", SizeBytes: 32 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS}
		d1 := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4", Wwn: "naa.5000c500a1b2c3d4", Serial: "D1", SizeBytes: 100 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}
		d2 := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sdc", StableId: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d5", Wwn: "naa.5000c500a1b2c3d5", Serial: "D2", SizeBytes: 100 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, d1, d2}}}
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Store:           store,
			Engine:          eng,
			FenceClient:     fc,
			ProbeClient:     probe,
			TalosClient:     talos,
			PollTimeout:     150 * time.Millisecond,
			LiveSCWaitLimit: 20 * time.Millisecond,
			SingleNode:      false,
			Trace:           rec,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"],
		}); err != nil {
			t.Fatal(err)
		}

		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: d1.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: d1.SizeBytes,
		}); err != nil {
			t.Fatal(err)
		}
		fc.mu.Lock()
		fc.liveSCs["longhorn-rwx"] = &StorageClassSummary{
			Name:            "longhorn-rwx",
			UID:             "sc-uid-longhorn-rwx",
			ResourceVersion: "1",
			Provisioner:     "driver.longhorn.io",
			Labels:          map[string]string{LabelManagedByArk: "true"},
			Annotations:     map[string]string{AnnotationStorageBackend: "longhorn", AnnotationFluxPrune: "disabled"},
		}
		fc.mu.Unlock()
		rec.ReconcileInfra()
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}
		rec.CompleteBackendReady("longhorn")

		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdc", StableId: d2.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH, PoolName: "ceph-rbd", ExpectedSizeBytes: d2.SizeBytes,
		}); err != nil {
			t.Fatal(err)
		}
		fc.mu.Lock()
		fc.liveSCs["ceph-rbd"] = &StorageClassSummary{
			Name:            "ceph-rbd",
			UID:             "sc-uid-ceph-rbd",
			ResourceVersion: "1",
			Provisioner:     "rook-ceph.rbd.csi.ceph.com",
			Labels:          map[string]string{LabelManagedByArk: "true"},
			Annotations:     map[string]string{AnnotationStorageBackend: "rook-ceph", AnnotationFluxPrune: "disabled"},
		}
		fc.mu.Unlock()
		rec.ReconcileInfra()
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}
		rec.CompleteBackendReady("rook-ceph")
		rec.ReconcileClusters([]string{"id_d2"}, false)

		assertEverystateStorageConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})

	t.Run("scenario_3_pass2_indeterminate_patch_abort_and_clean_recovery", func(t *testing.T) {
		ctx := context.Background()
		rec := newStorageDay2TraceRecorder(true)
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoConvergeEng = eng
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     fc,
			PollTimeout:     150 * time.Millisecond,
			LiveSCWaitLimit: 20 * time.Millisecond,
			SingleNode:      true,
			Trace:           rec,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		rec.onFencePartial = func(pool string) {
			rec.onFencePartial = nil
			rec.SimulateIndeterminatePatchAndRestore(pool)
		}

		pass1Zero := []EndpointScrape{{
			Address: "192.168.200.72:6443", PodUID: "apiserver-uid-1", RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds: 1700000100, ExecutingArkPVCCreate: 0,
				HasFlowControlArkPVCCreate: true, HasFlowControlExempt: true, HasRequestTotal: true, HasRequestTerminations: true, HasProcessStartTime: true,
			},
		}}
		pass2Err := []EndpointScrape{{
			Address: "192.168.200.72:6443", PodUID: "apiserver-uid-1", RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds: 1700000100, IndeterminatePVCWriteTotal: 1,
				HasFlowControlArkPVCCreate: true, HasFlowControlExempt: true, HasRequestTotal: true, HasRequestTerminations: true, HasProcessStartTime: true,
			},
		}}
		fc.scrapesQueue = [][]EndpointScrape{pass1Zero, pass2Err}

		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-nas", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		})
		if !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate, got %v", err)
		}
		rec.ResolveDroppedIndeterminate("nfs-nas")

		assertEverystateStorageConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})
}
