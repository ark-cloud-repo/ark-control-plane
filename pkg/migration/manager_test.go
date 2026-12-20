package migration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func setupMigratorMock(t *testing.T) (*httptest.Server, *map[string]*WireMigrationJob) {
	t.Helper()
	jobs := map[string]*WireMigrationJob{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/discover":
			_ = json.NewEncoder(w).Encode(WireDiscoverResponse{
				VMs: []WireDiscoveredVm{{
					SourceVMID: "2079",
					Name:       "tiny-src",
					NodeName:   "epyc",
					PowerState: "running",
					VCPU:       1,
					MemoryMiB:  512,
					GuestOS:    "linux",
					Disks:      []WireDiscoveredDisk{{DiskID: "scsi0", SizeBytes: 1 << 30, Bootable: true}},
					NICs:       []WireDiscoveredNic{{InterfaceName: "net0", MACAddress: "52:54:00:aa:cc:01"}},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/migrations":
			var req WireCreateMigrationRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			j := &WireMigrationJob{
				ID:                req.ID,
				Name:              req.Name,
				TenantID:          req.TenantID,
				Provider:          req.Provider,
				State:             "delta_sync",
				StateHistory:      []string{"inventory", "base_copy", "delta_sync"},
				SourceVMUntouched: true,
				ReadyForCutover:   true,
				CheckpointVersion: 2,
				Disks:             req.Disks,
			}
			jobs[j.ID] = j
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/migrations/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/")
			if j, ok := jobs[id]; ok {
				_ = json.NewEncoder(w).Encode(j)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cutover"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/cutover")
			j := jobs[id]
			j.State = "virtio_inject"
			j.StateHistory = append(j.StateHistory, "cutover_quiesce", "virtio_inject")
			j.ReadyForCutover = false
			j.CheckpointVersion = 4
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/mark-booted"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/mark-booted")
			j := jobs[id]
			j.State = "completed"
			j.StateHistory = append(j.StateHistory, "cutover_boot", "completed")
			j.SourceVMUntouched = false
			j.CheckpointVersion = 6
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rollback"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/rollback")
			j := jobs[id]
			j.State = "rolled_back"
			j.StateHistory = append(j.StateHistory, "rolled_back")
			j.CheckpointVersion++
			_ = json.NewEncoder(w).Encode(j)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, &jobs
}

func TestMigrationFenceCutoverAndRollbackSafety(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertStoragePool(&arkv1.StoragePool{Name: "local-path", DefaultPool: true})
	store.UpsertVpc(&arkv1.Vpc{Id: "vpc-1", TenantId: "prod", CidrBlock: "10.20.0.0/16"})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-1", TenantId: "prod", VpcId: "vpc-1", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1"})
	store.UpsertNode(&arkv1.Node{Name: "n1", CpuCores: 8, MemoryTotalMib: 16384, Ready: true})

	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	pMgr := plugins.NewManager(plugins.ManagerOptions{Store: store, Engine: eng, StandaloneAutoSettle: true})
	srv, _ := setupMigratorMock(t)
	defer srv.Close()
	pMgr.SetEndpointOverride(PluginID, srv.URL)
	if _, _, err := pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: PluginID}); err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}

	memBackend := images.NewMemoryBackend()
	migMgr := NewManager(ManagerOptions{
		Store:        store,
		Engine:       eng,
		PluginMgr:    pMgr,
		Staging:      memBackend,
		PollInterval: 50 * time.Millisecond,
	})
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	val.SetMigrationFenceChecker(migMgr.IsIdentityFenced)

	job, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "migrated-1",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			EndpointUrl:     "https://192.168.100.11:8006",
			NodeName:        "epyc",
			TokenId:         "svc@pve!tok",
			TokenSecret:     "sec",
			AllowPrivateLan: true,
		},
		NicMappings: []*arkv1.MigrationNicMapping{{
			SourceInterface: "net0",
			MacAddress:      "52:54:00:aa:cc:01",
			TargetSubnetId:  "sub-1",
			StaticIp:        "10.20.1.50",
		}},
	})
	if err != nil {
		t.Fatalf("StartMigration: %v", err)
	}

	conflictSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"nics": []any{map[string]any{
			"subnet_id":   "sub-1",
			"ip_address":  "10.20.1.50",
			"mac_address": "52:54:00:aa:cc:01",
		}},
	})
	ok, _, results, _ := val.ValidateOperationsOrdered(ctx, []*arkv1.TransactionOperation{{
		OperationId: "op-conflict",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod",
		TargetName:  "rogue-vm",
		Spec:        conflictSpec,
	}})
	if ok || results[0].ErrorCode != "MIGRATION_IDENTITY_FENCED" {
		t.Fatalf("expected MIGRATION_IDENTITY_FENCED, got ok=%v res=%+v", ok, results)
	}

	rbJob, _, err := migMgr.RollbackMigration(ctx, "admin", "127.0.0.1", job.Id, "operator abort")
	if err != nil || rbJob.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK {
		t.Fatalf("RollbackMigration: %+v err=%v", rbJob, err)
	}
	if _, fenced := migMgr.IsIdentityFenced("52:54:00:aa:cc:01", "10.20.1.50"); fenced {
		t.Fatalf("expected fence released after rollback")
	}
	if _, stillExists := memBackend.Volumes["mig-"+job.Id+"-disk-0"]; stillExists {
		t.Fatalf("expected staging DataVolume deleted on pre-cutover rollback")
	}

	job2, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "migrated-2",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			EndpointUrl:     "https://192.168.100.11:8006",
			NodeName:        "epyc",
			TokenId:         "svc@pve!tok",
			TokenSecret:     "sec",
			AllowPrivateLan: true,
		},
		NicMappings: []*arkv1.MigrationNicMapping{{
			SourceInterface: "net0",
			MacAddress:      "52:54:00:aa:cc:02",
			TargetSubnetId:  "sub-1",
			StaticIp:        "10.20.1.51",
		}},
	})
	if err != nil {
		t.Fatalf("StartMigration 2: %v", err)
	}
	doneJob, wl, _, err := migMgr.AdvanceMigrationCutover(ctx, "admin", "127.0.0.1", job2.Id)
	if err != nil {
		t.Fatalf("AdvanceMigrationCutover: %v", err)
	}
	if doneJob.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED || doneJob.SourceVmUntouched || wl == nil {
		t.Fatalf("unexpected cutover result: job=%+v wl=%+v", doneJob, wl)
	}
	files, _ := eng.CurrentTreeFiles()
	vmPath, pErr := adapters.ManifestPath("prod", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "migrated-2")
	if pErr != nil {
		t.Fatalf("ManifestPath: %v", pErr)
	}
	if !strings.Contains(string(files[vmPath]), "52:54:00:aa:cc:02") {
		t.Fatalf("expected cutover VM YAML at %s to preserve MAC address, got keys", vmPath)
	}
	if _, _, err := migMgr.RollbackMigration(ctx, "admin", "127.0.0.1", job2.Id, "late rollback"); !errors.Is(err, ErrRollbackUnsafePostCutover) {
		t.Fatalf("expected MIGRATION_ROLLBACK_UNSAFE_POST_CUTOVER, got %v", err)
	}
}

func TestMigrationHardeningStoredSecretMutualExclusionBootWaitAndRestart(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertStoragePool(&arkv1.StoragePool{Name: "local-path", DefaultPool: true})
	store.UpsertVpc(&arkv1.Vpc{Id: "vpc-1", TenantId: "prod", CidrBlock: "10.20.0.0/16"})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-1", TenantId: "prod", VpcId: "vpc-1", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1"})
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	pMgr := plugins.NewManager(plugins.ManagerOptions{Store: store, Engine: eng, StandaloneAutoSettle: true})

	var mu sync.Mutex
	var failMarkBooted bool
	var failRollback bool
	var cutoverEntered = make(chan struct{}, 1)
	var releaseCutover = make(chan struct{})
	jobs := map[string]*WireMigrationJob{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/discover":
			_ = json.NewEncoder(w).Encode(WireDiscoverResponse{
				VMs: []WireDiscoveredVm{{
					SourceVMID: "2079",
					Name:       "tiny-src",
					NodeName:   "epyc",
					PowerState: "running",
					VCPU:       1,
					MemoryMiB:  512,
					Disks:      []WireDiscoveredDisk{{DiskID: "scsi0", SizeBytes: 1 << 30, Bootable: true}},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/migrations":
			var req WireCreateMigrationRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			j := &WireMigrationJob{
				ID:                req.ID,
				Name:              req.Name,
				TenantID:          req.TenantID,
				Provider:          req.Provider,
				State:             "delta_sync",
				StateHistory:      []string{"inventory", "base_copy", "delta_sync"},
				SourceVMUntouched: true,
				ReadyForCutover:   true,
				Disks:             req.Disks,
			}
			mu.Lock()
			jobs[j.ID] = j
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cutover"):
			select {
			case cutoverEntered <- struct{}{}:
			default:
			}
			<-releaseCutover
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/cutover")
			mu.Lock()
			j := jobs[id]
			j.State = "virtio_inject"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/mark-booted"):
			mu.Lock()
			fail := failMarkBooted
			mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "boom"})
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/mark-booted")
			mu.Lock()
			j := jobs[id]
			j.State = "completed"
			j.SourceVMUntouched = false
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(j)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rollback"):
			mu.Lock()
			fail := failRollback
			mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "start failed"})
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/migrations/"), "/rollback")
			mu.Lock()
			j := jobs[id]
			j.State = "rolled_back"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(j)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pMgr.SetEndpointOverride(PluginID, srv.URL)
	if _, _, err := pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{
		Id: PluginID,
		SecretValues: map[string]string{
			"PVE_API_TOKEN_ID":     "svc@pve!tok",
			"PVE_API_TOKEN_SECRET": "top-secret-pve",
			"PVE_ENDPOINT_URL":     "https://192.168.100.11:8006",
		},
	}); err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}

	statePath := filepath.Join(t.TempDir(), "migrations-state.json")
	memBackend := images.NewMemoryBackend()
	migMgr := NewManager(ManagerOptions{
		Store:             store,
		Engine:            eng,
		PluginMgr:         pMgr,
		Staging:           memBackend,
		PollInterval:      40 * time.Millisecond,
		StatePath:         statePath,
		WaitForTargetBoot: true,
	})

	if _, err := migMgr.DiscoverSourceVms(ctx, &arkv1.DiscoverSourceVmsRequest{
		Source: &arkv1.MigrationEndpointAuth{
			Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			UseStoredPluginSecret: true,
			EndpointUrl:           "https://evil.example.com:8006",
			AllowPrivateLan:       true,
		},
	}); !errors.Is(err, ErrInvalidMigrationRequest) {
		t.Fatalf("expected endpoint override rejection, got %v", err)
	}

	if _, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "bad-nbds",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbds://192.168.100.11:10809/disk0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			UseStoredPluginSecret: true,
			AllowPrivateLan:       true,
		},
	}); !errors.Is(err, ErrInvalidMigrationRequest) {
		t.Fatalf("expected nbds rejection before DV creation, got %v", err)
	}
	if len(memBackend.Volumes) != 0 {
		t.Fatalf("expected zero staging DVs created on invalid start")
	}

	job, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "race-vm",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			UseStoredPluginSecret: true,
			AllowPrivateLan:       true,
		},
		NicMappings: []*arkv1.MigrationNicMapping{{
			SourceInterface: "net0",
			MacAddress:      "52:54:00:aa:ee:01",
			TargetSubnetId:  "sub-1",
			StaticIp:        "10.20.1.77",
		}},
	})
	if err != nil {
		t.Fatalf("StartMigration: %v", err)
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile statePath: %v", err)
	}
	if strings.Contains(string(rawState), "top-secret-pve") {
		t.Fatalf("secret leaked into persisted migration state")
	}

	migMgr2 := NewManager(ManagerOptions{
		Store:             store,
		Engine:            eng,
		PluginMgr:         pMgr,
		Staging:           memBackend,
		PollInterval:      40 * time.Millisecond,
		StatePath:         statePath,
		WaitForTargetBoot: true,
	})
	if err := migMgr2.RehydrateFromDiskAndGit(ctx); err != nil {
		t.Fatalf("RehydrateFromDiskAndGit: %v", err)
	}
	if _, fenced := migMgr2.IsIdentityFenced("52:54:00:aa:ee:01", "10.20.1.77"); !fenced {
		t.Fatalf("expected fence restored after restart")
	}

	mu.Lock()
	failMarkBooted = true
	mu.Unlock()
	cutErrCh := make(chan error, 1)
	go func() {
		_, _, _, cErr := migMgr2.AdvanceMigrationCutover(ctx, "admin", "127.0.0.1", job.Id)
		cutErrCh <- cErr
	}()
	select {
	case <-cutoverEntered:
	case earlyErr := <-cutErrCh:
		t.Fatalf("cutover returned before reaching migrator: %v", earlyErr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for cutover to reach migrator")
	}
	if _, _, err := migMgr2.RollbackMigration(ctx, "admin", "127.0.0.1", job.Id, "racing rb"); !errors.Is(err, ErrCutoverPrecondition) {
		t.Fatalf("expected concurrent rollback rejected while cutover in flight, got %v", err)
	}
	close(releaseCutover)
	if err := <-cutErrCh; err != nil {
		t.Fatalf("expected cutover to enter CUTOVER_BOOT while waiting for ready VM, got %v", err)
	}
	afterCut, _ := migMgr2.GetMigration(job.Id)
	if afterCut.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT {
		t.Fatalf("expected CUTOVER_BOOT while VM not RUNNING, got %v", afterCut.Phase)
	}

	wl, _ := store.GetWorkload("prod", "race-vm")
	wl.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
	store.UpsertWorkload(wl)
	mu.Lock()
	failMarkBooted = false
	mu.Unlock()

	completed := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := migMgr2.GetMigration(job.Id)
		if cur.Phase == arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED {
			completed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !completed {
		final, _ := migMgr2.GetMigration(job.Id)
		t.Fatalf("expected poller to finalize CUTOVER_BOOT -> COMPLETED, got %v", final.Phase)
	}

	jobRB, _, err := migMgr2.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "rb-retry-vm",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			UseStoredPluginSecret: true,
			AllowPrivateLan:       true,
		},
		NicMappings: []*arkv1.MigrationNicMapping{{
			SourceInterface: "net0",
			MacAddress:      "52:54:00:aa:ee:02",
			TargetSubnetId:  "sub-1",
			StaticIp:        "10.20.1.78",
		}},
	})
	if err != nil {
		t.Fatalf("StartMigration rb-retry-vm: %v", err)
	}
	mu.Lock()
	failRollback = true
	mu.Unlock()
	if _, _, err := migMgr2.RollbackMigration(ctx, "admin", "127.0.0.1", jobRB.Id, "try rb"); err == nil {
		t.Fatalf("expected rollback failure when migrator returns 502")
	}
	if _, fenced := migMgr2.IsIdentityFenced("52:54:00:aa:ee:02", "10.20.1.78"); !fenced {
		t.Fatalf("expected fence retained after failed rollback")
	}
	mu.Lock()
	failRollback = false
	mu.Unlock()
	rbDone, _, err := migMgr2.RollbackMigration(ctx, "admin", "127.0.0.1", jobRB.Id, "retry rb")
	if err != nil || rbDone.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK {
		t.Fatalf("expected retry rollback to succeed, got job=%+v err=%v", rbDone, err)
	}
	if _, fenced := migMgr2.IsIdentityFenced("52:54:00:aa:ee:02", "10.20.1.78"); fenced {
		t.Fatalf("expected fence released after successful rollback")
	}

	jobCollide, _, err := migMgr2.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
		TenantId:          "prod",
		TargetVmName:      "vm-collide",
		SourceVmId:        "2079",
		TargetStoragePool: "local-path",
		NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
		Source: &arkv1.MigrationEndpointAuth{
			Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			UseStoredPluginSecret: true,
			AllowPrivateLan:       true,
		},
		NicMappings: []*arkv1.MigrationNicMapping{{
			SourceInterface: "net0",
			MacAddress:      "52:54:00:aa:ee:03",
			TargetSubnetId:  "sub-1",
			StaticIp:        "10.20.1.79",
		}},
	})
	if err != nil {
		t.Fatalf("StartMigration vm-collide: %v", err)
	}
	collidePath, pErr := adapters.ManifestPath("prod", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-collide")
	if pErr != nil {
		t.Fatalf("ManifestPath vm-collide: %v", pErr)
	}
	sentinel := []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: vm-collide\n")
	if _, _, _, cErr := eng.CommitWithLeaseCheck(ctx, "other", "127.0.0.1", "prod", "", "preexisting", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
		return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: collidePath, Content: sentinel}}}, nil
	}); cErr != nil {
		t.Fatalf("seed colliding manifest: %v", cErr)
	}
	if _, _, _, err := migMgr2.AdvanceMigrationCutover(ctx, "admin", "127.0.0.1", jobCollide.Id); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on in-lease existing VM collision, got %v", err)
	}
	filesAfter, _ := eng.CurrentTreeFiles()
	if string(filesAfter[collidePath]) != string(sentinel) {
		t.Fatalf("existing VM manifest at %s was overwritten", collidePath)
	}
}
