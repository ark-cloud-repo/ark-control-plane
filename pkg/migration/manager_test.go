package migration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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
		Source: &arkv1.MigrationEndpointAuth{
			Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			EndpointUrl:     "https://192.168.100.11:8006",
			NodeName:        "epyc",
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
		Source: &arkv1.MigrationEndpointAuth{
			Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
			EndpointUrl:     "https://192.168.100.11:8006",
			NodeName:        "epyc",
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
