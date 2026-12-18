package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"net/http/httptest"
)

func TestRollbackRefusesToOverwriteSubsequentTargetCommit(t *testing.T) {
	ctx := context.Background()
	srv, ts, _, eng := newPhase5HarnessWithServer(t)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-conflict",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-conf-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-conflict",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-conflict", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("commit vm-conflict: %v", err)
	}
	c1Rev := c1Resp.Msg.Receipt.Revision.Id
	syncer := k8s.NewClusterSyncer(nil, srv.store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-conflict", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-conflict", "vmi-conflict-1", "Running", []string{"10.20.1.151"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	var failedBatchID string
	var hookMu sync.Mutex
	srv.BatchWatchdog().SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			hookMu.Lock()
			failedBatchID = rec.BatchID
			hookMu.Unlock()
		},
	})
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-conflict to vcpu=4",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-conf-u1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-conflict",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-conflict", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("commit update vm-conflict: %v", err)
	}

	newerManifest, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-conflict", map[string]any{
		"id": "vm-conflict", "vcpu": 8, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest newer: %v", err)
	}
	targetPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-conflict")
	if _, _, err := eng.CommitBundle(ctx, "operator@ark", "127.0.0.1", "prod-core", "Out-of-band operator update vcpu=8", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: targetPath, Content: newerManifest},
	}); err != nil {
		t.Fatalf("CommitBundle out-of-band: %v", err)
	}

	if err := srv.BatchWatchdog().TriggerBatchFatalRollback(failedBatchID); err != nil {
		t.Fatalf("TriggerBatchFatalRollback: %v", err)
	}
	if _, err := srv.BatchWatchdog().CompleteRuntimeBatchRollback(ctx, failedBatchID); !errors.Is(err, watchdog.ErrRollbackTargetDiverged) {
		t.Fatalf("expected ErrRollbackTargetDiverged, got %v", err)
	}
	if _, phase, ok := srv.BatchWatchdog().ActiveBatch(failedBatchID); !ok || phase != "RollbackConflict" {
		t.Fatalf("expected phase RollbackConflict, got (%q, %v)", phase, ok)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	parsed, err := adapters.ParseManifest(files[targetPath])
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if vcpu, _ := parsed.Spec["vcpu"].(int); vcpu != 8 {
		if fv, _ := parsed.Spec["vcpu"].(float64); int(fv) != 8 {
			t.Fatalf("expected subsequent vcpu=8 manifest preserved, got %+v", parsed.Spec["vcpu"])
		}
	}
}

type testRetryLease struct {
	mu      sync.Mutex
	failErr error
}

func (l *testRetryLease) Acquire(_ context.Context) error {
	l.mu.Lock()
	err := l.failErr
	l.mu.Unlock()
	return err
}

func (l *testRetryLease) Release(_ context.Context) error {
	return nil
}

func TestStandaloneModeCreateRewireDeleteCleansUpIPs(t *testing.T) {
	ctx := context.Background()
	srv, ts, store, eng := newPhase5HarnessWithServer(t)
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	patchBayClient := arkv1connect.NewPatchBayServiceClient(ts.Client(), ts.URL)

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-standalone-a",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-a",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("create vm-standalone-a: %v", err)
	}
	if _, taken := store.HasIP("10.20.1.161"); !taken {
		t.Fatal("expected 10.20.1.161 reserved after create")
	}
	if unsettled, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
		t.Fatalf("expected 0 unsettled batches in standalone mode after create, got (%d, %v)", len(unsettled), err)
	}

	if _, err := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
		TenantId:       "prod-core",
		WorkloadId:     "vm-standalone-a",
		NicName:        "eth0",
		TargetSubnetId: "subnet-db",
		IpAddress:      "10.20.2.161",
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
	})); err != nil {
		t.Fatalf("rewire vm-standalone-a: %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.161"); taken {
		t.Fatalf("expected old IP 10.20.1.161 released in standalone mode after rewire, held by %s", owner)
	}
	if _, taken := store.HasIP("10.20.2.161"); !taken {
		t.Fatal("expected new IP 10.20.2.161 reserved after rewire")
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Reuse freed 10.20.1.161 for vm-standalone-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-b",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("reuse freed IP 10.20.1.161 failed: %v", err)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Delete vm-standalone-a",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-del-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-a",
			},
		},
	})); err != nil {
		t.Fatalf("delete vm-standalone-a: %v", err)
	}
	if owner, taken := store.HasIP("10.20.2.161"); taken {
		t.Fatalf("expected 10.20.2.161 released in standalone mode after delete, held by %s", owner)
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.2.161 for vm-standalone-c",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-c",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-c",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-c", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-db", "ip_address": "10.20.2.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("reuse freed IP 10.20.2.161 failed: %v", err)
	}
	if unsettled, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
		t.Fatalf("expected 0 unsettled batches in standalone mode at end, got (%d, %v)", len(unsettled), err)
	}
}

func TestRollbackRetriesTransientFailureAndPreservesIPLocks(t *testing.T) {
	ctx := context.Background()

	t.Run("transient_commit_failure_recovers_on_retry", func(t *testing.T) {
		srv, ts, _, eng := newPhase5HarnessWithServer(t)
		srv.BatchWatchdog().SetRollbackRetryPolicy(3, 5*time.Millisecond)
		var batchID string
		var mu sync.Mutex
		srv.BatchWatchdog().SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				batchID = rec.BatchID
				mu.Unlock()
			},
		})
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
		resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-retry-a",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-a",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-a",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.171"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("commit vm-retry-a: %v", err)
		}
		commitRev := resp.Msg.Receipt.Revision.Id
		syncer := k8s.NewClusterSyncer(nil, srv.store, "")
		syncer.SetBatchObserver(srv.BatchWatchdog())

		eng.InjectNextCommitError(errors.New("transient git lease timeout"))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+commitRev, false, true, "ApplyFailed"))

		if _, phase, ok := srv.BatchWatchdog().ActiveBatch(batchID); !ok || phase != "RollingBackRuntime" {
			t.Fatalf("expected RollingBackRuntime after automatic retry, got (%q, %v)", phase, ok)
		}
		attempts, lastErr, ok := srv.BatchWatchdog().RollbackStatus(batchID)
		if !ok || attempts != 1 || !strings.Contains(lastErr, "transient git lease timeout") {
			t.Fatalf("expected attempts=1 and recorded transient error, got (%d, %q, %v)", attempts, lastErr, ok)
		}
	})

	t.Run("exhausted_retries_keep_restoring_phase_and_ip_locks", func(t *testing.T) {
		lease := &testRetryLease{}
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), lease)
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		bw.SetRollbackRetryPolicy(2, 5*time.Millisecond)
		var mu sync.Mutex
		var lastBatchID string
		bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				lastBatchID = rec.BatchID
				mu.Unlock()
			},
		})
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog: bw,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		seedResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-retry-b",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-b1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-b",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.172"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("create vm-retry-b: %v", err)
		}
		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-retry-b", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-retry-b", "vmi-rb-1", "Running", []string{"10.20.1.172"}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+seedResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		updResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Update vm-retry-b IP to 10.20.1.173",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-b2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-b",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.173"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("update vm-retry-b: %v", err)
		}
		updRev := updResp.Msg.Receipt.Revision.Id
		updBatchID := lastBatchID

		lease.mu.Lock()
		lease.failErr = errors.New("persistent etcd lease outage")
		lease.mu.Unlock()

		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+seedResp.Msg.Receipt.Revision.Id, "main@sha1:"+updRev, false, true, "ApplyFailed"))

		if _, phase, ok := bw.ActiveBatch(updBatchID); !ok || phase != "Restoring" {
			t.Fatalf("expected phase Restoring when retries exhausted, got (%q, %v)", phase, ok)
		}
		attempts, lastErr, ok := bw.RollbackStatus(updBatchID)
		if !ok || attempts != 2 || !strings.Contains(lastErr, "persistent etcd lease outage") {
			t.Fatalf("expected attempts=2 with persistent error recorded, got (%d, %q, %v)", attempts, lastErr, ok)
		}
		if _, okOld := store.HasIP("10.20.1.172"); !okOld {
			t.Fatal("expected prior IP 10.20.1.172 still locked when rollback retries fail")
		}
		if _, okNew := store.HasIP("10.20.1.173"); !okNew {
			t.Fatal("expected new IP 10.20.1.173 still locked when rollback retries fail")
		}
	})
}

func TestConcurrentSameWorkloadSameIPReservationIsolation(t *testing.T) {
	ctx := context.Background()

	t.Run("overlapping_same_workload_rejected_and_winner_ip_preserved", func(t *testing.T) {
		lease := newBlockingRollbackLease()
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), lease)
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog: bw,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		lease.ArmBlockNext()
		req1ErrCh := make(chan error, 1)
		go func() {
			req1 := connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "First create vm-iso-1 at 10.20.1.181",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-iso-1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-iso-1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-iso-1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
						}),
					},
				},
			})
			req1.Header().Set("Authorization", "Bearer user:alice@ark.io")
			_, cErr := txClient.CommitTransaction(ctx, req1)
			req1ErrCh <- cErr
		}()

		<-lease.acquireCalled

		req2 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Overlapping create vm-iso-1 at 10.20.1.181",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-iso-2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-iso-1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-iso-1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
					}),
				},
			},
		})
		req2.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, req2); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected overlapping same-workload req2 CodeAlreadyExists, got %v", err)
		}

		req3 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Rival create vm-iso-rival at 10.20.1.181",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-iso-3",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-iso-rival",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-iso-rival", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
					}),
				},
			},
		})
		req3.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, req3); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected rival req3 CodeAlreadyExists, got %v", err)
		}

		close(lease.unblockCh)
		if err := <-req1ErrCh; err != nil {
			t.Fatalf("winner req1 failed: %v", err)
		}
		if owner, taken := store.HasIP("10.20.1.181"); !taken || owner != "vm-iso-1" {
			t.Fatalf("expected 10.20.1.181 held by vm-iso-1, got (%q, %v)", owner, taken)
		}

		req4 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Post-commit rival vm-iso-rival-2 at 10.20.1.181",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-iso-4",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-iso-rival-2",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-iso-rival-2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
					}),
				},
			},
		})
		req4.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, req4); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected post-commit rival req4 CodeAlreadyExists, got %v", err)
		}
	})

	t.Run("abort_after_commit_is_noop", func(t *testing.T) {
		store := cache.NewStore(true)
		res, err := store.ReserveBatchIPs([]cache.IPClaim{{IP: "10.20.1.189", OwnerID: "vm-iso-keep"}}, nil)
		if err != nil {
			t.Fatalf("ReserveBatchIPs: %v", err)
		}
		store.CommitBatchReservation(res)
		store.AbortBatchReservation(res)
		if owner, taken := store.HasIP("10.20.1.189"); !taken || owner != "vm-iso-keep" {
			t.Fatalf("expected 10.20.1.189 retained after Commit+Abort, got (%q, %v)", owner, taken)
		}
	})
}

type handoffTestStagedObserver struct {
	mu          sync.Mutex
	lastBatchID string
	hookFired   bool
	onCommit    func(batchID string)
}

func (o *handoffTestStagedObserver) OnCompileGhostIntent(string, string, string, string, []*arkv1.TransactionOperation) {
}
func (o *handoffTestStagedObserver) OnValidateGhostBlueprint(string, string, []*arkv1.TransactionOperation) {
}
func (o *handoffTestStagedObserver) OnRevalidateGhostDraft(string, string, []*arkv1.TransactionOperation) {
}
func (o *handoffTestStagedObserver) OnRejectGhostWithoutID(string, []*arkv1.TransactionOperation) {
}
func (o *handoffTestStagedObserver) OnConfirmGhostBeginCommit(string) {
}
func (o *handoffTestStagedObserver) OnStartImmediateOp(string, []*arkv1.TransactionOperation, string) {
}
func (o *handoffTestStagedObserver) OnSubmitStagedCart(string, []*arkv1.TransactionOperation, string) {
}
func (o *handoffTestStagedObserver) OnAcquireOpLock(string, string, *cache.BatchReservation, []*arkv1.TransactionOperation) {
}
func (o *handoffTestStagedObserver) OnAbortLockConflict(string, string) {
}
func (o *handoffTestStagedObserver) OnAcquireGitLease(string) {
}
func (o *handoffTestStagedObserver) OnStaleHead(string) {
}
func (o *handoffTestStagedObserver) OnAbortGitCommitFailure(string) {
}
func (o *handoffTestStagedObserver) OnPostCommitCrashBeforeWatchdog(string) {
}
func (o *handoffTestStagedObserver) OnCommitBatchUnderLease(batchID, _ string, _ []*arkv1.TransactionOperation) {
	o.mu.Lock()
	o.lastBatchID = batchID
	fn := o.onCommit
	if fn != nil {
		o.hookFired = true
	}
	o.mu.Unlock()
	if fn != nil {
		fn(batchID)
	}
}

func TestPriorPodDeleteDuringCommitToWatchdogHandoffPreservesReplacementIP(t *testing.T) {
	ctx := context.Background()

	t.Run("prior_pod_delete_during_commit_handoff_preserves_new_and_prior_ips", func(t *testing.T) {
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		obs := &handoffTestStagedObserver{}
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog:  bw,
			StagedObserver: obs,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		c1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create pod-handoff at 10.20.1.71",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-handoff-create",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
					TenantId:    "prod-core",
					TargetName:  "pod-handoff",
					Spec: makeStruct(t, map[string]any{
						"id": "pod-handoff", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		c1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, c1Req); err != nil {
			t.Fatalf("initial CommitTransaction failed: %v", err)
		}

		obs.mu.Lock()
		initialBatchID := obs.lastBatchID
		obs.mu.Unlock()
		bw.OnWorkloadObserved(ctx, watchdog.WorkloadObservation{
			TenantID: "prod-core",
			Name:     "pod-handoff",
			OwnerID:  "pod-handoff",
			Kind:     arkv1.ResourceKind_RESOURCE_KIND_POD,
			Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
			LiveIPs:  []string{"10.20.1.71"},
		})
		if err := bw.SettleBatchReconcileSucceeded(ctx, initialBatchID); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded(%s): %v", initialBatchID, err)
		}
		owner1, taken := store.HasIP("10.20.1.71")
		if !taken || owner1 == "" {
			t.Fatalf("expected 10.20.1.71 locked after initial create, got (%q, %v)", owner1, taken)
		}

		var handoffErr string
		obs.mu.Lock()
		obs.onCommit = func(batchID string) {
			if _, _, active := bw.ActiveBatch(batchID); active {
				handoffErr = "expected batch unregistered during OnCommitBatchUnderLease handoff window"
				return
			}
			syncer.HandlePodDelete(&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"name":        "pod-handoff",
					"namespace":   "prod-core",
					"annotations": map[string]any{"ark.cloud/resource-id": owner1},
					"labels":      map[string]any{"ark.io/tenant": "prod-core"},
				},
			}})
			store.ReleaseUnprotectedWorkloadIPs(owner1, "pod-handoff", bw.IsIPHeldByActiveBatch)
			if o, ok := store.HasIP("10.20.1.72"); !ok || o == "" {
				handoffErr = "replacement IP 10.20.1.72 released during handoff window"
				return
			}
			if o, ok := store.HasIP("10.20.1.71"); !ok || o == "" {
				handoffErr = "prior IP 10.20.1.71 released during handoff window"
				return
			}
		}
		obs.mu.Unlock()

		uReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Update pod-handoff IP to 10.20.1.72",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-handoff-update",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
					TenantId:    "prod-core",
					TargetName:  "pod-handoff",
					Spec: makeStruct(t, map[string]any{
						"id": "pod-handoff", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
					}),
				},
			},
		})
		uReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, uReq); err != nil {
			t.Fatalf("update CommitTransaction failed: %v", err)
		}

		obs.mu.Lock()
		fired := obs.hookFired
		updateBatchID := obs.lastBatchID
		obs.mu.Unlock()
		if !fired {
			t.Fatal("expected OnCommitBatchUnderLease hook to fire")
		}
		if handoffErr != "" {
			t.Fatal(handoffErr)
		}
		if _, phase, active := bw.ActiveBatch(updateBatchID); !active || phase == "" {
			t.Fatalf("expected active watchdog batch %s after CommitTransaction, got (%q, %v)", updateBatchID, phase, active)
		}
		if !bw.IsIPHeldByActiveBatch("10.20.1.72") {
			t.Fatal("expected IsIPHeldByActiveBatch true for 10.20.1.72")
		}
		if !bw.IsIPHeldByActiveBatch("10.20.1.71") {
			t.Fatal("expected IsIPHeldByActiveBatch true for 10.20.1.71")
		}
		if _, ok := store.HasIP("10.20.1.72"); !ok {
			t.Fatal("expected 10.20.1.72 locked after handoff")
		}
		if _, ok := store.HasIP("10.20.1.71"); !ok {
			t.Fatal("expected 10.20.1.71 locked after handoff")
		}

		rivalNew := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Rival new IP 10.20.1.72",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-rival-new",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
					TenantId:    "prod-core",
					TargetName:  "pod-rival-new",
					Spec: makeStruct(t, map[string]any{
						"id": "pod-rival-new", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
					}),
				},
			},
		})
		rivalNew.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, rivalNew); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected rival new IP CodeAlreadyExists, got %v", err)
		}

		rivalOld := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Rival old IP 10.20.1.71",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-rival-old",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
					TenantId:    "prod-core",
					TargetName:  "pod-rival-old",
					Spec: makeStruct(t, map[string]any{
						"id": "pod-rival-old", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		rivalOld.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, rivalOld); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected rival old IP CodeAlreadyExists, got %v", err)
		}
	})

	t.Run("concurrent_epoch_retry_across_register_handoff_preserves_ip", func(t *testing.T) {
		store := cache.NewStore(true)
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		bw := watchdog.NewBatchWatchdog(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), nil)
		if err := store.ReserveIP("10.20.1.195", "pod-race"); err != nil {
			t.Fatalf("ReserveIP: %v", err)
		}

		calls := 0
		store.ReleaseUnprotectedWorkloadIPs("pod-race", "pod-race", func(ip string) bool {
			calls++
			if calls == 1 {
				res, rErr := store.ReserveBatchIPs(
					[]cache.IPClaim{{IP: "10.20.1.196", OwnerID: "pod-race"}},
					[]cache.IPClaim{{IP: "10.20.1.195", OwnerID: "pod-race"}},
				)
				if rErr != nil {
					t.Fatalf("ReserveBatchIPs: %v", rErr)
				}
				rec := watchdog.PendingBatchRecord{
					BatchID:  "batch-epoch-race",
					TenantID: "prod-core",
					Members: []watchdog.BatchMember{
						{
							OperationID: "op-epoch-race",
							TenantID:    "prod-core",
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
							Name:        "pod-race",
							OwnerID:     "pod-race",
							Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
							IP:          "10.20.1.196",
							PriorIP:     "10.20.1.195",
						},
					},
				}
				if err := bw.RegisterCommittedBatch(rec, res); err != nil {
					t.Fatalf("RegisterCommittedBatch: %v", err)
				}
				return false
			}
			return bw.IsIPHeldByActiveBatch(ip)
		})

		if calls < 2 {
			t.Fatalf("expected epoch-retry to recheck isProtected at least twice, got %d", calls)
		}
		if owner, taken := store.HasIP("10.20.1.195"); !taken || owner != "pod-race" {
			t.Fatalf("expected prior IP 10.20.1.195 preserved for pod-race, got (%q, %v)", owner, taken)
		}
		if owner, taken := store.HasIP("10.20.1.196"); !taken || owner != "pod-race" {
			t.Fatalf("expected new IP 10.20.1.196 preserved for pod-race, got (%q, %v)", owner, taken)
		}
	})
}

func TestPriorSettleWhileOverlappingRequestAbortsReleasesRetiredIP(t *testing.T) {
	ctx := context.Background()
	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	var batchMu sync.Mutex
	var lastBatchID string
	bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			batchMu.Lock()
			lastBatchID = rec.BatchID
			batchMu.Unlock()
		},
	})
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog: bw,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-def-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 CommitTransaction: %v", err)
	}
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-def-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

	swapResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-def-swap",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap CommitTransaction: %v", err)
	}
	swapRev := swapResp.Msg.Receipt.Revision.Id
	batchMu.Lock()
	swapBatchID := lastBatchID
	batchMu.Unlock()

	lease.ArmBlockAndFailNext(errors.New("simulated git lease outage"))
	req2ErrCh := make(chan error, 1)
	go func() {
		_, rErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Overlapping update back to 10.20.1.71",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-def-req2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		}))
		req2ErrCh <- rErr
	}()

	<-lease.acquireCalled

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-def-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-def-1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+swapRev, "", true, false, "ReconciliationSucceeded"))

	if _, phase, ok := bw.ActiveBatch(swapBatchID); !ok || phase != "Done" {
		t.Fatalf("expected batch-swap to settle Done while req2 holds lease, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 protected until req2 aborts, got (%q, %v)", owner, taken)
	}

	close(lease.unblockCh)
	if rErr := <-req2ErrCh; rErr == nil || connect.CodeOf(rErr) != connect.CodeInternal {
		t.Fatalf("expected req2 lease abort CodeInternal, got %v", rErr)
	}

	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired IP 10.20.1.71 released after req2 aborted, still held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
	}

	reuseResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.1.71 for vm-r2",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-def-reuse",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("expected reuse of freed IP 10.20.1.71 to succeed, got %v", err)
	}
	if reuseResp.Msg.GetReceipt().GetRevision().GetId() == "" {
		t.Fatal("expected revision receipt for vm-r2 reuse")
	}
}

func TestRealRPCOverlappingUpdatesOutOfOrderSettleReleasesInitialIP(t *testing.T) {
	runCase := func(t *testing.T, iter int) {
		t.Helper()
		ctx := context.Background()
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"

		newHarness := func(tag string) (string, *gitengine.Engine, *cache.Store, *watchdog.BatchWatchdog, *k8s.ClusterSyncer, arkv1connect.TransactionServiceClient, func() string) {
			repoDir := filepath.Join(t.TempDir(), tag+".git")
			eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare %s: %v", tag, err)
			}
			store := cache.NewStore(true)
			if err := store.Seed(ctx, eng); err != nil {
				t.Fatalf("Seed %s: %v", tag, err)
			}
			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
			var mu sync.Mutex
			var lastID string
			bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
				OnRegister: func(rec watchdog.PendingBatchRecord) {
					mu.Lock()
					lastID = rec.BatchID
					mu.Unlock()
				},
			})
			syncer := k8s.NewClusterSyncer(nil, store, "")
			syncer.SetBatchObserver(bw)
			srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
				BatchWatchdog: bw,
			})
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)
			return repoDir, eng, store, bw, syncer, arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL), func() string {
				mu.Lock()
				defer mu.Unlock()
				return lastID
			}
		}

		restartServer := func(t *testing.T, repoDir string) (*gitengine.Engine, *cache.Store, *watchdog.BatchWatchdog, arkv1connect.TransactionServiceClient) {
			t.Helper()
			eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare restart %s: %v", repoDir, err)
			}
			store2 := cache.NewStore(true)
			val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
			bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
			recovered, err := bw2.RecoverPendingBatches(ctx)
			if err != nil {
				t.Fatalf("iter %d RecoverPendingBatches: %v", iter, err)
			}
			if recovered != 0 {
				t.Fatalf("iter %d expected 0 active recovered batches after superseding settle, got %d", iter, recovered)
			}
			if err := store2.Seed(ctx, eng2); err != nil {
				t.Fatalf("Seed restart: %v", err)
			}
			if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
				store2.SyncFromGitTree(files, nil)
			}
			srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
				BatchWatchdog: bw2,
			})
			ts2 := httptest.NewServer(srv2.Handler())
			t.Cleanup(ts2.Close)
			return eng2, store2, bw2, arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)
		}

		{
			repoDir, eng, store, bw, syncer, txClient, getLastBatch := newHarness("3ip")
			c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Create vm-r1 at A",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-c1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d create: %v", iter, err)
			}
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-1", "Running", []string{ipA}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

			u1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update vm-r1 A->B",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d u1: %v", iter, err)
			}
			_ = u1Resp
			b1ID := getLastBatch()
			if _, phase, ok := bw.ActiveBatch(b1ID); !ok || phase != "Monitoring" {
				t.Fatalf("iter %d expected b1 Monitoring, got (%q, %v)", iter, phase, ok)
			}

			u2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update vm-r1 B->C",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-u2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d u2: %v", iter, err)
			}
			b2ID := getLastBatch()
			b2Rev := u2Resp.Msg.Receipt.Revision.Id

			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+b2Rev, "", true, false, "ReconciliationSucceeded"))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3", "Running", []string{ipC}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-1", "Succeeded", nil))

			if _, phase, ok := bw.ActiveBatch(b2ID); !ok || phase != "Done" {
				t.Fatalf("iter %d expected b2 Done first, got (%q, %v)", iter, phase, ok)
			}
			if _, phase, ok := bw.ActiveBatch(b1ID); !ok || phase == "Done" {
				t.Fatalf("iter %d expected b1 still unsettled in Monitoring before restart, got (%q, %v)", iter, phase, ok)
			}
			unsettledBefore, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != b1ID {
				t.Fatalf("iter %d expected only %s unsettled in Git before restart, got (%+v, %v)", iter, b1ID, unsettledBefore, err)
			}
			if owner, taken := store.HasIP(ipA); taken {
				t.Fatalf("iter %d: expected %s freed immediately after b2 settled, held by %q", iter, ipA, owner)
			}
			if owner, taken := store.HasIP(ipB); taken {
				t.Fatalf("iter %d: expected %s freed immediately after b2 settled, held by %q", iter, ipB, owner)
			}
			if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d: expected %s held for vm-r1, got (%q, %v)", iter, ipC, owner, taken)
			}

			eng2, store2, bw2, txClient2 := restartServer(t, repoDir)
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("iter %d expected 0 unsettled batches after restart recovery, got (%+v, %v)", iter, unsettledAfter, err)
			}
			if owner, taken := store2.HasIP(ipA); taken {
				t.Fatalf("iter %d: retired %s re-reserved after restart by %q", iter, ipA, owner)
			}
			if owner, taken := store2.HasIP(ipB); taken {
				t.Fatalf("iter %d: retired %s re-reserved after restart by %q", iter, ipB, owner)
			}
			if bw2.IsIPHeldByActiveBatch(ipA) || bw2.IsIPHeldByActiveBatch(ipB) {
				t.Fatalf("iter %d: active batch still holding retired IP after restart", iter)
			}
			if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d: expected %s retained after restart, got (%q, %v)", iter, ipC, owner, taken)
			}

			for idx, reuseIP := range []string{ipA, ipB} {
				vmName := "vm-r2"
				if idx == 1 {
					vmName = "vm-r3"
				}
				reuseResp, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Reuse freed " + reuseIP + " after restart for " + vmName,
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-oo-reuse-" + vmName,
							Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  vmName,
							Spec: makeStruct(t, map[string]any{
								"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
							}),
						},
					},
				}))
				if err != nil {
					t.Fatalf("iter %d post-restart reuse %s for %s failed: %v", iter, reuseIP, vmName, err)
				}
				if reuseResp.Msg.GetReceipt().GetRevision().GetId() == "" {
					t.Fatalf("iter %d expected revision receipt for reuse %s", iter, reuseIP)
				}
			}
		}

		{
			repoDir, eng, store, bw, syncer, txClient, getLastBatch := newHarness("2ip-bounce")
			c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Create vm-r1 at A",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-2c1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d bounce create: %v", iter, err)
			}
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-b1", "Running", []string{ipA}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

			if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update vm-r1 A->B",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-2u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			})); err != nil {
				t.Fatalf("iter %d bounce u1: %v", iter, err)
			}
			b1ID := getLastBatch()

			u2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update vm-r1 B->A",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-2u2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d bounce u2: %v", iter, err)
			}
			b2ID := getLastBatch()
			b2Rev := u2Resp.Msg.Receipt.Revision.Id

			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+b2Rev, "", true, false, "ReconciliationSucceeded"))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-b1-recheck", "Running", []string{ipA}))

			if _, phase, ok := bw.ActiveBatch(b2ID); !ok || phase != "Done" {
				t.Fatalf("iter %d bounce expected b2 Done first, got (%q, %v)", iter, phase, ok)
			}
			if _, phase, ok := bw.ActiveBatch(b1ID); !ok || phase == "Done" {
				t.Fatalf("iter %d bounce expected b1 unsettled before restart, got (%q, %v)", iter, phase, ok)
			}
			unsettledBounce, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(unsettledBounce) != 1 || unsettledBounce[0].BatchID != b1ID {
				t.Fatalf("iter %d bounce expected only %s unsettled before restart, got (%+v, %v)", iter, b1ID, unsettledBounce, err)
			}
			if owner, taken := store.HasIP(ipB); taken {
				t.Fatalf("iter %d bounce expected retired %s freed before restart, held by %q", iter, ipB, owner)
			}

			eng2, store2, _, txClient2 := restartServer(t, repoDir)
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("iter %d bounce expected 0 unsettled batches after restart, got (%+v, %v)", iter, unsettledAfter, err)
			}
			if owner, taken := store2.HasIP(ipB); taken {
				t.Fatalf("iter %d bounce retired %s re-reserved after restart by %q", iter, ipB, owner)
			}
			if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d bounce expected restored %s retained after restart, got (%q, %v)", iter, ipA, owner, taken)
			}
			if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Reuse freed B after bounce restart",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-oo-2ip-reuse",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r2",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			})); err != nil {
				t.Fatalf("iter %d bounce post-restart reuse %s failed: %v", iter, ipB, err)
			}
		}
	}

	for iter := 0; iter < 3; iter++ {
		runCase(t, iter)
	}
}

func TestRealRPCStagedRollbackOvertakenPriorSwapRestartFreesBothRetiredIPs(t *testing.T) {
	ctx := context.Background()
	ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"

	repoDir := filepath.Join(t.TempDir(), "staged-rollback-3ip.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	var mu sync.Mutex
	var lastID string
	bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			mu.Lock()
			lastID = rec.BatchID
			mu.Unlock()
		},
	})
	getLastBatch := func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastID
	}
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog: bw,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at A",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rb-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rb-1", "Running", []string{ipA}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 A->B (unsettled)",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rb-u1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("u1: %v", err)
	}
	b1ID := getLastBatch()

	u2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 B->C",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rb-u2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("u2: %v", err)
	}
	b2ID := getLastBatch()
	b2Rev := u2Resp.Msg.Receipt.Revision.Id

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+b2Rev, false, true, "ApplyFailed"))
	if _, phase, ok := bw.ActiveBatch(b2ID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected b2 RollingBackRuntime, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rb-2", "Running", []string{ipB}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rb-1", "Succeeded", nil))

	if _, phase, ok := bw.ActiveBatch(b2ID); !ok || phase != "Reverted" {
		t.Fatalf("expected b2 Reverted, got (%q, %v)", phase, ok)
	}
	if _, phase, ok := bw.ActiveBatch(b1ID); !ok || phase == "Done" {
		t.Fatalf("expected b1 unsettled in Git before restart, got (%q, %v)", phase, ok)
	}
	unsettledBefore, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != b1ID {
		t.Fatalf("expected only %s unsettled in Git before restart, got (%+v, %v)", b1ID, unsettledBefore, err)
	}
	if owner, taken := store.HasIP(ipA); taken {
		t.Fatalf("pre-restart: expected retired %s freed on rollback cutover, held by %q", ipA, owner)
	}
	if owner, taken := store.HasIP(ipC); taken {
		t.Fatalf("pre-restart: expected unused %s freed on rollback cutover, held by %q", ipC, owner)
	}
	if owner, taken := store.HasIP(ipB); !taken || owner != "vm-r1" {
		t.Fatalf("pre-restart: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 0 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP(ipA); taken {
		t.Fatalf("post-restart: retired %s re-reserved by %q", ipA, owner)
	}
	if owner, taken := store2.HasIP(ipC); taken {
		t.Fatalf("post-restart: reverted %s re-reserved by %q", ipC, owner)
	}
	if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
		t.Fatalf("post-restart: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
	}

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	for i, reuseIP := range []string{ipA, ipC} {
		vmName := "vm-rb-reuse-a"
		if i == 1 {
			vmName = "vm-rb-reuse-c"
		}
		if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + reuseIP + " after rollback restart",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-rb-reuse-" + vmName,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  vmName,
					Spec: makeStruct(t, map[string]any{
						"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
					}),
				},
			},
		})); err != nil {
			t.Fatalf("post-restart reuse of %s failed: %v", reuseIP, err)
		}
	}
}

type regPauseStagedObserver struct {
	onCommit func(batchID, commitRevID string, ops []*arkv1.TransactionOperation)
}

func (o *regPauseStagedObserver) OnCompileGhostIntent(string, string, string, string, []*arkv1.TransactionOperation) {
}
func (o *regPauseStagedObserver) OnValidateGhostBlueprint(string, string, []*arkv1.TransactionOperation) {
}
func (o *regPauseStagedObserver) OnRevalidateGhostDraft(string, string, []*arkv1.TransactionOperation) {
}
func (o *regPauseStagedObserver) OnRejectGhostWithoutID(string, []*arkv1.TransactionOperation) {}
func (o *regPauseStagedObserver) OnConfirmGhostBeginCommit(string)                             {}
func (o *regPauseStagedObserver) OnStartImmediateOp(string, []*arkv1.TransactionOperation, string) {
}
func (o *regPauseStagedObserver) OnSubmitStagedCart(string, []*arkv1.TransactionOperation, string) {
}
func (o *regPauseStagedObserver) OnAcquireOpLock(string, string, *cache.BatchReservation, []*arkv1.TransactionOperation) {
}
func (o *regPauseStagedObserver) OnAbortLockConflict(string, string)     {}
func (o *regPauseStagedObserver) OnAcquireGitLease(string)               {}
func (o *regPauseStagedObserver) OnStaleHead(string)                     {}
func (o *regPauseStagedObserver) OnAbortGitCommitFailure(string)         {}
func (o *regPauseStagedObserver) OnPostCommitCrashBeforeWatchdog(string) {}
func (o *regPauseStagedObserver) OnCommitBatchUnderLease(batchID, commitRevID string, ops []*arkv1.TransactionOperation) {
	if o.onCommit != nil {
		o.onCommit(batchID, commitRevID, ops)
	}
}

func TestRealRPCStagedRegistrationInversionFreesRetiredIPs(t *testing.T) {
	ctx := context.Background()

	for _, settleBeforeLateReg := range []bool{false, true} {
		ipA, ipB, ipC := "10.20.1.81", "10.20.1.82", "10.20.1.83"
		repoDir := filepath.Join(t.TempDir(), "staged-reg-inv.git")
		eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)

		var mu sync.Mutex
		var pausedBatchID string
		pausedEntered := make(chan struct{})
		pausedRelease := make(chan struct{})
		pauseArmed := false
		var regOrder []string

		bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				regOrder = append(regOrder, rec.BatchID)
				mu.Unlock()
			},
		})
		obs := &regPauseStagedObserver{
			onCommit: func(batchID, _ string, _ []*arkv1.TransactionOperation) {
				mu.Lock()
				armed := pauseArmed
				if armed {
					pauseArmed = false
					pausedBatchID = batchID
				}
				mu.Unlock()
				if armed {
					close(pausedEntered)
					<-pausedRelease
				}
			},
		}

		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog:  bw,
			StagedObserver: obs,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-r1 at A",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-inv-c1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("c1: %v", err)
		}
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-inv-1", "Running", []string{ipA}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		mu.Lock()
		pauseArmed = true
		regOrder = nil
		mu.Unlock()

		u1Done := make(chan error, 1)
		go func() {
			_, uErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap A->B (paused before watchdog register)",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-inv-u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			u1Done <- uErr
		}()
		<-pausedEntered

		u2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Swap B->C (registers first)",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-inv-u2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("u2: %v", err)
		}
		b2Rev := u2Resp.Msg.Receipt.Revision.Id

		mu.Lock()
		firstReg := append([]string(nil), regOrder...)
		b1ID := pausedBatchID
		mu.Unlock()
		if len(firstReg) != 1 || firstReg[0] == "" || firstReg[0] == b1ID {
			t.Fatalf("expected b2 to register before paused b1=%s, got regOrder=%v", b1ID, firstReg)
		}
		b2ID := firstReg[0]

		applyCutover := func() {
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-inv-2", "Running", []string{ipC}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-inv-1", "Succeeded", nil))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+b2Rev, "", true, false, "ReconciliationSucceeded"))
		}

		if settleBeforeLateReg {
			applyCutover()
			close(pausedRelease)
			if u1Err := <-u1Done; u1Err != nil {
				t.Fatalf("u1 resumed error: %v", u1Err)
			}
		} else {
			close(pausedRelease)
			if u1Err := <-u1Done; u1Err != nil {
				t.Fatalf("u1 resumed error: %v", u1Err)
			}
			applyCutover()
		}

		if _, ph, ok := bw.ActiveBatch(b2ID); !ok || ph != "Done" {
			t.Fatalf("settleBeforeLateReg=%v expected b2=%s Done, got (%q, %v)", settleBeforeLateReg, b2ID, ph, ok)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store.HasIP(freed); taken {
				t.Fatalf("settleBeforeLateReg=%v pre-restart: expected %s freed, still held by %q", settleBeforeLateReg, freed, owner)
			}
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("settleBeforeLateReg=%v pre-restart: expected %s held by vm-r1, got (%q, %v)", settleBeforeLateReg, ipC, owner, taken)
		}
		wLive, ok := store.GetWorkload("prod-core", "vm-r1")
		if !ok || wLive.GetRevision().GetId() != b2Rev {
			t.Fatalf("expected vm-r1 store revision at latest %s, got %+v", b2Rev, wLive)
		}

		for idx, reuseIP := range []string{ipA, ipB} {
			vmName := "vm-inv-reuse-a"
			if idx == 1 {
				vmName = "vm-inv-reuse-b"
			}
			if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Reuse freed " + reuseIP,
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-inv-reuse-" + vmName,
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  vmName,
						Spec: makeStruct(t, map[string]any{
							"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
						}),
					},
				},
			})); err != nil {
				t.Fatalf("settleBeforeLateReg=%v live RPC reuse of %s failed: %v", settleBeforeLateReg, reuseIP, err)
			}
		}

		eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare restart: %v", err)
		}
		store2 := cache.NewStore(true)
		val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
		bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
		if _, err := bw2.RecoverPendingBatches(ctx); err != nil {
			t.Fatalf("RecoverPendingBatches restart: %v", err)
		}
		if err := store2.Seed(ctx, eng2); err != nil {
			t.Fatalf("Seed restart: %v", err)
		}
		if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store2.SyncFromGitTree(files, nil)
		}
		if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-inv-reuse-a" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s reused by vm-inv-reuse-a, got (%q, %v)", settleBeforeLateReg, ipA, owner, taken)
		}
		if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-inv-reuse-b" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s reused by vm-inv-reuse-b, got (%q, %v)", settleBeforeLateReg, ipB, owner, taken)
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s held by vm-r1, got (%q, %v)", settleBeforeLateReg, ipC, owner, taken)
		}
	}
}

func TestRealRPCStagedUpdateDeleteRegistrationInversionFreesBothIPs(t *testing.T) {
	ctx := context.Background()

	for _, settleBeforeLateReg := range []bool{false, true} {
		ipA, ipB, ipC := "10.20.1.81", "10.20.1.82", "10.20.1.83"
		repoDir := filepath.Join(t.TempDir(), "staged-upd-del-inv.git")
		eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)

		var mu sync.Mutex
		var pausedBatchID string
		pausedEntered := make(chan struct{})
		pausedRelease := make(chan struct{})
		pauseArmed := false
		var regOrder []string

		bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				regOrder = append(regOrder, rec.BatchID)
				mu.Unlock()
			},
		})
		obs := &regPauseStagedObserver{
			onCommit: func(batchID, _ string, _ []*arkv1.TransactionOperation) {
				mu.Lock()
				armed := pauseArmed
				if armed {
					pauseArmed = false
					pausedBatchID = batchID
				}
				mu.Unlock()
				if armed {
					close(pausedEntered)
					<-pausedRelease
				}
			},
		}

		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog:  bw,
			StagedObserver: obs,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-r1 at A",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-ud-c1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("c1: %v", err)
		}
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-ud-1", "Running", []string{ipA}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		mu.Lock()
		pauseArmed = true
		regOrder = nil
		mu.Unlock()

		u1Done := make(chan error, 1)
		go func() {
			_, uErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update A->B paused before register",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-ud-u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			u1Done <- uErr
		}()
		<-pausedEntered

		d2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Delete vm-r1 overtaking unwatched update",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-ud-d2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
				},
			},
		}))
		if err != nil {
			close(pausedRelease)
			t.Fatalf("d2 delete: %v", err)
		}
		d2Rev := d2Resp.Msg.Receipt.Revision.Id

		mu.Lock()
		firstReg := append([]string(nil), regOrder...)
		u1ID := pausedBatchID
		mu.Unlock()
		if len(firstReg) != 1 || firstReg[0] == "" || firstReg[0] == u1ID {
			close(pausedRelease)
			t.Fatalf("expected delete batch to register before paused u1=%s, got regOrder=%v", u1ID, firstReg)
		}
		d2ID := firstReg[0]

		_, recreateErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Recreate vm-r1 while delete unsettled must fail",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-ud-recreate-blocked",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
					}),
				},
			},
		}))
		if recreateErr == nil || connect.CodeOf(recreateErr) != connect.CodeFailedPrecondition {
			close(pausedRelease)
			t.Fatalf("expected CodeFailedPrecondition recreating vm-r1 while delete unsettled, got err=%v", recreateErr)
		}

		applyDeleteStop := func() {
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+d2Rev, "", true, false, "ReconciliationSucceeded"))
			syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-ud-1", "Succeeded", nil))
		}

		if settleBeforeLateReg {
			applyDeleteStop()
			if _, ph, ok := bw.ActiveBatch(d2ID); !ok || ph != "Done" {
				close(pausedRelease)
				t.Fatalf("expected d2=%s Done before late u1 reg, got (%q, %v)", d2ID, ph, ok)
			}
			close(pausedRelease)
			if u1Err := <-u1Done; u1Err != nil {
				t.Fatalf("u1 resumed error: %v", u1Err)
			}
			if _, ph, ok := bw.ActiveBatch(u1ID); !ok || ph != "Done" {
				t.Fatalf("expected late u1=%s auto-settled Done, got (%q, %v)", u1ID, ph, ok)
			}
		} else {
			close(pausedRelease)
			if u1Err := <-u1Done; u1Err != nil {
				t.Fatalf("u1 resumed error: %v", u1Err)
			}
			applyDeleteStop()
		}

		if _, ph, ok := bw.ActiveBatch(d2ID); !ok || ph != "Done" {
			t.Fatalf("settleBeforeLateReg=%v expected d2=%s Done, got (%q, %v)", settleBeforeLateReg, d2ID, ph, ok)
		}
		if wLive, ok := store.GetWorkload("prod-core", "vm-r1"); ok {
			t.Fatalf("settleBeforeLateReg=%v expected deleted vm-r1 absent from store, got %+v", settleBeforeLateReg, wLive)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store.HasIP(freed); taken {
				t.Fatalf("settleBeforeLateReg=%v pre-restart: expected %s freed, still held by %q", settleBeforeLateReg, freed, owner)
			}
		}

		eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare restart: %v", err)
		}
		store2 := cache.NewStore(true)
		val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
		bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
		if recovered, err := bw2.RecoverPendingBatches(ctx); err != nil || recovered != 0 {
			t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
		}
		if err := store2.Seed(ctx, eng2); err != nil {
			t.Fatalf("Seed restart: %v", err)
		}
		if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store2.SyncFromGitTree(files, nil)
		}
		if unsettled, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
			t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettled, err)
		}
		if _, ok := store2.GetWorkload("prod-core", "vm-r1"); ok {
			t.Fatal("expected deleted vm-r1 absent after restart recovery")
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store2.HasIP(freed); taken {
				t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s freed, still held by %q", settleBeforeLateReg, freed, owner)
			}
		}

		for idx, reuseIP := range []string{ipA, ipB} {
			vmName := "vm-ud-reuse-a"
			if idx == 1 {
				vmName = "vm-ud-reuse-b"
			}
			if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Reuse freed " + reuseIP,
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-ud-reuse-" + vmName,
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  vmName,
						Spec: makeStruct(t, map[string]any{
							"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
						}),
					},
				},
			})); err != nil {
				t.Fatalf("settleBeforeLateReg=%v live RPC reuse of %s failed: %v", settleBeforeLateReg, reuseIP, err)
			}
		}

		eng3, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare post-reuse restart: %v", err)
		}
		store3 := cache.NewStore(true)
		val3 := validator.NewValidator(store3, validator.StandaloneDryRunner{})
		bw3 := watchdog.NewBatchWatchdog(store3, eng3, val3, nil)
		if recovered, err := bw3.RecoverPendingBatches(ctx); err != nil || recovered != 2 {
			t.Fatalf("RecoverPendingBatches post-reuse = (%d, %v), want (2, nil)", recovered, err)
		}
		if err := store3.Seed(ctx, eng3); err != nil {
			t.Fatalf("Seed post-reuse: %v", err)
		}
		if files, fErr := eng3.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store3.SyncFromGitTree(files, nil)
		}
		if owner, taken := store3.HasIP(ipA); !taken || owner != "vm-ud-reuse-a" {
			t.Fatalf("settleBeforeLateReg=%v post-reuse: expected %s reused by vm-ud-reuse-a, got (%q, %v)", settleBeforeLateReg, ipA, owner, taken)
		}
		if owner, taken := store3.HasIP(ipB); !taken || owner != "vm-ud-reuse-b" {
			t.Fatalf("settleBeforeLateReg=%v post-reuse: expected %s reused by vm-ud-reuse-b, got (%q, %v)", settleBeforeLateReg, ipB, owner, taken)
		}
	}
}

func TestRealRPCRejectsUpdateWhileCreateUnsettledAndAllowsAfterSettle(t *testing.T) {
	ctx := context.Background()
	srv, ts, _, _ := newPhase5HarnessWithServer(t)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Create vm-unsettled-upd",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-unsettled-create",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-unsettled-upd",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-unsettled-upd", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("commit create: %v", err)
	}
	c1Rev := c1Resp.Msg.GetReceipt().GetRevision().GetId()

	updateReq := &arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Update vm-unsettled-upd while create unsettled",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-unsettled-update",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-unsettled-upd",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-unsettled-upd", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(updateReq)); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition while CREATE unsettled, got %v", err)
	} else if !strings.Contains(err.Error(), ErrUnsettledTransactionPending.Error()) {
		t.Fatalf("expected ErrUnsettledTransactionPending message, got %v", err)
	}

	syncer := k8s.NewClusterSyncer(nil, srv.store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-unsettled-upd", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-unsettled-upd", "vmi-unsettled-upd-1", "Running", []string{"10.20.1.161"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	uResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(updateReq))
	if err != nil {
		t.Fatalf("expected UPDATE to succeed after CREATE settled, got %v", err)
	}
	if uResp.Msg.GetReceipt().GetRevision().GetId() == "" || uResp.Msg.GetReceipt().GetRevision().GetId() == c1Rev {
		t.Fatalf("expected new revision after UPDATE, got %+v (c1Rev=%s)", uResp.Msg.GetReceipt(), c1Rev)
	}
}

func TestRealRPCAllowsRecreateOfSettledDeletedMemberWhileSiblingUnsettled(t *testing.T) {
	ctx := context.Background()
	repoDir := filepath.Join(t.TempDir(), "staged-mm-recreate.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog: bw,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Create vm-mm-a and vm-mm-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-mm-create-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-mm-a",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-mm-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
				}),
			},
			{
				OperationId: "op-mm-create-b",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-mm-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-mm-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.182"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("commit staged 2-VM create: %v", err)
	}
	c1Rev := c1Resp.Msg.GetReceipt().GetRevision().GetId()
	unsettledBeforeDel, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettledBeforeDel) != 1 || unsettledBeforeDel[0].CommitRevID != c1Rev {
		t.Fatalf("expected 1 unsettled batch at c1Rev=%s, got (%+v, %v)", c1Rev, unsettledBeforeDel, err)
	}
	c1BatchID := unsettledBeforeDel[0].BatchID

	dResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-mm-a while vm-mm-b unsettled",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-mm-delete-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-mm-a",
			},
		},
	}))
	if err != nil {
		t.Fatalf("commit delete vm-mm-a: %v", err)
	}
	delRev := dResp.Msg.GetReceipt().GetRevision().GetId()

	recreateReq := func(opID string) *arkv1.CommitTransactionRequest {
		return &arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Recreate vm-mm-a reusing 10.20.1.181",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: opID,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-mm-a",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-mm-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.181"}},
					}),
				},
			},
		}
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(recreateReq("op-mm-recreate-blocked"))); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition while DELETE unsettled, got %v", err)
	} else if !strings.Contains(err.Error(), ErrUnsettledDeletePending.Error()) {
		t.Fatalf("expected ErrUnsettledDeletePending, got %v", err)
	}

	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-mm-a", "Stopped", 2))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+delRev, "", true, false, "ReconciliationSucceeded"))

	if _, ph, ok := bw.ActiveBatch(c1BatchID); !ok || ph != "Monitoring" {
		t.Fatalf("expected batch 1 %s to remain Monitoring with vm-mm-b unsettled, got (%q, %v)", c1BatchID, ph, ok)
	}
	if !eng.IsPendingBatchMemberSuperseded(c1BatchID, "prod-core|RESOURCE_KIND_VIRTUAL_MACHINE|vm-mm-a") {
		t.Fatalf("expected vm-mm-a superseded in batch %s after delete settled", c1BatchID)
	}
	if eng.IsPendingBatchMemberSuperseded(c1BatchID, "prod-core|RESOURCE_KIND_VIRTUAL_MACHINE|vm-mm-b") {
		t.Fatalf("expected sibling vm-mm-b NOT superseded in batch %s", c1BatchID)
	}
	if owner, taken := store.HasIP("10.20.1.181"); taken {
		t.Fatalf("expected 10.20.1.181 freed after delete settled, still held by %q", owner)
	}

	updateSiblingReq := &arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Update unsettled sibling vm-mm-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-mm-update-b-blocked",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-mm-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-mm-b", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.182"}},
				}),
			},
		},
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(updateSiblingReq)); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition updating unsettled sibling vm-mm-b, got %v", err)
	} else if !strings.Contains(err.Error(), ErrUnsettledTransactionPending.Error()) {
		t.Fatalf("expected ErrUnsettledTransactionPending on sibling vm-mm-b, got %v", err)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	if recovered, err := bw2.RecoverPendingBatches(ctx); err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (1, nil)", recovered, err)
	}
	rec2, ph2, ok2 := bw2.ActiveBatch(c1BatchID)
	if !ok2 || ph2 != "Monitoring" || len(rec2.Members) != 2 {
		t.Fatalf("expected recovered batch %s in Monitoring with 2 members, got (ok=%v, ph=%q, len=%d)", c1BatchID, ok2, ph2, len(rec2.Members))
	}
	for _, m := range rec2.Members {
		if m.Name == "vm-mm-a" && !m.Superseded {
			t.Fatalf("expected recovered member vm-mm-a Superseded=true, got %+v", m)
		}
		if m.Name == "vm-mm-b" && m.Superseded {
			t.Fatalf("expected recovered sibling member vm-mm-b Superseded=false, got %+v", m)
		}
	}

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(updateSiblingReq)); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("post-restart: expected CodeFailedPrecondition updating unsettled sibling vm-mm-b, got %v", err)
	} else if !strings.Contains(err.Error(), ErrUnsettledTransactionPending.Error()) {
		t.Fatalf("post-restart: expected ErrUnsettledTransactionPending on sibling vm-mm-b, got %v", err)
	}

	recreateResp, err := txClient2.CommitTransaction(ctx, connect.NewRequest(recreateReq("op-mm-recreate-ok")))
	if err != nil {
		t.Fatalf("expected recreate of settled deleted vm-mm-a to succeed while vm-mm-b unsettled, got %v", err)
	}
	recreateRev := recreateResp.Msg.GetReceipt().GetRevision().GetId()
	if recreateRev == "" || recreateRev == delRev {
		t.Fatalf("expected new revision for recreate of vm-mm-a, got %+v (delRev=%s)", recreateResp.Msg.GetReceipt(), delRev)
	}
	if owner, taken := store2.HasIP("10.20.1.181"); !taken || owner != "vm-mm-a" {
		t.Fatalf("expected 10.20.1.181 reclaimed by recreated vm-mm-a, got (%q, %v)", owner, taken)
	}
}
