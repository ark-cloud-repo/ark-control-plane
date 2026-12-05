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
