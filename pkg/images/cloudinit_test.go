package images

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type blockingDeleteCloudInitStore struct {
	*MemoryCloudInitSecretStore
	enteredCh chan struct{}
	resumeCh  chan struct{}
	once      sync.Once
}

func (b *blockingDeleteCloudInitStore) DeleteSecret(ctx context.Context, tenant, name string, uid types.UID) error {
	b.once.Do(func() {
		close(b.enteredCh)
		<-b.resumeCh
	})
	return b.MemoryCloudInitSecretStore.DeleteSecret(ctx, tenant, name, uid)
}

func TestSHA512CryptReferenceVector(t *testing.T) {
	// SAFETY: Reference vector from Ulrich Drepper SHA-crypt specification ensures glibc shadow compatibility.
	got, err := HashSHA512Crypt("Hello world!", "saltstring", 5000)
	if err != nil {
		t.Fatalf("HashSHA512Crypt: %v", err)
	}
	want := "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	if got != want {
		t.Fatalf("HashSHA512Crypt mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	gotCustom, err := HashSHA512Crypt("Hello world!", "saltstringsaltst", 10000)
	if err != nil {
		t.Fatalf("HashSHA512Crypt 10000 rounds: %v", err)
	}
	wantCustom := "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."
	if gotCustom != wantCustom {
		t.Fatalf("HashSHA512Crypt 10000 rounds mismatch:\ngot:  %s\nwant: %s", gotCustom, wantCustom)
	}

	boundaryVectors := []struct {
		length int
		want   string
	}{
		{63, "$6$saltstring$GqYQzkALZb2XssQ4JYO6h8OrGdbnVbVYuv8o5IjS4NL5PdNZa6jJUI7Mtn5dACTZNWwg0cVBqpsM2a3EPYUg1/"},
		{64, "$6$saltstring$SSoAqlzjEXraQ.dDguxosFViX0Mfw4O.kEQXNqWn2FWfLIsQUWxK3xUguKKWh/yPYlb6YCK5MTl1eAQTuZtVf."},
		{65, "$6$saltstring$6SQS3GtHC3TPYB.63O/KZyn5uBDlYfe1PvIq4EkYEmAojXOtfokMtH82Tj4wQ/EsRh3FgIyhJUtiFulxq4Yel/"},
		{128, "$6$saltstring$m6IcLtj9EyZQeJLXbgoyST6hdH3ylydKE5FqtwsOCSu9E.tIYNmX14sk5Hwhew7XNULkZo4Y9qD6V1Qb0BbBg."},
	}
	for _, tc := range boundaryVectors {
		pw := strings.Repeat("x", tc.length)
		gotVec, err := HashSHA512Crypt(pw, "saltstring", 5000)
		if err != nil {
			t.Fatalf("HashSHA512Crypt len=%d: %v", tc.length, err)
		}
		if gotVec != tc.want {
			t.Fatalf("HashSHA512Crypt len=%d mismatch:\ngot:  %s\nwant: %s", tc.length, gotVec, tc.want)
		}
	}
}

func TestSHA512CryptAndCloudInitPasswordLimits(t *testing.T) {
	maxPW := strings.Repeat("x", MaxCloudInitPasswordBytes)
	if err := ValidatePassword(maxPW); err != nil {
		t.Fatalf("expected %d-byte password to pass ValidatePassword, got %v", MaxCloudInitPasswordBytes, err)
	}
	if err := ValidateCloudInitInput(&arkv1.CloudInitInput{Username: "ubuntu", Password: maxPW}); err != nil {
		t.Fatalf("expected %d-byte password to pass ValidateCloudInitInput, got %v", MaxCloudInitPasswordBytes, err)
	}
	if _, err := HashSHA512Crypt(maxPW, "saltstring", 5000); err != nil {
		t.Fatalf("expected %d-byte password to pass HashSHA512Crypt, got %v", MaxCloudInitPasswordBytes, err)
	}

	tooLong := strings.Repeat("x", MaxCloudInitPasswordBytes+1)
	nulPW := "abc\x00def"
	store := NewMemoryCloudInitSecretStore()
	mgr := NewCloudInitManager(store)
	for _, tc := range []struct {
		name string
		pw   string
	}{
		{"over max bytes", tooLong},
		{"contains NUL", nulPW},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePassword(tc.pw); err == nil {
				t.Fatalf("expected ValidatePassword to reject %s", tc.name)
			}
			if _, err := HashSHA512Crypt(tc.pw, "saltstring", 5000); err == nil {
				t.Fatalf("expected HashSHA512Crypt to reject %s", tc.name)
			}
			if err := ValidateCloudInitInput(&arkv1.CloudInitInput{Username: "ubuntu", Password: tc.pw}); err == nil {
				t.Fatalf("expected ValidateCloudInitInput to reject %s", tc.name)
			}
			if _, _, err := mgr.PrepareSecret(context.Background(), "prod-core", "vm-pw", &arkv1.CloudInitInput{
				Username: "ubuntu",
				Password: tc.pw,
			}, false); err == nil {
				t.Fatalf("expected PrepareSecret to reject %s", tc.name)
			}
		})
	}
}

func TestCloudInitManagerVersioningAndSafeGC(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryCloudInitSecretStore()
	mgr := NewCloudInitManager(store)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}

	if err := ValidateCloudInitInput(&arkv1.CloudInitInput{
		Username:          "ubuntu",
		SshAuthorizedKeys: []string{"-----BEGIN OPENSSH PRIVATE KEY-----"},
	}); err == nil || !strings.Contains(err.Error(), "PRIVATE_KEY_FORBIDDEN") {
		t.Fatalf("expected private key rejection, got %v", err)
	}

	ref1, rel1, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ubuntu",
		Password: "secret-password-1",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret v1: %v", err)
	}
	sec1, ok := store.LookupSecret("prod-core", ref1.SecretName)
	if !ok || sec1.Immutable == nil || !*sec1.Immutable {
		t.Fatalf("expected immutable secret v1")
	}
	userdata1 := string(sec1.Data["userdata"])
	if strings.Contains(userdata1, "secret-password-1") || !strings.Contains(userdata1, "$6$rounds=656000$") {
		t.Fatalf("expected SHA-512 crypt hash without plaintext password, got %s", userdata1)
	}
	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-1")
	vmYAML, _ := adapters.BuildVirtualMachineYAML("prod-core", "vm-1", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"cloud_init": map[string]any{"username": "ubuntu", "secret_name": ref1.SecretName},
	})
	if _, _, err := eng.CommitBundle(ctx, "test", "127.0.0.1", "prod-core", "commit v1 secret", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: vmPath, Content: vmYAML},
	}); err != nil {
		t.Fatalf("CommitBundle v1: %v", err)
	}
	rel1(true)

	ref2, rel2, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "secret-password-2",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret v2: %v", err)
	}
	if ref2.SecretName == ref1.SecretName {
		t.Fatalf("expected new versioned secret name, got %s", ref2.SecretName)
	}
	deleted, err := mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil || len(deleted) != 0 {
		t.Fatalf("GC must not delete Git ref or in-flight secret, deleted=%v err=%v", deleted, err)
	}

	rel2(false)
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil || len(deleted) != 1 || deleted[0] != ref2.SecretName {
		t.Fatalf("expected GC to delete only aborted v2 (%s), got %v err=%v", ref2.SecretName, deleted, err)
	}
	if _, stillExists := store.LookupSecret("prod-core", ref1.SecretName); !stillExists {
		t.Fatalf("expected committed v1 secret %s to remain intact", ref1.SecretName)
	}
}

func TestR2CloudInitSecretGCAndVerifyGuards(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryCloudInitSecretStore()
	mgr := NewCloudInitManager(store)

	ref, rel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-one",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret: %v", err)
	}

	if err := mgr.VerifyExistingSecret(ctx, "kube-system", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSystemNamespaceForbidden) {
		t.Fatalf("expected system namespace rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "ark-images", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSystemNamespaceForbidden) {
		t.Fatalf("expected ark-images rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-2", ref.SecretName); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected cross-VM secret rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "missing-secret"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected missing secret rejection, got %v", err)
	}

	mutable := false
	store.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ci-mutable",
			Namespace: "prod-core",
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-1",
			},
		},
		Immutable: &mutable,
		Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "ci-mutable"); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected non-immutable secret rejection, got %v", err)
	}

	immutable := true
	store.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ci-empty-userdata",
			Namespace: "prod-core",
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-1",
			},
		},
		Immutable: &immutable,
		Data:      map[string][]byte{},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "ci-empty-userdata"); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected empty userdata rejection, got %v", err)
	}

	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	rel(true)

	relVerify, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName)
	if err != nil {
		t.Fatalf("VerifyAndReserveExistingSecret: %v", err)
	}
	deleted, err := mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine reserved: %v", err)
	}
	for _, d := range deleted {
		if d == ref.SecretName {
			t.Fatalf("GC deleted in-flight VerifyAndReserveExistingSecret %s", d)
		}
	}
	relVerify()

	mgr.SetLiveSynced(false)
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil || len(deleted) != 0 {
		t.Fatalf("expected GC skipped while unsynced, got deleted=%v err=%v", deleted, err)
	}
	mgr.SetLiveSynced(true)

	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-1")
	vmYAML, _ := adapters.BuildVirtualMachineYAML("prod-core", "vm-1", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"cloud_init": map[string]any{"username": "ark", "secret_name": ref.SecretName},
	})
	mgr.SetBeforeVerifyDeleteHookForTest(func(tenant, secretName string) {
		if tenant == "prod-core" && secretName == ref.SecretName {
			_, _, _ = eng.CommitBundle(ctx, "test", "127.0.0.1", "prod-core", "commit secret before verify", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: vmPath, Content: vmYAML},
			})
		}
	})
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine race hook: %v", err)
	}
	for _, d := range deleted {
		if d == ref.SecretName {
			t.Fatalf("GC must not delete concurrently committed secret %s", ref.SecretName)
		}
	}
	if _, ok := store.LookupSecret("prod-core", ref.SecretName); !ok {
		t.Fatalf("expected secret %s preserved in store", ref.SecretName)
	}

	staleRef, staleRel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-stale", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-stale",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret stale: %v", err)
	}
	staleRel(false)

	mgr.SetBeforeVerifyDeleteHookForTest(func(tenant, secretName string) {
		if tenant == "prod-core" && secretName == staleRef.SecretName {
			store.PutRawSecretForTest("prod-core", &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      staleRef.SecretName,
					Namespace: "prod-core",
					UID:       types.UID("uid-replaced-999"),
					Labels: map[string]string{
						LabelCloudInitSecret: "true",
						LabelCloudInitWork:   "vm-stale",
					},
				},
				Immutable: &immutable,
				Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
			})
		}
	})
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine UID conflict: %v", err)
	}
	for _, d := range deleted {
		if d == staleRef.SecretName {
			t.Fatalf("UID precondition must prevent deleting replaced secret %s", d)
		}
	}
	if _, ok := store.LookupSecret("prod-core", staleRef.SecretName); !ok {
		t.Fatalf("expected UID-replaced secret %s preserved", staleRef.SecretName)
	}

	mgr.SetBeforeVerifyDeleteHookForTest(nil)
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine final cleanup: %v", err)
	}
	if _, ok := store.LookupSecret("prod-core", ref.SecretName); !ok {
		t.Fatalf("expected committed secret %s preserved during cleanup", ref.SecretName)
	}
	if _, ok := store.LookupSecret("prod-core", staleRef.SecretName); ok {
		t.Fatalf("expected unreferenced stale secret %s deleted, deleted=%v", staleRef.SecretName, deleted)
	}
}

func TestR3CloudInitGCBlocksConcurrentRestoreAndTerminatingSecret(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryCloudInitSecretStore()
	blocking := &blockingDeleteCloudInitStore{
		MemoryCloudInitSecretStore: mem,
		enteredCh:                  make(chan struct{}),
		resumeCh:                   make(chan struct{}),
	}
	mgr := NewCloudInitManager(blocking)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}

	ref, rel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-gc-race",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret: %v", err)
	}
	rel(true)

	gcErrCh := make(chan error, 1)
	go func() {
		_, gErr := mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
		gcErrCh <- gErr
	}()

	<-blocking.enteredCh

	if _, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected VerifyAndReserveExistingSecret rejected while DeleteSecret in flight, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected VerifyExistingSecret rejected while DeleteSecret in flight, got %v", err)
	}

	close(blocking.resumeCh)
	if gErr := <-gcErrCh; gErr != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine: %v", gErr)
	}
	if _, exists := mem.LookupSecret("prod-core", ref.SecretName); exists {
		t.Fatalf("expected GC to finish deleting %s", ref.SecretName)
	}

	immutable := true
	termTime := metav1.NewTime(time.Now())
	mem.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "vm-term-cloudinit-v1-11223344",
			Namespace:         "prod-core",
			DeletionTimestamp: &termTime,
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-term",
			},
		},
		Immutable: &immutable,
		Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-term", "vm-term-cloudinit-v1-11223344"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected terminating Secret rejected by VerifyExistingSecret, got %v", err)
	}
	if _, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-term", "vm-term-cloudinit-v1-11223344"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected terminating Secret rejected by VerifyAndReserveExistingSecret, got %v", err)
	}
}

func TestR3K8sCloudInitStoreCheckTenantReady(t *testing.T) {
	ctx := context.Background()
	kube := kubefake.NewSimpleClientset()
	store := NewK8sCloudInitSecretStore(kube)

	var deniedVerb string
	kube.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		createAct := action.(k8stesting.CreateAction)
		sar := createAct.GetObject().(*authorizationv1.SelfSubjectAccessReview).DeepCopy()
		verb := sar.Spec.ResourceAttributes.Verb
		sar.Status.Allowed = (verb != deniedVerb)
		return true, sar, nil
	})

	if err := store.CheckTenantReady(ctx, "tenant-a"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected missing namespace rejected with ErrCloudInitTenantNotReady, got %v", err)
	}

	termTime := metav1.NewTime(time.Now())
	_, _ = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-term", DeletionTimestamp: &termTime},
	}, metav1.CreateOptions{})
	if err := store.CheckTenantReady(ctx, "tenant-term"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected terminating namespace rejected, got %v", err)
	}

	_, _ = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-a"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}, metav1.CreateOptions{})
	deniedVerb = "delete"
	if err := store.CheckTenantReady(ctx, "tenant-a"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected partial RBAC denial on delete rejected, got %v", err)
	}

	deniedVerb = ""
	if err := store.CheckTenantReady(ctx, "tenant-a"); err != nil {
		t.Fatalf("expected active namespace with full 4-verb approval ready, got %v", err)
	}
}

func TestK8sCloudInitSecretStoreRejectsEmptyUIDDelete(t *testing.T) {
	ctx := context.Background()
	kube := kubefake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ci-sec-1",
			Namespace: "prod-core",
			UID:       "uid-ci-1",
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-1",
			},
		},
	})
	store := NewK8sCloudInitSecretStore(kube)

	if err := store.DeleteSecret(ctx, "prod-core", "ci-sec-1", ""); err == nil {
		t.Fatal("expected DeleteSecret with empty UID to fail closed")
	}
	for _, act := range kube.Actions() {
		if act.GetVerb() == "delete" {
			t.Fatalf("expected 0 delete actions when UID is empty, got %+v", act)
		}
	}

	if err := store.DeleteSecret(ctx, "prod-core", "ci-sec-1", "uid-ci-1"); err != nil {
		t.Fatalf("DeleteSecret with exact UID failed: %v", err)
	}
	if _, err := kube.CoreV1().Secrets("prod-core").Get(ctx, "ci-sec-1", metav1.GetOptions{}); err == nil {
		t.Fatal("expected secret to be deleted when exact UID provided")
	}
}
