package images

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const (
	LabelCloudInitSecret = "ark.cloud/cloudinit-secret"
	LabelCloudInitWork   = "ark.cloud/workload"
	AnnotationFluxPrune  = "kustomize.toolkit.fluxcd.io/prune"
)

var (
	ErrCloudInitSecretNotFound           = errors.New("CLOUD_INIT_SECRET_NOT_FOUND")
	ErrCloudInitSecretUnapproved         = errors.New("CLOUD_INIT_SECRET_UNAPPROVED")
	ErrCloudInitSystemNamespaceForbidden = errors.New("CLOUD_INIT_SYSTEM_NAMESPACE_FORBIDDEN")
	ErrCloudInitTenantNotReady           = errors.New("CLOUD_INIT_TENANT_NOT_READY")
)

func IsForbiddenCloudInitTenant(tenant string) bool {
	return isForbiddenCloudInitTenant(tenant)
}

func isForbiddenCloudInitTenant(tenant string) bool {
	trimmed := strings.TrimSpace(tenant)
	return trimmed == "" || adapters.IsSystemNamespace(trimmed) || trimmed == ImagesNamespace
}

type CloudInitObserver interface {
	OnPrepareCloudInitSecret(vmName, secretName string)
	OnFailCloudInitCommit(vmName, secretName string)
	OnGcCloudInitSecret(vmName, secretName string)
}

type CloudInitSecretStore interface {
	CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error
	GetSecret(ctx context.Context, tenant, name string) (*corev1.Secret, error)
	ListCloudInitSecrets(ctx context.Context, tenant string) ([]corev1.Secret, error)
	DeleteSecret(ctx context.Context, tenant, name string, uid types.UID) error
}

type TenantCloudInitReadyChecker interface {
	CheckTenantReady(ctx context.Context, tenant string) error
}

type K8sCloudInitSecretStore struct {
	kube kubernetes.Interface
}

func NewK8sCloudInitSecretStore(kube kubernetes.Interface) *K8sCloudInitSecretStore {
	return &K8sCloudInitSecretStore{kube: kube}
}

func (k *K8sCloudInitSecretStore) CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	if k.kube == nil {
		return fmt.Errorf("kubernetes client unavailable")
	}
	_, err := k.kube.CoreV1().Secrets(tenant).Create(ctx, sec, metav1.CreateOptions{})
	return err
}

func (k *K8sCloudInitSecretStore) GetSecret(ctx context.Context, tenant, name string) (*corev1.Secret, error) {
	if isForbiddenCloudInitTenant(tenant) {
		return nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	if k.kube == nil {
		return nil, fmt.Errorf("kubernetes client unavailable")
	}
	return k.kube.CoreV1().Secrets(tenant).Get(ctx, name, metav1.GetOptions{})
}

func (k *K8sCloudInitSecretStore) ListCloudInitSecrets(ctx context.Context, tenant string) ([]corev1.Secret, error) {
	if isForbiddenCloudInitTenant(tenant) {
		return nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	if k.kube == nil {
		return nil, nil
	}
	list, err := k.kube.CoreV1().Secrets(tenant).List(ctx, metav1.ListOptions{
		LabelSelector: LabelCloudInitSecret + "=true",
	})
	if err != nil {
		return nil, err
	}
	return list.Items, nil
}

func (k *K8sCloudInitSecretStore) DeleteSecret(ctx context.Context, tenant, name string, uid types.UID) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	if uid == "" {
		return fmt.Errorf("refusing to delete cloud-init secret %s/%s without UID", tenant, name)
	}
	if k.kube == nil {
		return nil
	}
	opts := metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	}
	err := k.kube.CoreV1().Secrets(tenant).Delete(ctx, name, opts)
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func (k *K8sCloudInitSecretStore) CheckTenantReady(ctx context.Context, tenant string) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	if k.kube == nil {
		return fmt.Errorf("%w: kubernetes client unavailable", ErrCloudInitTenantNotReady)
	}
	ns, err := k.kube.CoreV1().Namespaces().Get(ctx, tenant, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("%w: namespace %q not ready: %v", ErrCloudInitTenantNotReady, tenant, err)
	}
	if ns.DeletionTimestamp != nil || (ns.Status.Phase != "" && ns.Status.Phase != corev1.NamespaceActive) {
		return fmt.Errorf("%w: namespace %q is not active", ErrCloudInitTenantNotReady, tenant)
	}
	for _, verb := range []string{"get", "list", "create", "delete"} {
		review, rErr := k.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: tenant,
					Verb:      verb,
					Resource:  "secrets",
				},
			},
		}, metav1.CreateOptions{})
		if rErr != nil {
			return fmt.Errorf("%w: check RBAC %s secrets in %q: %v", ErrCloudInitTenantNotReady, verb, tenant, rErr)
		}
		if review == nil || !review.Status.Allowed {
			return fmt.Errorf("%w: cloud-init RBAC verb %q on secrets not yet allowed in %q", ErrCloudInitTenantNotReady, verb, tenant)
		}
	}
	return nil
}

type MemoryCloudInitSecretStore struct {
	mu      sync.Mutex
	nextUID uint64
	secrets map[string]map[string]*corev1.Secret
}

func NewMemoryCloudInitSecretStore() *MemoryCloudInitSecretStore {
	return &MemoryCloudInitSecretStore{
		secrets: make(map[string]map[string]*corev1.Secret),
	}
}

func (m *MemoryCloudInitSecretStore) CreateImmutableSecret(_ context.Context, tenant string, sec *corev1.Secret) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] == nil {
		m.secrets[tenant] = make(map[string]*corev1.Secret)
	}
	if _, exists := m.secrets[tenant][sec.Name]; exists {
		return fmt.Errorf("secret %s/%s already exists", tenant, sec.Name)
	}
	copied := sec.DeepCopy()
	if copied.UID == "" {
		m.nextUID++
		copied.UID = types.UID(fmt.Sprintf("uid-%d", m.nextUID))
	}
	m.secrets[tenant][sec.Name] = copied
	return nil
}

func (m *MemoryCloudInitSecretStore) GetSecret(_ context.Context, tenant, name string) (*corev1.Secret, error) {
	if isForbiddenCloudInitTenant(tenant) {
		return nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] != nil {
		if sec, ok := m.secrets[tenant][name]; ok {
			return sec.DeepCopy(), nil
		}
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
}

func (m *MemoryCloudInitSecretStore) ListCloudInitSecrets(_ context.Context, tenant string) ([]corev1.Secret, error) {
	if isForbiddenCloudInitTenant(tenant) {
		return nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]corev1.Secret, 0, len(m.secrets[tenant]))
	for _, sec := range m.secrets[tenant] {
		out = append(out, *sec.DeepCopy())
	}
	return out, nil
}

func (m *MemoryCloudInitSecretStore) DeleteSecret(_ context.Context, tenant, name string, uid types.UID) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] != nil {
		if sec, ok := m.secrets[tenant][name]; ok {
			if uid != "" && sec.UID != uid {
				return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, name, fmt.Errorf("UID mismatch %q != %q", sec.UID, uid))
			}
			delete(m.secrets[tenant], name)
		}
	}
	return nil
}

func (m *MemoryCloudInitSecretStore) CheckTenantReady(_ context.Context, tenant string) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	return nil
}

func (m *MemoryCloudInitSecretStore) PutRawSecretForTest(tenant string, sec *corev1.Secret) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] == nil {
		m.secrets[tenant] = make(map[string]*corev1.Secret)
	}
	copied := sec.DeepCopy()
	if copied.UID == "" {
		m.nextUID++
		copied.UID = types.UID(fmt.Sprintf("uid-%d", m.nextUID))
	}
	m.secrets[tenant][sec.Name] = copied
}

func (m *MemoryCloudInitSecretStore) LookupSecret(tenant, name string) (*corev1.Secret, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] == nil {
		return nil, false
	}
	sec, ok := m.secrets[tenant][name]
	if !ok {
		return nil, false
	}
	return sec.DeepCopy(), true
}

type CloudInitManager struct {
	mu                   sync.Mutex
	store                CloudInitSecretStore
	seqByVM              map[string]uint64
	inFlight             map[string]int
	deleting             map[string]bool
	liveRefs             map[string]map[string]struct{}
	liveSynced           bool
	readyPollInterval    time.Duration
	readyTimeout         time.Duration
	beforeVerifyDeleteFn func(tenant, secretName string)
	observer             CloudInitObserver
}

func NewCloudInitManager(store CloudInitSecretStore) *CloudInitManager {
	if store == nil {
		store = NewMemoryCloudInitSecretStore()
	}
	return &CloudInitManager{
		store:             store,
		seqByVM:           make(map[string]uint64),
		inFlight:          make(map[string]int),
		deleting:          make(map[string]bool),
		liveRefs:          make(map[string]map[string]struct{}),
		liveSynced:        true,
		readyPollInterval: 150 * time.Millisecond,
		readyTimeout:      30 * time.Second,
	}
}

func (m *CloudInitManager) SetTenantReadyWaitConfig(pollInterval, timeout time.Duration) {
	m.mu.Lock()
	if pollInterval > 0 {
		m.readyPollInterval = pollInterval
	}
	if timeout > 0 {
		m.readyTimeout = timeout
	}
	m.mu.Unlock()
}

func (m *CloudInitManager) WaitTenantReady(ctx context.Context, tenant string) error {
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	m.mu.Lock()
	pollInterval := m.readyPollInterval
	timeout := m.readyTimeout
	m.mu.Unlock()
	if pollInterval <= 0 {
		pollInterval = 150 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	checkOnce := func() error {
		if checker, ok := m.store.(TenantCloudInitReadyChecker); ok {
			return checker.CheckTenantReady(waitCtx, tenant)
		}
		_, err := m.store.ListCloudInitSecrets(waitCtx, tenant)
		return err
	}

	var lastErr error
	for {
		lastErr = checkOnce()
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, ErrCloudInitSystemNamespaceForbidden) {
			return lastErr
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("%w: tenant %s cloud-init RBAC/namespace not ready: %v", ErrCloudInitTenantNotReady, tenant, lastErr)
		case <-timer.C:
		}
	}
}

func (m *CloudInitManager) SetLiveSynced(synced bool) {
	m.mu.Lock()
	m.liveSynced = synced
	m.mu.Unlock()
}

func (m *CloudInitManager) IsLiveSynced() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.liveSynced
}

func (m *CloudInitManager) SetBeforeVerifyDeleteHookForTest(fn func(tenant, secretName string)) {
	m.mu.Lock()
	m.beforeVerifyDeleteFn = fn
	m.mu.Unlock()
}

func (m *CloudInitManager) SetObserver(obs CloudInitObserver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.observer = obs
}

func (m *CloudInitManager) Store() CloudInitSecretStore {
	return m.store
}

func ValidateCloudInitInput(in *arkv1.CloudInitInput) error {
	if in == nil {
		return nil
	}
	if strings.TrimSpace(in.Username) != "" {
		if err := ValidateUsername(in.Username); err != nil {
			return err
		}
	}
	if _, err := ValidateSSHPublicKeys(in.SshAuthorizedKeys); err != nil {
		return err
	}
	return nil
}

func HasCloudInitCredentials(in *arkv1.CloudInitInput) bool {
	if in == nil {
		return false
	}
	if strings.TrimSpace(in.Username) != "" || in.Password != "" {
		return true
	}
	for _, k := range in.SshAuthorizedKeys {
		if strings.TrimSpace(k) != "" {
			return true
		}
	}
	return false
}

func (m *CloudInitManager) PrepareSecret(
	ctx context.Context,
	tenant, vmName string,
	in *arkv1.CloudInitInput,
	dryRun bool,
) (*arkv1.CloudInitReference, func(committed bool), error) {
	if !HasCloudInitCredentials(in) {
		return nil, func(bool) {}, nil
	}
	if isForbiddenCloudInitTenant(tenant) {
		return nil, nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = "ubuntu"
	}
	if err := ValidateUsername(username); err != nil {
		return nil, nil, err
	}
	sshKeys, err := ValidateSSHPublicKeys(in.SshAuthorizedKeys)
	if err != nil {
		return nil, nil, err
	}

	userEntry := map[string]any{
		"name":   username,
		"sudo":   "ALL=(ALL) NOPASSWD:ALL",
		"groups": "sudo",
		"shell":  "/bin/bash",
	}
	if len(sshKeys) > 0 {
		userEntry["ssh_authorized_keys"] = sshKeys
	}
	if in.Password != "" {
		salt, sErr := GenerateCryptSalt()
		if sErr != nil {
			return nil, nil, sErr
		}
		hashed, hErr := HashSHA512Crypt(in.Password, salt, sha512CryptRounds)
		if hErr != nil {
			return nil, nil, hErr
		}
		userEntry["passwd"] = hashed
		userEntry["lock_passwd"] = false
	} else {
		userEntry["lock_passwd"] = true
	}

	doc := map[string]any{
		"ssh_pwauth": in.Password != "",
		"users":      []any{userEntry},
	}
	rawBody, err := yaml.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	userdata := append([]byte("#cloud-config\n"), rawBody...)

	sum := sha256.Sum256(userdata)
	shortHash := hex.EncodeToString(sum[:4])

	m.mu.Lock()
	vmKey := tenant + "/" + vmName
	existing, listErr := m.store.ListCloudInitSecrets(ctx, tenant)
	if listErr != nil {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("list cloud-init secrets in %s: %w", tenant, listErr)
	}
	maxSeq := m.seqByVM[vmKey]
	prefix := vmName + "-cloudinit-v"
	for _, sec := range existing {
		if strings.HasPrefix(sec.Name, prefix) {
			rest := strings.TrimPrefix(sec.Name, prefix)
			if dash := strings.IndexByte(rest, '-'); dash > 0 {
				var parsed uint64
				if _, sErr := fmt.Sscanf(rest[:dash], "%d", &parsed); sErr == nil && parsed > maxSeq {
					maxSeq = parsed
				}
			}
		}
	}
	nextSeq := maxSeq + 1
	m.seqByVM[vmKey] = nextSeq
	secretName := fmt.Sprintf("%s-cloudinit-v%d-%s", vmName, nextSeq, shortHash)
	inFlightKey := tenant + "/" + secretName
	if !dryRun {
		m.inFlight[inFlightKey]++
	}
	obs := m.observer
	m.mu.Unlock()

	ref := &arkv1.CloudInitReference{
		Username:           username,
		SshAuthorizedKeys:  sshKeys,
		SecretName:         secretName,
		PasswordConfigured: in.Password != "",
	}
	if dryRun {
		return ref, func(bool) {}, nil
	}

	immutable := true
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: tenant,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				LabelCloudInitWork:             vmName,
				LabelCloudInitSecret:           "true",
			},
			Annotations: map[string]string{
				AnnotationFluxPrune: "disabled",
			},
		},
		Immutable: &immutable,
		Type:      corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"userdata": userdata,
		},
	}

	if err := m.store.CreateImmutableSecret(ctx, tenant, sec); err != nil {
		m.mu.Lock()
		if m.inFlight[inFlightKey] <= 1 {
			delete(m.inFlight, inFlightKey)
		} else {
			m.inFlight[inFlightKey]--
		}
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("create immutable cloud-init Secret %s/%s: %w", tenant, secretName, err)
	}
	if obs != nil {
		obs.OnPrepareCloudInitSecret(vmName, secretName)
	}

	var relOnce sync.Once
	releaseFn := func(committed bool) {
		relOnce.Do(func() {
			m.mu.Lock()
			if m.inFlight[inFlightKey] <= 1 {
				delete(m.inFlight, inFlightKey)
			} else {
				m.inFlight[inFlightKey]--
			}
			curObs := m.observer
			m.mu.Unlock()
			if !committed && curObs != nil {
				curObs.OnFailCloudInitCommit(vmName, secretName)
			}
		})
	}
	return ref, releaseFn, nil
}

func (m *CloudInitManager) VerifyExistingSecret(ctx context.Context, tenant, vmName, secretName string) error {
	trimmedName := strings.TrimSpace(secretName)
	if trimmedName == "" {
		return nil
	}
	if isForbiddenCloudInitTenant(tenant) {
		return fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	inFlightKey := tenant + "/" + trimmedName
	m.mu.Lock()
	deletingNow := m.deleting[inFlightKey]
	m.mu.Unlock()
	if deletingNow {
		return fmt.Errorf("%w: cloud-init Secret %s/%s is being garbage-collected", ErrCloudInitSecretNotFound, tenant, trimmedName)
	}
	sec, err := m.store.GetSecret(ctx, tenant, trimmedName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: cloud-init Secret %s/%s does not exist", ErrCloudInitSecretNotFound, tenant, trimmedName)
		}
		return err
	}
	if sec != nil && sec.DeletionTimestamp != nil {
		return fmt.Errorf("%w: cloud-init Secret %s/%s is terminating", ErrCloudInitSecretNotFound, tenant, trimmedName)
	}
	if sec == nil || sec.Immutable == nil || !*sec.Immutable ||
		(sec.Namespace != "" && sec.Namespace != tenant) ||
		len(sec.Data["userdata"]) == 0 ||
		sec.Labels[LabelCloudInitSecret] != "true" ||
		sec.Labels[LabelCloudInitWork] != strings.TrimSpace(vmName) {
		return fmt.Errorf("%w: cloud-init Secret %s/%s is not an approved immutable secret for VM %s", ErrCloudInitSecretUnapproved, tenant, trimmedName, vmName)
	}
	return nil
}

func (m *CloudInitManager) VerifyAndReserveExistingSecret(ctx context.Context, tenant, vmName, secretName string) (func(), error) {
	trimmedName := strings.TrimSpace(secretName)
	if trimmedName == "" {
		return func() {}, nil
	}
	if isForbiddenCloudInitTenant(tenant) {
		return nil, fmt.Errorf("%w: tenant %q is forbidden for cloud-init secrets", ErrCloudInitSystemNamespaceForbidden, tenant)
	}
	inFlightKey := tenant + "/" + trimmedName
	m.mu.Lock()
	if m.deleting[inFlightKey] {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: cloud-init Secret %s/%s is being garbage-collected", ErrCloudInitSecretNotFound, tenant, trimmedName)
	}
	m.inFlight[inFlightKey]++
	m.mu.Unlock()

	release := func() {
		m.mu.Lock()
		if m.inFlight[inFlightKey] <= 1 {
			delete(m.inFlight, inFlightKey)
		} else {
			m.inFlight[inFlightKey]--
		}
		m.mu.Unlock()
	}

	if err := m.VerifyExistingSecret(ctx, tenant, vmName, trimmedName); err != nil {
		release()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(release)
	}, nil
}

func (m *CloudInitManager) SyncLiveSecretRefs(tenantRefs map[string]map[string]struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make(map[string]map[string]struct{}, len(tenantRefs))
	for tenant, refs := range tenantRefs {
		inner := make(map[string]struct{}, len(refs))
		for name := range refs {
			inner[name] = struct{}{}
		}
		copied[tenant] = inner
	}
	m.liveRefs = copied
}

func (m *CloudInitManager) GcUnreferencedSecretsWithEngine(ctx context.Context, tenant string, engine *gitengine.Engine) ([]string, error) {
	if engine == nil || isForbiddenCloudInitTenant(tenant) || !m.IsLiveSynced() {
		return nil, nil
	}
	secrets, err := m.store.ListCloudInitSecrets(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var deleted []string
	for _, sec := range secrets {
		m.mu.Lock()
		hook := m.beforeVerifyDeleteFn
		m.mu.Unlock()
		if hook != nil {
			hook(tenant, sec.Name)
		}
		var didDelete bool
		snapErr := engine.WithTreeSnapshotLocked(func(_ string, latestFiles map[string][]byte) error {
			gitSecrets := adapters.ExtractGitCloudInitSecretsByTenant(latestFiles)[tenant]
			if _, inGit := gitSecrets[sec.Name]; inGit {
				return nil
			}
			inFlightKey := tenant + "/" + sec.Name
			m.mu.Lock()
			liveSynced := m.liveSynced
			_, inLive := m.liveRefs[tenant][sec.Name]
			pending := m.inFlight[inFlightKey] > 0
			alreadyDeleting := m.deleting[inFlightKey]
			obs := m.observer
			if !liveSynced || inLive || pending || alreadyDeleting {
				m.mu.Unlock()
				return nil
			}
			m.deleting[inFlightKey] = true
			m.mu.Unlock()
			defer func() {
				m.mu.Lock()
				delete(m.deleting, inFlightKey)
				m.mu.Unlock()
			}()
			dErr := m.store.DeleteSecret(ctx, tenant, sec.Name, sec.UID)
			if dErr != nil {
				if apierrors.IsNotFound(dErr) || apierrors.IsConflict(dErr) {
					return nil
				}
				return dErr
			}
			didDelete = true
			if obs != nil {
				obs.OnGcCloudInitSecret(sec.Labels[LabelCloudInitWork], sec.Name)
			}
			return nil
		})
		if snapErr != nil {
			return deleted, snapErr
		}
		if didDelete {
			deleted = append(deleted, sec.Name)
		}
	}
	return deleted, nil
}

func (m *CloudInitManager) GcUnreferencedSecrets(ctx context.Context, tenant string, gitSecretRefs map[string]struct{}) ([]string, error) {
	if isForbiddenCloudInitTenant(tenant) || !m.IsLiveSynced() {
		return nil, nil
	}
	secrets, err := m.store.ListCloudInitSecrets(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var deleted []string
	for _, sec := range secrets {
		m.mu.Lock()
		hook := m.beforeVerifyDeleteFn
		m.mu.Unlock()
		if hook != nil {
			hook(tenant, sec.Name)
		}
		if _, inGit := gitSecretRefs[sec.Name]; inGit {
			continue
		}
		inFlightKey := tenant + "/" + sec.Name
		m.mu.Lock()
		liveSynced := m.liveSynced
		_, inLive := m.liveRefs[tenant][sec.Name]
		pending := m.inFlight[inFlightKey] > 0
		alreadyDeleting := m.deleting[inFlightKey]
		obs := m.observer
		if !liveSynced || inLive || pending || alreadyDeleting {
			m.mu.Unlock()
			continue
		}
		m.deleting[inFlightKey] = true
		m.mu.Unlock()
		dErr := m.store.DeleteSecret(ctx, tenant, sec.Name, sec.UID)
		m.mu.Lock()
		delete(m.deleting, inFlightKey)
		m.mu.Unlock()
		if dErr != nil {
			if apierrors.IsNotFound(dErr) || apierrors.IsConflict(dErr) {
				continue
			}
			return deleted, dErr
		}
		deleted = append(deleted, sec.Name)
		if obs != nil {
			obs.OnGcCloudInitSecret(sec.Labels[LabelCloudInitWork], sec.Name)
		}
	}
	return deleted, nil
}
