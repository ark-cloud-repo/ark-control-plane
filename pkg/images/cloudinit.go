package images

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	LabelCloudInitSecret = "ark.cloud/cloudinit-secret"
	LabelCloudInitWork   = "ark.cloud/workload"
	AnnotationFluxPrune  = "kustomize.toolkit.fluxcd.io/prune"
)

type CloudInitObserver interface {
	OnPrepareCloudInitSecret(vmName, secretName string)
	OnFailCloudInitCommit(vmName, secretName string)
	OnGcCloudInitSecret(vmName, secretName string)
}

type CloudInitSecretStore interface {
	CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error
	ListCloudInitSecrets(ctx context.Context, tenant string) ([]corev1.Secret, error)
	DeleteSecret(ctx context.Context, tenant, name string) error
}

type K8sCloudInitSecretStore struct {
	kube kubernetes.Interface
}

func NewK8sCloudInitSecretStore(kube kubernetes.Interface) *K8sCloudInitSecretStore {
	return &K8sCloudInitSecretStore{kube: kube}
}

func (k *K8sCloudInitSecretStore) CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error {
	if k.kube == nil {
		return fmt.Errorf("kubernetes client unavailable")
	}
	_, err := k.kube.CoreV1().Secrets(tenant).Create(ctx, sec, metav1.CreateOptions{})
	return err
}

func (k *K8sCloudInitSecretStore) ListCloudInitSecrets(ctx context.Context, tenant string) ([]corev1.Secret, error) {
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

func (k *K8sCloudInitSecretStore) DeleteSecret(ctx context.Context, tenant, name string) error {
	if k.kube == nil {
		return nil
	}
	err := k.kube.CoreV1().Secrets(tenant).Delete(ctx, name, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

type MemoryCloudInitSecretStore struct {
	mu      sync.Mutex
	secrets map[string]map[string]*corev1.Secret
}

func NewMemoryCloudInitSecretStore() *MemoryCloudInitSecretStore {
	return &MemoryCloudInitSecretStore{
		secrets: make(map[string]map[string]*corev1.Secret),
	}
}

func (m *MemoryCloudInitSecretStore) CreateImmutableSecret(_ context.Context, tenant string, sec *corev1.Secret) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] == nil {
		m.secrets[tenant] = make(map[string]*corev1.Secret)
	}
	if _, exists := m.secrets[tenant][sec.Name]; exists {
		return fmt.Errorf("secret %s/%s already exists", tenant, sec.Name)
	}
	m.secrets[tenant][sec.Name] = sec.DeepCopy()
	return nil
}

func (m *MemoryCloudInitSecretStore) ListCloudInitSecrets(_ context.Context, tenant string) ([]corev1.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]corev1.Secret, 0, len(m.secrets[tenant]))
	for _, sec := range m.secrets[tenant] {
		out = append(out, *sec.DeepCopy())
	}
	return out, nil
}

func (m *MemoryCloudInitSecretStore) DeleteSecret(_ context.Context, tenant, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[tenant] != nil {
		delete(m.secrets[tenant], name)
	}
	return nil
}

func (m *MemoryCloudInitSecretStore) GetSecret(tenant, name string) (*corev1.Secret, bool) {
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
	mu       sync.Mutex
	store    CloudInitSecretStore
	seqByVM  map[string]uint64
	inFlight map[string]bool
	liveRefs map[string]map[string]struct{}
	observer CloudInitObserver
}

func NewCloudInitManager(store CloudInitSecretStore) *CloudInitManager {
	if store == nil {
		store = NewMemoryCloudInitSecretStore()
	}
	return &CloudInitManager{
		store:    store,
		seqByVM:  make(map[string]uint64),
		inFlight: make(map[string]bool),
		liveRefs: make(map[string]map[string]struct{}),
	}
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
	maxSeq := m.seqByVM[vmKey]
	if listErr == nil {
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
	}
	nextSeq := maxSeq + 1
	m.seqByVM[vmKey] = nextSeq
	secretName := fmt.Sprintf("%s-cloudinit-v%d-%s", vmName, nextSeq, shortHash)
	inFlightKey := tenant + "/" + secretName
	if !dryRun {
		m.inFlight[inFlightKey] = true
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
		delete(m.inFlight, inFlightKey)
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("create immutable cloud-init Secret %s/%s: %w", tenant, secretName, err)
	}
	if obs != nil {
		obs.OnPrepareCloudInitSecret(vmName, secretName)
	}

	released := false
	releaseFn := func(committed bool) {
		m.mu.Lock()
		if released {
			m.mu.Unlock()
			return
		}
		released = true
		delete(m.inFlight, inFlightKey)
		curObs := m.observer
		m.mu.Unlock()
		if !committed && curObs != nil {
			curObs.OnFailCloudInitCommit(vmName, secretName)
		}
	}
	return ref, releaseFn, nil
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

func (m *CloudInitManager) GcUnreferencedSecrets(ctx context.Context, tenant string, gitSecretRefs map[string]struct{}) ([]string, error) {
	secrets, err := m.store.ListCloudInitSecrets(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var deleted []string
	for _, sec := range secrets {
		if _, inGit := gitSecretRefs[sec.Name]; inGit {
			continue
		}
		m.mu.Lock()
		_, inLive := m.liveRefs[tenant][sec.Name]
		_, pending := m.inFlight[tenant+"/"+sec.Name]
		obs := m.observer
		m.mu.Unlock()
		if inLive || pending {
			continue
		}
		if dErr := m.store.DeleteSecret(ctx, tenant, sec.Name); dErr != nil {
			return deleted, dErr
		}
		deleted = append(deleted, sec.Name)
		if obs != nil {
			obs.OnGcCloudInitSecret(sec.Labels[LabelCloudInitWork], sec.Name)
		}
	}
	return deleted, nil
}
