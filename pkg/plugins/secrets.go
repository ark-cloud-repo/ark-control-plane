package plugins

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

var ErrSecretModifiedConcurrently = errors.New("PLUGIN_SECRET_MODIFIED_CONCURRENTLY")

type SecretMeta struct {
	Nonce           string
	UID             string
	ResourceVersion string
}

type SecretStore interface {
	UpsertSecret(ctx context.Context, pluginID string, specs []SecretSpec, updates map[string]string, deleteKeys []string) (string, []*arkv1.PluginSecretKeyStatus, error)
	GetSecretStatus(ctx context.Context, pluginID string, specs []SecretSpec) ([]*arkv1.PluginSecretKeyStatus, string, error)
	GetSecretMeta(ctx context.Context, pluginID string) (SecretMeta, bool, error)
	ReadInternalSecretValue(ctx context.Context, pluginID, key string) (string, bool, error)
	DeleteSecret(ctx context.Context, pluginID string) error
	DeleteSecretConditional(ctx context.Context, pluginID string, expected SecretMeta) error
}

func generateOpaqueSecretNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate secret revision nonce: %w", err)
	}
	return "rev-" + hex.EncodeToString(raw[:]), nil
}

func generateBearerTokenHex() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate bearer token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func buildSecretKeyStatuses(specs []SecretSpec, present map[string]bool, updatedAt time.Time) []*arkv1.PluginSecretKeyStatus {
	var ts *timestamppb.Timestamp
	if !updatedAt.IsZero() {
		ts = timestamppb.New(updatedAt)
	}
	out := make([]*arkv1.PluginSecretKeyStatus, 0, len(specs))
	seen := make(map[string]bool, len(specs))
	for _, spec := range specs {
		configured := present[spec.Key]
		item := &arkv1.PluginSecretKeyStatus{
			Key:         spec.Key,
			Configured:  configured,
			Required:    spec.Required,
			Description: spec.Description,
		}
		if configured && ts != nil {
			item.UpdatedAt = ts
		}
		out = append(out, item)
		seen[spec.Key] = true
	}
	var extras []string
	for k, ok := range present {
		if ok && !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	for _, k := range extras {
		item := &arkv1.PluginSecretKeyStatus{
			Key:        k,
			Configured: true,
		}
		if ts != nil {
			item.UpdatedAt = ts
		}
		out = append(out, item)
	}
	return out
}

func validateSecretMutations(specs []SecretSpec, updates map[string]string, deleteKeys []string) error {
	specByKey := make(map[string]SecretSpec, len(specs))
	for _, s := range specs {
		specByKey[s.Key] = s
	}
	for k, v := range updates {
		if !secretKeyRegex.MatchString(k) {
			return fmt.Errorf("invalid secret key %q", k)
		}
		if k == "PVE_ENDPOINT_URL" && strings.TrimSpace(v) != "" {
			u, err := url.Parse(strings.TrimSpace(v))
			if err != nil || u.Scheme != "https" || strings.TrimSpace(u.Host) == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return fmt.Errorf("invalid PVE_ENDPOINT_URL: must be a clean https URL without credentials, query, or fragment")
			}
		}
	}
	for _, k := range deleteKeys {
		if !secretKeyRegex.MatchString(k) {
			return fmt.Errorf("invalid delete_secret_keys entry %q", k)
		}
		if spec, ok := specByKey[k]; ok && spec.Required && spec.AutoGenerate {
			return fmt.Errorf("cannot delete required internal auth secret %q", k)
		}
	}
	return nil
}

type K8sSecretStore struct {
	kube kubernetes.Interface
}

func NewK8sSecretStore(kube kubernetes.Interface) *K8sSecretStore {
	return &K8sSecretStore{kube: kube}
}

func (s *K8sSecretStore) UpsertSecret(
	ctx context.Context,
	pluginID string,
	specs []SecretSpec,
	updates map[string]string,
	deleteKeys []string,
) (string, []*arkv1.PluginSecretKeyStatus, error) {
	if s == nil || s.kube == nil {
		return "", nil, fmt.Errorf("kubernetes client unavailable for plugin secret store")
	}
	if err := validateSecretMutations(specs, updates, deleteKeys); err != nil {
		return "", nil, err
	}
	name := PluginSecretName(pluginID)
	existing, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, name, metav1.GetOptions{})
	exists := true
	if apierrors.IsNotFound(err) {
		exists = false
		existing = nil
	} else if err != nil {
		return "", nil, fmt.Errorf("get plugin secret %s/%s: %w", PluginsNamespace, name, err)
	}

	merged := make(map[string][]byte)
	var existingNonce string
	if existing != nil {
		for k, v := range existing.Data {
			if len(v) > 0 {
				cp := make([]byte, len(v))
				copy(cp, v)
				merged[k] = cp
			}
		}
		if existing.Annotations != nil {
			existingNonce = strings.TrimSpace(existing.Annotations[AnnotationSecretRevision])
		}
	}

	changed := false
	for _, delKey := range deleteKeys {
		if _, had := merged[delKey]; had {
			delete(merged, delKey)
			changed = true
		}
	}
	for k, v := range updates {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		merged[k] = []byte(trimmed)
		changed = true
	}
	for _, spec := range specs {
		if spec.AutoGenerate && len(merged[spec.Key]) == 0 {
			tok, tokErr := generateBearerTokenHex()
			if tokErr != nil {
				return "", nil, tokErr
			}
			merged[spec.Key] = []byte(tok)
			changed = true
		}
		if spec.Required && !spec.AutoGenerate && len(merged[spec.Key]) == 0 {
			return "", nil, fmt.Errorf("required secret %q must be configured for plugin %s", spec.Key, pluginID)
		}
	}

	nonce := existingNonce
	if !exists || changed || nonce == "" {
		nextNonce, nErr := generateOpaqueSecretNonce()
		if nErr != nil {
			return "", nil, nErr
		}
		nonce = nextNonce
	}

	labels := map[string]string{
		LabelManagedByArk: "true",
		LabelPluginID:     pluginID,
	}
	anns := map[string]string{
		AnnotationFluxPrune:      "disabled",
		AnnotationSecretRevision: nonce,
	}
	now := time.Now().UTC()
	if !exists {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   PluginsNamespace,
				Labels:      labels,
				Annotations: anns,
			},
			Type: corev1.SecretTypeOpaque,
			Data: merged,
		}
		if _, cErr := s.kube.CoreV1().Secrets(PluginsNamespace).Create(ctx, sec, metav1.CreateOptions{}); cErr != nil {
			return "", nil, fmt.Errorf("create plugin secret %s/%s: %w", PluginsNamespace, name, cErr)
		}
	} else {
		updated := existing.DeepCopy()
		if updated.Labels == nil {
			updated.Labels = make(map[string]string)
		}
		updated.Labels[LabelManagedByArk] = "true"
		updated.Labels[LabelPluginID] = pluginID
		if updated.Annotations == nil {
			updated.Annotations = make(map[string]string)
		}
		updated.Annotations[AnnotationFluxPrune] = "disabled"
		updated.Annotations[AnnotationSecretRevision] = nonce
		updated.Data = merged
		if _, uErr := s.kube.CoreV1().Secrets(PluginsNamespace).Update(ctx, updated, metav1.UpdateOptions{}); uErr != nil {
			return "", nil, fmt.Errorf("update plugin secret %s/%s: %w", PluginsNamespace, name, uErr)
		}
	}

	present := make(map[string]bool, len(merged))
	for k, v := range merged {
		if len(v) > 0 {
			present[k] = true
		}
	}
	return nonce, buildSecretKeyStatuses(specs, present, now), nil
}

func (s *K8sSecretStore) GetSecretStatus(ctx context.Context, pluginID string, specs []SecretSpec) ([]*arkv1.PluginSecretKeyStatus, string, error) {
	if s == nil || s.kube == nil {
		return buildSecretKeyStatuses(specs, nil, time.Time{}), "", nil
	}
	name := PluginSecretName(pluginID)
	sec, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return buildSecretKeyStatuses(specs, nil, time.Time{}), "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("get plugin secret status %s/%s: %w", PluginsNamespace, name, err)
	}
	present := make(map[string]bool, len(sec.Data))
	for k, v := range sec.Data {
		if len(v) > 0 {
			present[k] = true
		}
	}
	var nonce string
	if sec.Annotations != nil {
		nonce = strings.TrimSpace(sec.Annotations[AnnotationSecretRevision])
	}
	return buildSecretKeyStatuses(specs, present, sec.CreationTimestamp.Time), nonce, nil
}

func (s *K8sSecretStore) ReadInternalSecretValue(ctx context.Context, pluginID, key string) (string, bool, error) {
	if s == nil || s.kube == nil {
		return "", false, nil
	}
	sec, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, PluginSecretName(pluginID), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	val, ok := sec.Data[key]
	if !ok || len(val) == 0 {
		return "", false, nil
	}
	return strings.TrimSpace(string(val)), true, nil
}

func (s *K8sSecretStore) DeleteSecret(ctx context.Context, pluginID string) error {
	if s == nil || s.kube == nil {
		return nil
	}
	name := PluginSecretName(pluginID)
	sec, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if sec.Labels[LabelManagedByArk] != "true" || sec.Labels[LabelPluginID] != pluginID {
		return fmt.Errorf("refusing to delete unmanaged secret %s/%s", PluginsNamespace, name)
	}
	uid := sec.UID
	opts := metav1.DeleteOptions{}
	if uid != "" {
		opts.Preconditions = &metav1.Preconditions{UID: &uid}
	}
	if delErr := s.kube.CoreV1().Secrets(PluginsNamespace).Delete(ctx, name, opts); delErr != nil && !apierrors.IsNotFound(delErr) {
		return delErr
	}
	return nil
}

func (s *K8sSecretStore) GetSecretMeta(ctx context.Context, pluginID string) (SecretMeta, bool, error) {
	if s == nil || s.kube == nil {
		return SecretMeta{}, false, nil
	}
	name := PluginSecretName(pluginID)
	sec, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return SecretMeta{}, false, nil
	}
	if err != nil {
		return SecretMeta{}, false, err
	}
	nonce := ""
	if sec.Annotations != nil {
		nonce = strings.TrimSpace(sec.Annotations[AnnotationSecretRevision])
	}
	return SecretMeta{
		Nonce:           nonce,
		UID:             string(sec.UID),
		ResourceVersion: strings.TrimSpace(sec.ResourceVersion),
	}, true, nil
}

func (s *K8sSecretStore) DeleteSecretConditional(ctx context.Context, pluginID string, expected SecretMeta) error {
	if s == nil || s.kube == nil {
		return nil
	}
	name := PluginSecretName(pluginID)
	sec, err := s.kube.CoreV1().Secrets(PluginsNamespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if sec.Labels[LabelManagedByArk] != "true" || sec.Labels[LabelPluginID] != pluginID {
		return fmt.Errorf("refusing to delete unmanaged secret %s/%s", PluginsNamespace, name)
	}
	curNonce := ""
	if sec.Annotations != nil {
		curNonce = strings.TrimSpace(sec.Annotations[AnnotationSecretRevision])
	}
	if string(sec.UID) != expected.UID ||
		strings.TrimSpace(sec.ResourceVersion) != expected.ResourceVersion ||
		curNonce != expected.Nonce {
		return ErrSecretModifiedConcurrently
	}
	uid := types.UID(expected.UID)
	rv := expected.ResourceVersion
	opts := metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{
			UID:             &uid,
			ResourceVersion: &rv,
		},
	}
	delErr := s.kube.CoreV1().Secrets(PluginsNamespace).Delete(ctx, name, opts)
	if delErr == nil || apierrors.IsNotFound(delErr) {
		return nil
	}
	if apierrors.IsConflict(delErr) {
		return ErrSecretModifiedConcurrently
	}
	return delErr
}

type memorySecretRecord struct {
	data      map[string]string
	nonce     string
	uid       string
	rv        uint64
	updatedAt time.Time
}

type MemorySecretStore struct {
	mu      sync.RWMutex
	nextUID uint64
	records map[string]*memorySecretRecord
}

func NewMemorySecretStore() *MemorySecretStore {
	return &MemorySecretStore{
		records: make(map[string]*memorySecretRecord),
	}
}

func (m *MemorySecretStore) UpsertSecret(
	_ context.Context,
	pluginID string,
	specs []SecretSpec,
	updates map[string]string,
	deleteKeys []string,
) (string, []*arkv1.PluginSecretKeyStatus, error) {
	if err := validateSecretMutations(specs, updates, deleteKeys); err != nil {
		return "", nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, exists := m.records[pluginID]
	merged := make(map[string]string)
	var existingNonce string
	if exists {
		for k, v := range rec.data {
			merged[k] = v
		}
		existingNonce = rec.nonce
	}
	changed := false
	for _, delKey := range deleteKeys {
		if _, had := merged[delKey]; had {
			delete(merged, delKey)
			changed = true
		}
	}
	for k, v := range updates {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		merged[k] = trimmed
		changed = true
	}
	for _, spec := range specs {
		if spec.AutoGenerate && strings.TrimSpace(merged[spec.Key]) == "" {
			tok, err := generateBearerTokenHex()
			if err != nil {
				return "", nil, err
			}
			merged[spec.Key] = tok
			changed = true
		}
		if spec.Required && !spec.AutoGenerate && strings.TrimSpace(merged[spec.Key]) == "" {
			return "", nil, fmt.Errorf("required secret %q must be configured for plugin %s", spec.Key, pluginID)
		}
	}
	nonce := existingNonce
	if !exists || changed || nonce == "" {
		nextNonce, err := generateOpaqueSecretNonce()
		if err != nil {
			return "", nil, err
		}
		nonce = nextNonce
	}
	now := time.Now().UTC()
	var uid string
	var rv uint64
	if exists && rec != nil {
		uid = rec.uid
		rv = rec.rv + 1
	} else {
		m.nextUID++
		uid = "mem-sec-" + strconv.FormatUint(m.nextUID, 10)
		rv = 1
	}
	m.records[pluginID] = &memorySecretRecord{
		data:      merged,
		nonce:     nonce,
		uid:       uid,
		rv:        rv,
		updatedAt: now,
	}
	present := make(map[string]bool, len(merged))
	for k, v := range merged {
		if strings.TrimSpace(v) != "" {
			present[k] = true
		}
	}
	return nonce, buildSecretKeyStatuses(specs, present, now), nil
}

func (m *MemorySecretStore) GetSecretStatus(_ context.Context, pluginID string, specs []SecretSpec) ([]*arkv1.PluginSecretKeyStatus, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[pluginID]
	if !ok {
		return buildSecretKeyStatuses(specs, nil, time.Time{}), "", nil
	}
	present := make(map[string]bool, len(rec.data))
	for k, v := range rec.data {
		if strings.TrimSpace(v) != "" {
			present[k] = true
		}
	}
	return buildSecretKeyStatuses(specs, present, rec.updatedAt), rec.nonce, nil
}

func (m *MemorySecretStore) ReadInternalSecretValue(_ context.Context, pluginID, key string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[pluginID]
	if !ok {
		return "", false, nil
	}
	v, has := rec.data[key]
	if !has || strings.TrimSpace(v) == "" {
		return "", false, nil
	}
	return strings.TrimSpace(v), true, nil
}

func (m *MemorySecretStore) GetSecretMeta(_ context.Context, pluginID string) (SecretMeta, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[pluginID]
	if !ok {
		return SecretMeta{}, false, nil
	}
	return SecretMeta{
		Nonce:           rec.nonce,
		UID:             rec.uid,
		ResourceVersion: strconv.FormatUint(rec.rv, 10),
	}, true, nil
}

func (m *MemorySecretStore) DeleteSecret(_ context.Context, pluginID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, pluginID)
	return nil
}

func (m *MemorySecretStore) DeleteSecretConditional(_ context.Context, pluginID string, expected SecretMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[pluginID]
	if !ok {
		return nil
	}
	if rec.uid != expected.UID || strconv.FormatUint(rec.rv, 10) != expected.ResourceVersion || rec.nonce != expected.Nonce {
		return ErrSecretModifiedConcurrently
	}
	delete(m.records, pluginID)
	return nil
}
