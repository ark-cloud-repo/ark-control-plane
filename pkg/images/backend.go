package images

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

const (
	ImagesNamespace           = "ark-images"
	CDINamespace              = "cdi"
	CDISignerBundleName       = "cdi-uploadproxy-signer-bundle"
	DefaultCDIUploadProxyURL  = "https://cdi-uploadproxy.cdi.svc:443/v1beta1/upload"
	DefaultUploadReadyTimeout = 2 * time.Minute
	streamCopyBufferSize      = 64 * 1024
)

var (
	gvrDataVolume         = schema.GroupVersionResource{Group: "cdi.kubevirt.io", Version: "v1beta1", Resource: "datavolumes"}
	gvrDataSource         = schema.GroupVersionResource{Group: "cdi.kubevirt.io", Version: "v1beta1", Resource: "datasources"}
	gvrUploadTokenRequest = schema.GroupVersionResource{Group: "upload.cdi.kubevirt.io", Version: "v1beta1", Resource: "uploadtokenrequests"}
)

type Backend interface {
	CreateUploadDataVolume(ctx context.Context, id, storagePool string, pvcGiB uint64, labels, annotations map[string]string) error
	CreateDataSource(ctx context.Context, id string, labels, annotations map[string]string) error
	WaitUploadReadyAndOpenStream(ctx context.Context, id string, body io.Reader) error
	WaitDataSourceReady(ctx context.Context, id string) error
	MarkImageVerified(ctx context.Context, id, sha256Hex string, sizeBytes, virtualDiskGiB uint64) error
	DeleteImageObjects(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error
	CreateOciConfigMap(ctx context.Context, img *arkv1.CatalogImage) error
}

type MemoryVolumeRecord struct {
	ID             string
	SourceKind     string
	StoragePool    string
	PVCGiB         uint64
	DSReady        bool
	Verified       bool
	SHA256         string
	SizeBytes      uint64
	VirtualDiskGiB uint64
	Data           []byte
	Deleted        bool
}

type MemoryBackend struct {
	mu                 sync.Mutex
	Volumes            map[string]*MemoryVolumeRecord
	OCIConfigs         map[string]map[string]string
	OnUploadHook       func(ctx context.Context, id string, body io.Reader) ([]byte, error)
	OnMarkVerifiedHook func(ctx context.Context, id string) error
	OnDeleteHook       func(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		Volumes:    make(map[string]*MemoryVolumeRecord),
		OCIConfigs: make(map[string]map[string]string),
	}
}

func (m *MemoryBackend) CreateUploadDataVolume(_ context.Context, id, storagePool string, pvcGiB uint64, _, _ map[string]string) error {
	if strings.TrimSpace(storagePool) == "" {
		return fmt.Errorf("storageClassName is required for upload DataVolume")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Volumes[id] = &MemoryVolumeRecord{
		ID:          id,
		SourceKind:  "Upload",
		StoragePool: storagePool,
		PVCGiB:      pvcGiB,
	}
	return nil
}

func (m *MemoryBackend) CreateDataSource(_ context.Context, id string, _, _ map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, ok := m.Volumes[id]; ok {
		rec.Deleted = false
	}
	return nil
}

func (m *MemoryBackend) WaitUploadReadyAndOpenStream(ctx context.Context, id string, body io.Reader) error {
	m.mu.Lock()
	hook := m.OnUploadHook
	m.mu.Unlock()

	var payload []byte
	var err error
	if hook != nil {
		payload, err = hook(ctx, id, body)
	} else {
		buf := make([]byte, streamCopyBufferSize)
		var out bytes.Buffer
		_, err = io.CopyBuffer(&out, body, buf)
		payload = out.Bytes()
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if rec, ok := m.Volumes[id]; ok {
		rec.Data = payload
	}
	m.mu.Unlock()
	return nil
}

func (m *MemoryBackend) WaitDataSourceReady(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.Volumes[id]
	if !ok {
		return fmt.Errorf("DataVolume %s not found", id)
	}
	rec.DSReady = true
	return nil
}

func (m *MemoryBackend) MarkImageVerified(ctx context.Context, id, sha256Hex string, sizeBytes, virtualDiskGiB uint64) error {
	m.mu.Lock()
	hook := m.OnMarkVerifiedHook
	rec, ok := m.Volumes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("DataVolume %s not found", id)
	}
	rec.Verified = true
	rec.SHA256 = sha256Hex
	rec.SizeBytes = sizeBytes
	rec.VirtualDiskGiB = virtualDiskGiB
	m.mu.Unlock()
	if hook != nil {
		return hook(ctx, id)
	}
	return nil
}

func (m *MemoryBackend) DeleteImageObjects(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error {
	m.mu.Lock()
	hook := m.OnDeleteHook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, id, sourceType); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if sourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI {
		delete(m.OCIConfigs, id)
		return nil
	}
	if rec, ok := m.Volumes[id]; ok {
		rec.Deleted = true
		rec.DSReady = false
	}
	delete(m.Volumes, id)
	return nil
}

func (m *MemoryBackend) CreateOciConfigMap(_ context.Context, img *arkv1.CatalogImage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.OCIConfigs[img.Id] = map[string]string{
		"name":         img.Name,
		"os_family":    img.OsFamily,
		"arch":         img.Arch,
		"oci_ref":      img.SourceRef,
		"min_disk_gib": fmt.Sprintf("%d", img.MinDiskGib),
	}
	return nil
}

func (m *MemoryBackend) WaitUploadReady(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Volumes[id]; !ok {
		return fmt.Errorf("DataVolume %s not found", id)
	}
	return nil
}

func (m *MemoryBackend) IssueUploadTokenAndCA(_ context.Context, id string) (string, string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Volumes[id]; !ok {
		return "", "", "", fmt.Errorf("DataVolume %s not found", id)
	}
	return "mem-cdi-upload-token-" + id, "", DefaultCDIUploadProxyURL, nil
}

func (m *MemoryBackend) DeleteMigrationStagingObjects(ctx context.Context, id string) error {
	return m.DeleteImageObjects(ctx, id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
}

type K8sBackend struct {
	kube               kubernetes.Interface
	dyn                dynamic.Interface
	uploadProxyURL     string
	uploadReadyTimeout time.Duration
}

func NewK8sBackend(kube kubernetes.Interface, dyn dynamic.Interface, uploadProxyURL string) *K8sBackend {
	if strings.TrimSpace(uploadProxyURL) == "" {
		uploadProxyURL = DefaultCDIUploadProxyURL
	}
	return &K8sBackend{
		kube:               kube,
		dyn:                dyn,
		uploadProxyURL:     uploadProxyURL,
		uploadReadyTimeout: DefaultUploadReadyTimeout,
	}
}

func (k *K8sBackend) SetUploadReadyTimeout(d time.Duration) {
	k.uploadReadyTimeout = d
}

func (k *K8sBackend) effectiveUploadReadyTimeout() time.Duration {
	if k.uploadReadyTimeout <= 0 {
		return DefaultUploadReadyTimeout
	}
	return k.uploadReadyTimeout
}

var ErrCDIUploadFailed = errors.New("CDI_UPLOAD_FAILED")

func (k *K8sBackend) CreateUploadDataVolume(ctx context.Context, id, storagePool string, pvcGiB uint64, labels, annotations map[string]string) error {
	if k.dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	if strings.TrimSpace(storagePool) == "" {
		return fmt.Errorf("storageClassName is required for upload DataVolume")
	}
	mergedAnns := map[string]any{
		"cdi.kubevirt.io/storage.bind.immediate.requested": "true",
		"cdi.kubevirt.io/storage.deleteAfterCompletion":    "false",
	}
	for key, val := range annotations {
		mergedAnns[key] = val
	}
	mergedLabels := map[string]any{
		"app.kubernetes.io/managed-by": "ark-control-plane",
		"ark.cloud/catalog-image":      "true",
	}
	for key, val := range labels {
		mergedLabels[key] = val
	}
	dv := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        id,
				"namespace":   ImagesNamespace,
				"labels":      mergedLabels,
				"annotations": mergedAnns,
			},
			"spec": map[string]any{
				"source": map[string]any{
					"upload": map[string]any{},
				},
				"storage": map[string]any{
					"accessModes":      []any{"ReadWriteOnce"},
					"storageClassName": storagePool,
					"resources": map[string]any{
						"requests": map[string]any{
							"storage": fmt.Sprintf("%dGi", pvcGiB),
						},
					},
				},
			},
		},
	}
	_, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, dv, metav1.CreateOptions{})
	return err
}

func (k *K8sBackend) CreateDataSource(ctx context.Context, id string, labels, annotations map[string]string) error {
	if k.dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	mergedLabels := map[string]any{
		"app.kubernetes.io/managed-by": "ark-control-plane",
		"ark.cloud/catalog-image":      "true",
	}
	for key, val := range labels {
		mergedLabels[key] = val
	}
	mergedAnns := map[string]any{}
	for key, val := range annotations {
		mergedAnns[key] = val
	}
	ds := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataSource",
			"metadata": map[string]any{
				"name":        id,
				"namespace":   ImagesNamespace,
				"labels":      mergedLabels,
				"annotations": mergedAnns,
			},
			"spec": map[string]any{
				"source": map[string]any{
					"pvc": map[string]any{
						"name":      id,
						"namespace": ImagesNamespace,
					},
				},
			},
		},
	}
	_, err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, ds, metav1.CreateOptions{})
	return err
}

func (k *K8sBackend) WaitUploadReadyAndOpenStream(ctx context.Context, id string, body io.Reader) error {
	if k.dyn == nil || k.kube == nil {
		return fmt.Errorf("kubernetes client unavailable")
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, k.effectiveUploadReadyTimeout())
	err := k.waitDVCondition(waitCtx, id, "UploadReady")
	waitCancel()
	if err != nil {
		return err
	}
	tokenReq := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "upload.cdi.kubevirt.io/v1beta1",
			"kind":       "UploadTokenRequest",
			"metadata": map[string]any{
				"name":      id,
				"namespace": ImagesNamespace,
			},
			"spec": map[string]any{
				"pvcName": id,
			},
		},
	}
	created, err := k.dyn.Resource(gvrUploadTokenRequest).Namespace(ImagesNamespace).Create(ctx, tokenReq, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create UploadTokenRequest: %w", err)
	}
	token, _, _ := unstructured.NestedString(created.Object, "status", "token")
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("UploadTokenRequest returned empty token")
	}
	caPool, err := k.loadUploadProxyCA(ctx)
	if err != nil {
		return err
	}

	pipeReader, pipeWriter := io.Pipe()
	copyErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, streamCopyBufferSize)
		_, copyErr := io.CopyBuffer(pipeWriter, body, buf)
		_ = pipeWriter.CloseWithError(copyErr)
		copyErrCh <- copyErr
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.uploadProxyURL, pipeReader)
	if err != nil {
		_ = pipeReader.Close()
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		_ = pipeReader.Close()
		return fmt.Errorf("%w: cdi-uploadproxy upload failed: %w", ErrCDIUploadFailed, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if copyErr := <-copyErrCh; copyErr != nil {
		return fmt.Errorf("%w: stream to cdi-uploadproxy failed: %w", ErrCDIUploadFailed, copyErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: cdi-uploadproxy returned status %d: %s", ErrCDIUploadFailed, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (k *K8sBackend) WaitDataSourceReady(ctx context.Context, id string) error {
	if k.dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		dvReady := false
		dv, dvErr := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if dvErr != nil {
			if apierrors.IsNotFound(dvErr) {
				return fmt.Errorf("DataVolume %s not found: %w", id, dvErr)
			}
		} else {
			phase, _, _ := unstructured.NestedString(dv.Object, "status", "phase")
			if strings.EqualFold(phase, "Failed") {
				return fmt.Errorf("DataVolume %s entered Failed phase", id)
			}
			if strings.EqualFold(phase, "Succeeded") {
				dvReady = true
			}
		}
		dsReady := false
		ds, dsErr := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if dsErr == nil {
			dsReady = hasUnstructuredCondition(ds, "Ready")
		}
		if dvReady && dsReady {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for DataVolume/DataSource %s Ready: %w", id, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (k *K8sBackend) MarkImageVerified(ctx context.Context, id, sha256Hex string, sizeBytes, virtualDiskGiB uint64) error {
	if k.dyn == nil {
		return nil
	}
	patchPayload := fmt.Sprintf(
		`{"metadata":{"annotations":{"ark.cloud/image-verified":"true","ark.cloud/image-sha256":%q,"ark.cloud/image-size-bytes":"%d","ark.cloud/image-virtual-gib":"%d"}}}`,
		sha256Hex,
		sizeBytes,
		virtualDiskGiB,
	)
	if _, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Patch(ctx, id, types.MergePatchType, []byte(patchPayload), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("mark DataVolume %s verified: %w", id, err)
	}
	if _, err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Patch(ctx, id, types.MergePatchType, []byte(patchPayload), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("mark DataSource %s verified: %w", id, err)
	}
	return nil
}

func hasUnstructuredCondition(u *unstructured.Unstructured, wantType string) bool {
	if u == nil {
		return false
	}
	conds, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return false
	}
	for _, item := range conds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if cType, _ := m["type"].(string); cType == wantType {
			if status, _ := m["status"].(string); strings.EqualFold(status, "True") {
				return true
			}
		}
	}
	return false
}

func (k *K8sBackend) waitDVCondition(ctx context.Context, id, wantType string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		dv, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("DataVolume %s not found: %w", id, err)
			}
		} else {
			phase, _, _ := unstructured.NestedString(dv.Object, "status", "phase")
			if strings.EqualFold(phase, "Failed") {
				return fmt.Errorf("DataVolume %s entered Failed phase", id)
			}
			if phase == "Succeeded" && wantType == "Ready" {
				return nil
			}
			if phase == "UploadReady" && wantType == "UploadReady" {
				return nil
			}
			if hasUnstructuredCondition(dv, wantType) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for DataVolume %s %s: %w", id, wantType, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (k *K8sBackend) loadUploadProxyCA(ctx context.Context) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if cm, err := k.kube.CoreV1().ConfigMaps(CDINamespace).Get(ctx, CDISignerBundleName, metav1.GetOptions{}); err == nil {
		for _, val := range cm.Data {
			pool.AppendCertsFromPEM([]byte(val))
		}
		return pool, nil
	}
	sec, err := k.kube.CoreV1().Secrets(CDINamespace).Get(ctx, CDISignerBundleName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("load %s/%s: %w", CDINamespace, CDISignerBundleName, err)
	}
	for _, val := range sec.Data {
		pool.AppendCertsFromPEM(val)
	}
	return pool, nil
}

func hasManagedCatalogLabels(labels map[string]string) bool {
	return labels != nil &&
		labels["ark.cloud/catalog-image"] == "true" &&
		labels["app.kubernetes.io/managed-by"] == "ark-control-plane"
}

func pvcOwnedByManagedDV(pvc *corev1.PersistentVolumeClaim, dv *unstructured.Unstructured) bool {
	if pvc == nil || dv == nil || !hasManagedCatalogLabels(dv.GetLabels()) {
		return false
	}
	dvUID := dv.GetUID()
	if dvUID == "" {
		return false
	}
	for _, ref := range pvc.OwnerReferences {
		if ref.Kind == "DataVolume" && ref.Name == dv.GetName() && ref.UID == dvUID {
			return true
		}
	}
	return false
}

func deleteOptionsWithUID(uid types.UID) (metav1.DeleteOptions, error) {
	if uid == "" {
		return metav1.DeleteOptions{}, fmt.Errorf("%w: object missing UID precondition", ErrImageOwnershipUncertain)
	}
	u := uid
	return metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &u},
	}, nil
}

func (k *K8sBackend) DeleteImageObjects(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error {
	if sourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI {
		if k.kube == nil {
			return nil
		}
		cm, err := k.kube.CoreV1().ConfigMaps(ImagesNamespace).Get(ctx, "img-oci-"+id, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !hasManagedCatalogLabels(cm.Labels) {
			return fmt.Errorf("%w: ConfigMap %s/%s is not managed by ark-control-plane", ErrImageOwnershipUncertain, ImagesNamespace, cm.Name)
		}
		if cm.UID == "" {
			return fmt.Errorf("%w: ConfigMap %s/%s missing UID", ErrImageOwnershipUncertain, ImagesNamespace, cm.Name)
		}
		delOpts, err := deleteOptionsWithUID(cm.UID)
		if err != nil {
			return err
		}
		err = k.kube.CoreV1().ConfigMaps(ImagesNamespace).Delete(ctx, cm.Name, delOpts)
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	}

	var dsObj, dvObj *unstructured.Unstructured
	var pvcObj *corev1.PersistentVolumeClaim
	var inspectErrs []error

	if k.dyn != nil {
		gotDS, err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				inspectErrs = append(inspectErrs, err)
			}
		} else {
			dsObj = gotDS
			if !hasManagedCatalogLabels(dsObj.GetLabels()) {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: DataSource %s/%s is not managed by ark-control-plane", ErrImageOwnershipUncertain, ImagesNamespace, id))
			} else if dsObj.GetUID() == "" {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: DataSource %s/%s missing UID", ErrImageOwnershipUncertain, ImagesNamespace, id))
			}
		}

		gotDV, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				inspectErrs = append(inspectErrs, err)
			}
		} else {
			dvObj = gotDV
			if !hasManagedCatalogLabels(dvObj.GetLabels()) {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: DataVolume %s/%s is not managed by ark-control-plane", ErrImageOwnershipUncertain, ImagesNamespace, id))
			} else if dvObj.GetUID() == "" {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: DataVolume %s/%s missing UID", ErrImageOwnershipUncertain, ImagesNamespace, id))
			}
		}
	}

	if k.kube != nil {
		gotPVC, err := k.kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				inspectErrs = append(inspectErrs, err)
			}
		} else {
			pvcObj = gotPVC
			if !hasManagedCatalogLabels(pvcObj.Labels) && !pvcOwnedByManagedDV(pvcObj, dvObj) {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: PersistentVolumeClaim %s/%s is not managed by ark-control-plane", ErrImageOwnershipUncertain, ImagesNamespace, id))
			} else if pvcObj.UID == "" {
				inspectErrs = append(inspectErrs, fmt.Errorf("%w: PersistentVolumeClaim %s/%s missing UID", ErrImageOwnershipUncertain, ImagesNamespace, id))
			}
		}
	}

	if len(inspectErrs) > 0 {
		return errors.Join(inspectErrs...)
	}

	var delErrs []error
	if k.dyn != nil {
		if dsObj != nil {
			delOpts, optErr := deleteOptionsWithUID(dsObj.GetUID())
			if optErr != nil {
				delErrs = append(delErrs, optErr)
			} else if err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Delete(ctx, id, delOpts); err != nil && !apierrors.IsNotFound(err) {
				delErrs = append(delErrs, err)
			}
		}
		if dvObj != nil {
			delOpts, optErr := deleteOptionsWithUID(dvObj.GetUID())
			if optErr != nil {
				delErrs = append(delErrs, optErr)
			} else if err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Delete(ctx, id, delOpts); err != nil && !apierrors.IsNotFound(err) {
				delErrs = append(delErrs, err)
			}
		}
	}
	if k.kube != nil && pvcObj != nil {
		delOpts, optErr := deleteOptionsWithUID(pvcObj.UID)
		if optErr != nil {
			delErrs = append(delErrs, optErr)
		} else if err := k.kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Delete(ctx, id, delOpts); err != nil && !apierrors.IsNotFound(err) {
			delErrs = append(delErrs, err)
		}
	}
	return errors.Join(delErrs...)
}

func (k *K8sBackend) CreateOciConfigMap(ctx context.Context, img *arkv1.CatalogImage) error {
	if k.kube == nil {
		return fmt.Errorf("kubernetes client unavailable")
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "img-oci-" + img.Id,
			Namespace: ImagesNamespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/catalog-image":      "true",
			},
		},
		Data: map[string]string{
			"id":           img.Id,
			"name":         img.Name,
			"os_family":    img.OsFamily,
			"arch":         img.Arch,
			"oci_ref":      img.SourceRef,
			"min_disk_gib": fmt.Sprintf("%d", img.MinDiskGib),
		},
	}
	_, err := k.kube.CoreV1().ConfigMaps(ImagesNamespace).Create(ctx, cm, metav1.CreateOptions{})
	return err
}

func (k *K8sBackend) WaitUploadReady(ctx context.Context, id string) error {
	if k.dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	waitCtx, cancel := context.WithTimeout(ctx, k.effectiveUploadReadyTimeout())
	defer cancel()
	return k.waitDVCondition(waitCtx, id, "UploadReady")
}

func (k *K8sBackend) IssueUploadTokenAndCA(ctx context.Context, id string) (string, string, string, error) {
	if k.dyn == nil || k.kube == nil {
		return "", "", "", fmt.Errorf("kubernetes client unavailable")
	}
	tokenReq := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "upload.cdi.kubevirt.io/v1beta1",
			"kind":       "UploadTokenRequest",
			"metadata": map[string]any{
				"name":      id,
				"namespace": ImagesNamespace,
			},
			"spec": map[string]any{
				"pvcName": id,
			},
		},
	}
	created, err := k.dyn.Resource(gvrUploadTokenRequest).Namespace(ImagesNamespace).Create(ctx, tokenReq, metav1.CreateOptions{})
	if err != nil {
		return "", "", "", fmt.Errorf("create UploadTokenRequest: %w", err)
	}
	token, _, _ := unstructured.NestedString(created.Object, "status", "token")
	if strings.TrimSpace(token) == "" {
		return "", "", "", fmt.Errorf("UploadTokenRequest returned empty token")
	}
	caPEM, err := k.loadUploadProxyCAPEM(ctx)
	if err != nil {
		return "", "", "", err
	}
	return token, caPEM, k.uploadProxyURL, nil
}

func (k *K8sBackend) loadUploadProxyCAPEM(ctx context.Context) (string, error) {
	var b strings.Builder
	if cm, err := k.kube.CoreV1().ConfigMaps(CDINamespace).Get(ctx, CDISignerBundleName, metav1.GetOptions{}); err == nil {
		for _, val := range cm.Data {
			trimmed := strings.TrimSpace(val)
			if trimmed != "" {
				b.WriteString(trimmed)
				b.WriteByte('\n')
			}
		}
		if b.Len() > 0 {
			return b.String(), nil
		}
	}
	sec, err := k.kube.CoreV1().Secrets(CDINamespace).Get(ctx, CDISignerBundleName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("load %s/%s: %w", CDINamespace, CDISignerBundleName, err)
	}
	for _, val := range sec.Data {
		trimmed := strings.TrimSpace(string(val))
		if trimmed != "" {
			b.WriteString(trimmed)
			b.WriteByte('\n')
		}
	}
	return b.String(), nil
}

func (k *K8sBackend) DeleteMigrationStagingObjects(ctx context.Context, id string) error {
	if err := k.DeleteImageObjects(ctx, id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD); err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		dsGone, dvGone, pvcGone := true, true, true
		if k.dyn != nil {
			if _, err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(waitCtx, id, metav1.GetOptions{}); err == nil {
				dsGone = false
			} else if !apierrors.IsNotFound(err) {
				return err
			}
			if _, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(waitCtx, id, metav1.GetOptions{}); err == nil {
				dvGone = false
			} else if !apierrors.IsNotFound(err) {
				return err
			}
		}
		if k.kube != nil {
			if _, err := k.kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Get(waitCtx, id, metav1.GetOptions{}); err == nil {
				pvcGone = false
			} else if !apierrors.IsNotFound(err) {
				return err
			}
		}
		if dsGone && dvGone && pvcGone {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("timed out waiting for staging DataVolume %s cleanup: %w", id, waitCtx.Err())
		case <-ticker.C:
		}
	}
}
