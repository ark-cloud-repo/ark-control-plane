package images

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

const (
	ImagesNamespace          = "ark-images"
	CDINamespace             = "cdi"
	CDISignerBundleName      = "cdi-uploadproxy-signer-bundle"
	DefaultCDIUploadProxyURL = "https://cdi-uploadproxy.cdi.svc.cluster.local:443/v1beta1/upload"
	streamCopyBufferSize     = 64 * 1024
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
	DeleteImageObjects(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error
	CreateOciConfigMap(ctx context.Context, img *arkv1.CatalogImage) error
}

type MemoryVolumeRecord struct {
	ID          string
	SourceKind  string
	StoragePool string
	PVCGiB      uint64
	DSReady     bool
	Data        []byte
	Deleted     bool
}

type MemoryBackend struct {
	mu           sync.Mutex
	Volumes      map[string]*MemoryVolumeRecord
	OCIConfigs   map[string]map[string]string
	OnUploadHook func(ctx context.Context, id string, body io.Reader) ([]byte, error)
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

func (m *MemoryBackend) DeleteImageObjects(_ context.Context, id string, sourceType arkv1.ImageSourceType) error {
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

type K8sBackend struct {
	kube           kubernetes.Interface
	dyn            dynamic.Interface
	uploadProxyURL string
}

func NewK8sBackend(kube kubernetes.Interface, dyn dynamic.Interface, uploadProxyURL string) *K8sBackend {
	if strings.TrimSpace(uploadProxyURL) == "" {
		uploadProxyURL = DefaultCDIUploadProxyURL
	}
	return &K8sBackend{
		kube:           kube,
		dyn:            dyn,
		uploadProxyURL: uploadProxyURL,
	}
}

func (k *K8sBackend) CreateUploadDataVolume(ctx context.Context, id, storagePool string, pvcGiB uint64, labels, annotations map[string]string) error {
	if k.dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	if strings.TrimSpace(storagePool) == "" {
		return fmt.Errorf("storageClassName is required for upload DataVolume")
	}
	mergedAnns := map[string]any{
		"cdi.kubevirt.io/storage.bind.immediate.requested": "true",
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
	if err := k.waitDVCondition(ctx, id, "UploadReady"); err != nil {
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
		return fmt.Errorf("cdi-uploadproxy upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if copyErr := <-copyErrCh; copyErr != nil {
		return fmt.Errorf("stream to cdi-uploadproxy failed: %w", copyErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cdi-uploadproxy returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func (k *K8sBackend) WaitDataSourceReady(ctx context.Context, id string) error {
	return k.waitDVCondition(ctx, id, "Ready")
}

func (k *K8sBackend) waitDVCondition(ctx context.Context, id, wantType string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		dv, err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{})
		if err == nil {
			phase, _, _ := unstructured.NestedString(dv.Object, "status", "phase")
			if phase == "Succeeded" && wantType == "Ready" {
				return nil
			}
			if phase == "UploadReady" && wantType == "UploadReady" {
				return nil
			}
			if conds, ok, _ := unstructured.NestedSlice(dv.Object, "status", "conditions"); ok {
				for _, item := range conds {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					if cType, _ := m["type"].(string); cType == wantType {
						if status, _ := m["status"].(string); strings.EqualFold(status, "True") {
							return nil
						}
					}
				}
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

func (k *K8sBackend) DeleteImageObjects(ctx context.Context, id string, sourceType arkv1.ImageSourceType) error {
	if sourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI {
		if k.kube == nil {
			return nil
		}
		err := k.kube.CoreV1().ConfigMaps(ImagesNamespace).Delete(ctx, "img-oci-"+id, metav1.DeleteOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	}
	if k.dyn != nil {
		if err := k.dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Delete(ctx, id, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		if err := k.dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Delete(ctx, id, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if k.kube != nil {
		if err := k.kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Delete(ctx, id, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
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
