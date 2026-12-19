package storageadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	talosblock "github.com/siderolabs/talos/pkg/machinery/config/types/block"
	"gopkg.in/yaml.v3"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

func attachFoundationUIDReactor(cs *k8sfake.Clientset) {
	var seq atomic.Uint64
	cs.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := action.(k8stesting.CreateAction)
		if !ok {
			return false, nil, nil
		}
		if acc, ok := ca.GetObject().(metav1.Object); ok && acc.GetUID() == "" {
			acc.SetUID(types.UID(fmt.Sprintf("fake-uid-%d", seq.Add(1))))
		}
		return false, nil, nil
	})
}

func foundationDefaultSubjects() []flowcontrolv1.Subject {
	return []flowcontrolv1.Subject{
		{Kind: flowcontrolv1.SubjectKindGroup, Group: &flowcontrolv1.GroupSubject{Name: "system:authenticated"}},
		{Kind: flowcontrolv1.SubjectKindGroup, Group: &flowcontrolv1.GroupSubject{Name: "system:unauthenticated"}},
	}
}

func foundationHealthyMetrics() string {
	return `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 0
apiserver_flowcontrol_current_executing_requests{flow_schema="exempt",priority_level="exempt"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`
}

func newFoundationFakeClient(
	t *testing.T,
	pleType flowcontrolv1.PriorityLevelEnablement,
	fsTargetPL string,
	fsSubjects []flowcontrolv1.Subject,
	fsNamespaces []string,
	metricsFn func(pass int) string,
) (*k8sfake.Clientset, *dynfake.FakeDynamicClient, *KubeFenceClusterClient) {
	t.Helper()
	var passCounter atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			n := int(passCounter.Add(1))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(metricsFn(n)))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/ark-images/persistentvolumeclaims") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/ark-images/persistentvolumeclaims"), "/")
			fenceName := "ark-pvc-fence-nfs-test"
			if len(parts) > 1 && parts[1] != "" {
				pool := strings.TrimPrefix(parts[1], "ark-fence-probe-")
				fenceName = PoolFenceName(pool)
			} else if rawBody, bErr := io.ReadAll(io.LimitReader(r.Body, 16*1024)); bErr == nil && len(bytes.TrimSpace(rawBody)) > 0 {
				var pvcDoc struct {
					Spec struct {
						StorageClassName string `json:"storageClassName"`
					} `json:"spec"`
				}
				if json.Unmarshal(rawBody, &pvcDoc) == nil && pvcDoc.Spec.StorageClassName != "" {
					fenceName = PoolFenceName(pvcDoc.Spec.StorageClassName)
				}
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"denied by ` + fenceName + `"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	ip, portStr, _ := net.SplitHostPort(hostPort)
	portNum, _ := strconv.Atoi(portStr)
	port32 := int32(portNum)

	var shares int32 = 30
	var lim *flowcontrolv1.LimitedPriorityLevelConfiguration
	if pleType == flowcontrolv1.PriorityLevelEnablementLimited {
		lim = &flowcontrolv1.LimitedPriorityLevelConfiguration{NominalConcurrencyShares: &shares}
	}
	cs := k8sfake.NewSimpleClientset(
		&flowcontrolv1.PriorityLevelConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-pvc-create"},
			Spec:       flowcontrolv1.PriorityLevelConfigurationSpec{Type: pleType, Limited: lim},
		},
		&flowcontrolv1.FlowSchema{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-pvc-create"},
			Spec: flowcontrolv1.FlowSchemaSpec{
				MatchingPrecedence:         3,
				PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{Name: fsTargetPL},
				Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
					Subjects: fsSubjects,
					ResourceRules: []flowcontrolv1.ResourcePolicyRule{{
						APIGroups:  []string{""},
						Resources:  []string{"persistentvolumeclaims"},
						Namespaces: fsNamespaces,
						Verbs:      []string{"create", "patch"},
					}},
				}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp-1", Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-apiserver-cp-1", Namespace: "kube-system", UID: "pod-uid-cp1", Labels: map[string]string{"component": "kube-apiserver"}},
			Status: corev1.PodStatus{
				HostIP:            ip,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{RestartCount: 0}},
			},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
			Ports:      []discoveryv1.EndpointPort{{Port: &port32}},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{ip}}},
		},
		&corev1.Endpoints{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
			Subsets: []corev1.EndpointSubset{{
				Addresses: []corev1.EndpointAddress{{IP: ip}},
				Ports:     []corev1.EndpointPort{{Port: port32}},
			}},
		},
	)
	attachFoundationUIDReactor(cs)

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		{Group: "longhorn.io", Version: "v1beta2", Resource: "nodes"}:    "NodeList",
		{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}: "CephClusterList",
	})
	rc := &rest.Config{
		Host:            srv.URL,
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
	}
	return cs, dyn, NewKubeFenceClusterClientWithDynamic(cs, dyn, rc)
}

func TestMetricsParserCreatePatchApplyGatherAndEtcdErrors(t *testing.T) {
	raw := `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000123.5
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 2
apiserver_flowcontrol_current_executing_requests{flow_schema="exempt",priority_level="exempt"} 1
# TYPE apiserver_request_terminations_total counter
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 5
apiserver_request_total{code="504",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="APPLY",version="v1"} 1
apiserver_request_total{code="403",dry_run="All",group="",resource="persistentvolumeclaims",subresource="",verb="APPLY",version="v1"} 4
apiserver_request_total{code="500",dry_run="",group="",resource="persistentvolumeclaims",subresource="status",verb="PATCH",version="v1"} 3
etcd_request_errors_total{operation="patch",type="persistentvolumeclaims"} 2
etcd_request_errors_total{operation="get",type="persistentvolumeclaims"} 9
`

	snap, err := ParseAPIServerMetrics(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseAPIServerMetrics: %v", err)
	}
	if !snap.HasRequiredFamilies() {
		t.Fatal("expected HasRequiredFamilies == true even with 0 termination samples")
	}
	if snap.ExecutingArkPVCCreate != 2 || snap.ExecutingExempt != 1 {
		t.Fatalf("unexpected executing counts: %+v", snap)
	}
	if snap.IndeterminatePVCWriteTotal != 3 {
		t.Fatalf("IndeterminatePVCWriteTotal = %v, want 3 (1 APPLY 504 + 2 etcd patch errors)", snap.IndeterminatePVCWriteTotal)
	}
}

func TestStorageManifestValidatorsSSRFAndProtectedPaths(t *testing.T) {
	nodeIPs := []net.IP{net.ParseIP("192.168.200.72")}
	for _, badServer := range []string{"169.254.169.254", "127.0.0.1", "10.244.0.1", "10.96.0.1", "100.64.1.10", "192.168.200.72", "localhost"} {
		_, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
			Server: badServer,
			Share:  "/exports/vm",
		}, nodeIPs, nil)
		if !errors.Is(err, ErrInvalidNFSEndpoint) {
			t.Fatalf("expected SSRF reject for %q, got %v", badServer, err)
		}
	}
	if _, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
		Server:       "192.168.200.10",
		Share:        "/exports/vm",
		MountOptions: []string{"nfsvers=4.2", "hard", "rsize=1048576", "wsize=1048576"},
	}, nodeIPs, nil); err != nil {
		t.Fatalf("expected valid LAN NFS config to pass, got %v", err)
	}
	if _, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
		Server:       "192.168.200.10",
		Share:        "/exports/vm",
		MountOptions: []string{"exec", "suid"},
	}, nodeIPs, nil); !errors.Is(err, ErrInvalidNFSOptions) {
		t.Fatalf("expected disallowed NFS options error, got %v", err)
	}

	for _, badPath := range []string{"/var/lib/etcd", "/var/lib/kubelet/pods", "/var/lib/rook", "/var/lib/openvswitch", "/tmp/data", "/var/mnt/../etc"} {
		if _, err := ValidateAndNormalizeLocalPathEntries([]*arkv1.LocalPathNodeEntry{
			{Node: "n1", Paths: []string{badPath}},
		}); !errors.Is(err, ErrInvalidLocalPath) {
			t.Fatalf("expected protected local path %q to be rejected, got %v", badPath, err)
		}
	}

	if _, err := ValidateAndNormalizeLocalPathEntries([]*arkv1.LocalPathNodeEntry{
		{Node: "n1", Paths: []string{"/var/mnt/ark-fast-01"}},
	}); err != nil {
		t.Fatalf("expected valid /var/mnt/ark-fast-01 to pass, got %v", err)
	}

	patchYAML, cmd, mountPath, err := RenderTalosUserVolumePatch(
		"ark-lab-01",
		"/dev/disk/by-id/wwn-0x5000c500a1b2c3d9",
		85899345920,
		"naa.5000c500a1b2c3d9",
		"ARK-04",
	)
	if err != nil {
		t.Fatalf("RenderTalosUserVolumePatch: %v", err)
	}
	if mountPath != "/var/mnt/ark-59f851b2" {
		t.Fatalf("mountPath = %q, want /var/mnt/ark-59f851b2", mountPath)
	}
	if !strings.Contains(patchYAML, `disk.wwid == "naa.5000c500a1b2c3d9"`) ||
		strings.Contains(patchYAML, "bus_path") ||
		strings.Contains(patchYAML, "/dev/sd") ||
		!strings.Contains(cmd, "talosctl -n ark-lab-01") {
		t.Fatalf("unexpected Talos patch/cmd:\n%s\n%s", patchYAML, cmd)
	}
	uvDocs, err := decodeYAMLDocuments([]byte(patchYAML))
	if err != nil || len(uvDocs) != 2 {
		t.Fatalf("expected 2 YAML docs in UserVolumeConfig patch, got %d err=%v", len(uvDocs), err)
	}
	provMap, _ := uvDocs[1]["provisioning"].(map[string]any)
	if _, nestedFS := provMap["filesystem"]; nestedFS {
		t.Fatalf("UserVolumeConfig must not nest filesystem inside provisioning:\n%s", patchYAML)
	}
	topFS, _ := uvDocs[1]["filesystem"].(map[string]any)
	if topFS["type"] != "xfs" {
		t.Fatalf("expected top-level filesystem.type=xfs, got %#v", uvDocs[1]["filesystem"])
	}
	uv80 := validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, patchYAML))
	if got := uv80.ProvisioningSpec.ProvisioningMinSize.Value(); got != 81904*(1<<20) {
		t.Fatalf("80 GiB UserVolumeConfig minSize = %d, want %d", got, 81904*(1<<20))
	}
	if !uv80.ProvisioningSpec.ProvisioningMaxSize.IsZero() {
		t.Fatalf("expected maxSize to be omitted, got %d", uv80.ProvisioningSpec.ProvisioningMaxSize.Value())
	}
	if gotFS := uv80.FilesystemSpec.Type().String(); gotFS != "xfs" {
		t.Fatalf("expected filesystem.type=xfs, got %q", gotFS)
	}

	uvSizeCases := []struct {
		name      string
		stableID  string
		sizeBytes uint64
		wwn       string
		serial    string
		wantMin   uint64
	}{
		{
			name:      "min_1gib",
			stableID:  "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9",
			sizeBytes: diskprobe.MinHCIDiskBytes,
			wwn:       "naa.5000c500a1b2c3d9",
			serial:    "ARK-01",
			wantMin:   1008 * (1 << 20),
		},
		{
			name:      "10gib",
			stableID:  "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9",
			sizeBytes: 10 << 30,
			wwn:       "naa.5000c500a1b2c3d9",
			serial:    "ARK-02",
			wantMin:   10224 * (1 << 20),
		},
		{
			name:      "decimal_100gb",
			stableID:  "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9",
			sizeBytes: 100_000_000_000,
			wwn:       "naa.5000c500a1b2c3d9",
			serial:    "ARK-03",
			wantMin:   95351 * (1 << 20),
		},
		{
			name:      "serial_only_fallback",
			stableID:  "/dev/disk/by-id/scsi-QEMU_HARDDISK_ARK-SER-04",
			sizeBytes: 10 << 30,
			wwn:       "",
			serial:    "ARK-SER-04",
			wantMin:   10224 * (1 << 20),
		},
	}
	for _, tc := range uvSizeCases {
		t.Run(tc.name, func(t *testing.T) {
			y, _, _, rErr := RenderTalosUserVolumePatch("ark-lab-01", tc.stableID, tc.sizeBytes, tc.wwn, tc.serial)
			if rErr != nil {
				t.Fatalf("RenderTalosUserVolumePatch(%s): %v", tc.name, rErr)
			}
			uv := validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, y))
			gotMin := uv.ProvisioningSpec.ProvisioningMinSize.Value()
			if gotMin != tc.wantMin {
				t.Fatalf("%s minSize = %d, want %d", tc.name, gotMin, tc.wantMin)
			}
			if gotMin == 0 || gotMin > tc.sizeBytes-talosUserVolumeGPTHeadroomBytes {
				t.Fatalf("%s minSize %d outside valid bounds (0, %d]", tc.name, gotMin, tc.sizeBytes-talosUserVolumeGPTHeadroomBytes)
			}
			if tc.wwn == "" && !strings.Contains(y, `disk.serial == "ARK-SER-04"`) {
				t.Fatalf("expected serial selector in:\n%s", y)
			}
		})
	}

	var missingSizeUV talosblock.UserVolumeConfigV1Alpha1
	missingSizeRaw := []byte("apiVersion: v1alpha1\nkind: UserVolumeConfig\nname: ark-deadbeef\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d9\" && disk.size == 10737418240u'\nfilesystem:\n  type: xfs\n")
	if err := yaml.Unmarshal(missingSizeRaw, &missingSizeUV); err != nil {
		t.Fatalf("unmarshal missingSizeRaw: %v", err)
	}
	if _, err := missingSizeUV.Validate(talosV110ValidationMode{}); err == nil || !strings.Contains(err.Error(), "min size or max size is required") {
		t.Fatalf("expected Talos v1.10.0 validator to reject missing size, got %v", err)
	}

	verCases := []struct {
		ver  string
		want bool
	}{
		{"Talos (v1.9.5)", false},
		{"v1.9.5", false},
		{"1.8.4", false},
		{"Talos (v1.10.0)", true},
		{"v1.10.3", true},
		{"v2.0.0", true},
		{"", true},
		{"custom-linux", true},
	}
	for _, vc := range verCases {
		if got := IsTalosUserVolumeSupported(vc.ver); got != vc.want {
			t.Fatalf("IsTalosUserVolumeSupported(%q) = %v, want %v", vc.ver, got, vc.want)
		}
	}

	if _, _, _, err := RenderTalosV19MachineDiskPatch("ark-lab-01", "/dev/disk/by-path/pci-0000:0a:02.0-scsi-0:0:0:1", 10<<30); err == nil {
		t.Fatal("expected RenderTalosV19MachineDiskPatch to reject by-path")
	}
	if _, _, _, err := RenderTalosV19MachineDiskPatch("ark-lab-01", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9", 512<<20); err == nil {
		t.Fatal("expected RenderTalosV19MachineDiskPatch to reject < 1 GiB disk")
	}
	v19YAML, v19Cmd, v19MP, err := RenderTalosV19MachineDiskPatch("ark-lab-01", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9", 10<<30)
	if err != nil {
		t.Fatalf("RenderTalosV19MachineDiskPatch: %v", err)
	}
	if v19MP != mountPath || !strings.Contains(v19Cmd, "--mode=staged") {
		t.Fatalf("unexpected v19 mountPath=%q cmd=%q", v19MP, v19Cmd)
	}
	if strings.Contains(v19YAML, "UserVolumeConfig") ||
		!strings.Contains(v19YAML, "disks:") ||
		!strings.Contains(v19YAML, "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9") ||
		!strings.Contains(v19YAML, "mountpoint: "+v19MP) ||
		!strings.Contains(v19YAML, "extraMounts:") {
		t.Fatalf("unexpected v19 machine.disks patch:\n%s", v19YAML)
	}
}

type talosV110ValidationMode struct{}

func (talosV110ValidationMode) String() string        { return "" }
func (talosV110ValidationMode) RequiresInstall() bool { return false }
func (talosV110ValidationMode) InContainer() bool     { return false }

func extractUserVolumeConfigDocBytes(t *testing.T, multiDocYAML string) []byte {
	t.Helper()
	for _, chunk := range strings.Split(multiDocYAML, "---\n") {
		trimmed := strings.TrimSpace(chunk)
		if trimmed == "" {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
			continue
		}
		if kind, _ := doc["kind"].(string); strings.EqualFold(strings.TrimSpace(kind), "UserVolumeConfig") {
			return []byte(trimmed)
		}
	}
	t.Fatalf("UserVolumeConfig document not found in:\n%s", multiDocYAML)
	return nil
}

func validateRenderedTalosV110UserVolumeYAML(t *testing.T, rawDoc []byte) *talosblock.UserVolumeConfigV1Alpha1 {
	t.Helper()
	var uv talosblock.UserVolumeConfigV1Alpha1
	dec := yaml.NewDecoder(bytes.NewReader(rawDoc))
	dec.KnownFields(true)
	if err := dec.Decode(&uv); err != nil {
		t.Fatalf("decode Talos v1.10.0 UserVolumeConfig: %v\n%s", err, string(rawDoc))
	}
	warnings, err := uv.Validate(talosV110ValidationMode{})
	if err != nil {
		t.Fatalf("Talos v1.10.0 UserVolumeConfig.Validate failed: %v\n%s", err, string(rawDoc))
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected Talos v1.10.0 UserVolumeConfig warnings: %v", warnings)
	}
	return &uv
}

func TestR2Block8LocalPathScriptsAndLonghornNodeSpec(t *testing.T) {
	initial, err := RenderLocalPathConfigYAML([]*arkv1.LocalPathNodeEntry{
		{Node: "DEFAULT_PATH_FOR_NON_LISTED_NODES", Paths: []string{"/var/lib/local-path-provisioner"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(initial, &doc); err != nil {
		t.Fatal(err)
	}
	data := doc["data"].(map[string]any)
	setupScript, _ := data["setup"].(string)
	teardownScript, _ := data["teardown"].(string)
	helperYAML, _ := data["helperPod.yaml"].(string)
	if setupScript == "" || teardownScript == "" || helperYAML == "" {
		t.Fatal("expected config.json, setup, teardown, helperPod.yaml in local-path-config")
	}

	volDir := filepath.Join(t.TempDir(), "vol-01")
	cmdSetup := exec.Command("/bin/sh", "-c", setupScript)
	cmdSetup.Env = append(os.Environ(), "VOL_DIR="+volDir)
	if out, err := cmdSetup.CombinedOutput(); err != nil {
		t.Fatalf("setup script failed: %v\n%s", err, string(out))
	}
	if st, err := os.Stat(volDir); err != nil || !st.IsDir() {
		t.Fatalf("expected setup script to create %s: %v", volDir, err)
	}
	cmdTear := exec.Command("/bin/sh", "-c", teardownScript)
	cmdTear.Env = append(os.Environ(), "VOL_DIR="+volDir)
	if out, err := cmdTear.CombinedOutput(); err != nil {
		t.Fatalf("teardown script failed: %v\n%s", err, string(out))
	}
	if _, err := os.Stat(volDir); !os.IsNotExist(err) {
		t.Fatalf("expected teardown script to remove %s", volDir)
	}

	var helperObj map[string]any
	if err := yaml.Unmarshal([]byte(helperYAML), &helperObj); err != nil {
		t.Fatal(err)
	}
	if helperObj["kind"] != "Pod" {
		t.Fatalf("helperPod kind = %v, want Pod", helperObj["kind"])
	}

	updated, err := RenderLocalPathConfigYAMLPreserving([]*arkv1.LocalPathNodeEntry{
		{Node: "n1", Paths: []string{"/var/mnt/ark-12345678"}},
	}, initial)
	if err != nil {
		t.Fatal(err)
	}
	var updDoc map[string]any
	if err := yaml.Unmarshal(updated, &updDoc); err != nil {
		t.Fatal(err)
	}
	updData := updDoc["data"].(map[string]any)
	if updData["setup"] != setupScript || updData["teardown"] != teardownScript || updData["helperPod.yaml"] != helperYAML {
		t.Fatal("RenderLocalPathConfigYAMLPreserving failed to preserve Stage 1 helper scripts/manifests")
	}

	lhRaw, err := RenderLonghornNodeYAML("n1", []string{"/var/mnt/ark-12345678"})
	if err != nil {
		t.Fatal(err)
	}
	var lhObj map[string]any
	if err := yaml.Unmarshal(lhRaw, &lhObj); err != nil {
		t.Fatal(err)
	}
	if lhObj["apiVersion"] != "longhorn.io/v1beta2" || lhObj["kind"] != "Node" {
		t.Fatalf("unexpected Longhorn Node GVK: %+v", lhObj)
	}
}

func TestInstallPoolFenceEmptyUIDDoesNotDeleteByName(t *testing.T) {
	ctx := context.Background()

	t.Run("empty VAP UID returns error with 0 deletes", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset()
		cs.PrependReactor("create", "validatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ca := action.(k8stesting.CreateAction)
			obj := ca.GetObject().(*admissionv1.ValidatingAdmissionPolicy).DeepCopy()
			obj.UID = ""
			return true, obj, nil
		})
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if _, err := client.InstallPoolFence(ctx, "nfs-empty-vap", false, "owner-1"); err == nil {
			t.Fatal("expected error when created VAP has empty UID")
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("expected 0 delete actions on empty VAP UID, got %+v", act)
			}
		}
	})

	t.Run("empty Binding UID returns error with 0 binding deletes and UID-checked VAP delete", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset()
		cs.PrependReactor("create", "validatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ca := action.(k8stesting.CreateAction)
			obj := ca.GetObject().(*admissionv1.ValidatingAdmissionPolicy).DeepCopy()
			obj.UID = "vap-uid-1"
			return true, obj, nil
		})
		cs.PrependReactor("create", "validatingadmissionpolicybindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ca := action.(k8stesting.CreateAction)
			obj := ca.GetObject().(*admissionv1.ValidatingAdmissionPolicyBinding).DeepCopy()
			obj.UID = ""
			return true, obj, nil
		})
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if _, err := client.InstallPoolFence(ctx, "nfs-empty-bind", false, "owner-1"); err == nil {
			t.Fatal("expected error when created Binding has empty UID")
		}
		vapDeletes := 0
		for _, act := range cs.Actions() {
			if act.GetVerb() != "delete" {
				continue
			}
			res := act.GetResource().Resource
			if res == "validatingadmissionpolicybindings" {
				t.Fatalf("expected 0 binding delete actions on empty Binding UID, got %+v", act)
			}
			if res == "validatingadmissionpolicies" {
				da := act.(k8stesting.DeleteAction)
				pre := da.GetDeleteOptions().Preconditions
				if pre == nil || pre.UID == nil || *pre.UID != "vap-uid-1" {
					t.Fatalf("expected UID precondition vap-uid-1 on VAP cleanup, got %+v", da.GetDeleteOptions())
				}
				vapDeletes++
			}
		}
		if vapDeletes != 1 {
			t.Fatalf("expected 1 UID-checked VAP delete, got %d", vapDeletes)
		}
	})
}

func TestManagedSecretEmptyUIDDoesNotDeleteByName(t *testing.T) {
	ctx := context.Background()

	t.Run("CreateManagedSecret with empty UID triggers 0 deletes", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset()
		cs.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ca := action.(k8stesting.CreateAction)
			obj := ca.GetObject().(*corev1.Secret).DeepCopy()
			obj.UID = ""
			return true, obj, nil
		})
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if _, err := client.CreateManagedSecret(ctx, "democratic-csi", "sec-empty-uid", "pool-1", map[string][]byte{"k": []byte("v")}); err == nil {
			t.Fatal("expected CreateManagedSecret with empty UID to fail")
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("expected 0 delete actions when created secret has empty UID, got %+v", act)
			}
		}
	})

	t.Run("DeleteManagedSecretByUID refuses empty expectedUID even when secret has valid UID", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "sec-valid-uid",
				Namespace: "democratic-csi",
				UID:       "uid-existing-1",
				Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "pool-1"},
			},
		})
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "sec-valid-uid", "pool-1", ""); err == nil {
			t.Fatal("expected DeleteManagedSecretByUID to refuse empty expectedUID")
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("expected 0 delete actions when expectedUID is empty, got %+v", act)
			}
		}
		if got, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "sec-valid-uid", metav1.GetOptions{}); err != nil || got.UID != "uid-existing-1" {
			t.Fatalf("expected secret to remain intact, got=%v err=%v", got, err)
		}
	})

	t.Run("DeleteManagedSecretByUID refuses empty UID on existing secret", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "sec-no-uid",
				Namespace: "democratic-csi",
				Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "pool-1"},
			},
		})
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "sec-no-uid", "pool-1", "uid-expected-1"); err == nil {
			t.Fatal("expected DeleteManagedSecretByUID to fail when existing secret has empty UID")
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("expected 0 delete actions when existing secret has empty UID, got %+v", act)
			}
		}
	})

	t.Run("DeleteManagedSecretByUID enforces exact UID match", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset()
		attachFoundationUIDReactor(cs)
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		uid, err := client.CreateManagedSecret(ctx, "democratic-csi", "sec-uid", "pool-1", map[string][]byte{"k": []byte("v")})
		if err != nil || uid == "" {
			t.Fatalf("CreateManagedSecret: uid=%q err=%v", uid, err)
		}
		if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "sec-uid", "pool-1", "wrong-uid"); err == nil {
			t.Fatal("expected UID mismatch rejection")
		}
		if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "sec-uid", "pool-1", uid); err != nil {
			t.Fatalf("exact UID delete failed: %v", err)
		}
		if _, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "sec-uid", metav1.GetOptions{}); err == nil {
			t.Fatal("expected secret to be deleted")
		}
	})

	t.Run("DeleteCurrentPoolManagedSecret checks labels, UID precondition, and rejects empty UID", func(t *testing.T) {
		cs := k8sfake.NewSimpleClientset(
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sec-unmanaged",
					Namespace: "democratic-csi",
					UID:       "uid-unmanaged",
				},
			},
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sec-other-pool",
					Namespace: "democratic-csi",
					UID:       "uid-other",
					Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "pool-2"},
				},
			},
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sec-no-uid",
					Namespace: "democratic-csi",
					Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "pool-1"},
				},
			},
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sec-pool-1",
					Namespace: "democratic-csi",
					UID:       "uid-pool-1",
					Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "pool-1"},
				},
			},
		)
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		if err := client.DeleteCurrentPoolManagedSecret(ctx, "democratic-csi", "sec-unmanaged", "pool-1"); err == nil {
			t.Fatal("expected unmanaged secret rejection")
		}
		if err := client.DeleteCurrentPoolManagedSecret(ctx, "democratic-csi", "sec-other-pool", "pool-1"); err == nil {
			t.Fatal("expected wrong pool secret rejection")
		}
		if err := client.DeleteCurrentPoolManagedSecret(ctx, "democratic-csi", "sec-no-uid", "pool-1"); err == nil {
			t.Fatal("expected empty UID rejection")
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("expected 0 delete actions before valid managed secret delete, got %+v", act)
			}
		}
		if err := client.DeleteCurrentPoolManagedSecret(ctx, "democratic-csi", "sec-pool-1", "pool-1"); err != nil {
			t.Fatalf("DeleteCurrentPoolManagedSecret valid secret failed: %v", err)
		}
		var deleteUID types.UID
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				da := act.(k8stesting.DeleteAction)
				if da.GetDeleteOptions().Preconditions != nil && da.GetDeleteOptions().Preconditions.UID != nil {
					deleteUID = *da.GetDeleteOptions().Preconditions.UID
				}
			}
		}
		if deleteUID != "uid-pool-1" {
			t.Fatalf("expected UID precondition uid-pool-1, got %q", deleteUID)
		}
		if _, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "sec-pool-1", metav1.GetOptions{}); err == nil {
			t.Fatal("expected valid managed secret to be deleted")
		}
	})
}

func TestKubeFenceClientVerifyAndDeleteBindingReplacementProtection(t *testing.T) {
	ctx := context.Background()
	cs, _, client := newFoundationFakeClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", foundationDefaultSubjects(), []string{"*"}, func(int) string {
		return foundationHealthyMetrics()
	})

	ref, err := client.InstallPoolFence(ctx, "nfs-mut", false, "owner-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPoolFence(ctx, "nfs-mut", ref); err != nil {
		t.Fatalf("VerifyPoolFence clean: %v", err)
	}

	fenceName := PoolFenceName("nfs-mut")
	origBind, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, fenceName, metav1.GetOptions{})
	mutBind := origBind.DeepCopy()
	mutBind.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Audit}
	if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, mutBind, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPoolFence(ctx, "nfs-mut", ref); err == nil {
		t.Fatal("expected VerifyPoolFence to reject binding downgrade to Audit")
	}

	_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, fenceName, metav1.DeleteOptions{})
	_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, fenceName, metav1.DeleteOptions{})
	if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   fenceName,
			UID:    "foreign-bind-uid",
			Labels: map[string]string{LabelManagedByArk: "true", LabelPoolFence: "nfs-mut"},
		},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        "foreign-policy",
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := client.DeletePoolFenceIfUID(ctx, "nfs-mut", ref); err == nil {
		t.Fatal("expected DeletePoolFenceIfUID to refuse deleting foreign replacement binding")
	}
	gotBind, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, fenceName, metav1.GetOptions{})
	if err != nil || gotBind.UID != "foreign-bind-uid" {
		t.Fatalf("expected foreign replacement binding to survive, err=%v bind=%v", err, gotBind)
	}
}

func TestKubeFenceClientFlowSchemaProbesPVCInterceptionAndMetricsQueues(t *testing.T) {
	ctx := context.Background()
	cs, _, client := newFoundationFakeClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", foundationDefaultSubjects(), []string{"*"}, func(int) string {
		return foundationHealthyMetrics()
	})
	probesFS := &flowcontrolv1.FlowSchema{
		ObjectMeta: metav1.ObjectMeta{Name: "probes"},
		Spec: flowcontrolv1.FlowSchemaSpec{
			MatchingPrecedence:         2,
			PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{Name: "exempt"},
			Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
				Subjects: foundationDefaultSubjects(),
				NonResourceRules: []flowcontrolv1.NonResourcePolicyRule{{
					NonResourceURLs: []string{"/healthz", "/readyz", "/livez"},
					Verbs:           []string{"get"},
				}},
			}},
		},
	}
	if _, err := cs.FlowcontrolV1().FlowSchemas().Create(ctx, probesFS, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifyQuiescenceScopeAndCaptureBaseline(ctx); err != nil {
		t.Fatalf("expected stock NonResourceRules-only probes FlowSchema to pass, got %v", err)
	}

	probesFS.Spec.Rules[0].ResourceRules = []flowcontrolv1.ResourcePolicyRule{{
		APIGroups:  []string{""},
		Resources:  []string{"persistentvolumeclaims"},
		Namespaces: []string{"*"},
		Verbs:      []string{"create", "patch"},
	}}
	if _, err := cs.FlowcontrolV1().FlowSchemas().Update(ctx, probesFS, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifyQuiescenceScopeAndCaptureBaseline(ctx); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
		t.Fatalf("expected probes FlowSchema intercepting PVC writes to fail with ErrPoolQuiescenceUnsupported, got %v", err)
	}

	onlyOtherQueue := `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`
	snap, err := ParseAPIServerMetrics(strings.NewReader(onlyOtherQueue))
	if err != nil {
		t.Fatal(err)
	}
	if snap.HasRequiredFamilies() {
		t.Fatal("expected HasRequiredFamilies == false when exempt queue is missing")
	}
}

func TestKubeFenceClientLiveStorageClassPreconditions(t *testing.T) {
	ctx := context.Background()
	cs := k8sfake.NewSimpleClientset(&storagev1.StorageClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "nfs-nas",
			UID:             "sc-uid-1",
			ResourceVersion: "42",
			Labels:          map[string]string{LabelManagedByArk: "true"},
			Annotations: map[string]string{
				AnnotationStorageBackend:                      "csi-driver-nfs",
				"storageclass.kubernetes.io/is-default-class": "false",
			},
		},
		Provisioner: "nfs.csi.k8s.io",
	})
	client := NewKubeFenceClusterClient(cs, &rest.Config{})

	exists, summary, err := client.LiveStorageClassExists(ctx, "nfs-nas")
	if err != nil || !exists || summary == nil {
		t.Fatalf("LiveStorageClassExists: exists=%v summary=%+v err=%v", exists, summary, err)
	}
	if summary.UID != "sc-uid-1" || summary.ResourceVersion != "42" || summary.Provisioner != "nfs.csi.k8s.io" ||
		summary.Default || summary.Labels[LabelManagedByArk] != "true" || summary.Annotations[AnnotationStorageBackend] != "csi-driver-nfs" {
		t.Fatalf("unexpected StorageClassSummary: %+v", summary)
	}

	if err := client.DeleteLiveStorageClass(ctx, "nfs-nas", "", "42"); !errors.Is(err, ErrInvalidStorageArg) {
		t.Fatalf("expected ErrInvalidStorageArg on empty UID, got %v", err)
	}
	if err := client.DeleteLiveStorageClass(ctx, "nfs-nas", "sc-uid-1", " "); !errors.Is(err, ErrInvalidStorageArg) {
		t.Fatalf("expected ErrInvalidStorageArg on empty resourceVersion, got %v", err)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" {
			t.Fatalf("expected 0 delete actions before valid preconditions, got %+v", act)
		}
	}

	if err := client.DeleteLiveStorageClass(ctx, "nfs-nas", "sc-uid-1", "42"); err != nil {
		t.Fatalf("DeleteLiveStorageClass with preconditions: %v", err)
	}
	var gotUID types.UID
	var gotRV string
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" && act.GetResource().Resource == "storageclasses" {
			da := act.(k8stesting.DeleteAction)
			if da.GetDeleteOptions().Preconditions != nil {
				if da.GetDeleteOptions().Preconditions.UID != nil {
					gotUID = *da.GetDeleteOptions().Preconditions.UID
				}
				if da.GetDeleteOptions().Preconditions.ResourceVersion != nil {
					gotRV = *da.GetDeleteOptions().Preconditions.ResourceVersion
				}
			}
		}
	}
	if gotUID != "sc-uid-1" || gotRV != "42" {
		t.Fatalf("expected delete preconditions UID=sc-uid-1 RV=42, got UID=%q RV=%q", gotUID, gotRV)
	}
	if existsAfter, _, err := client.LiveStorageClassExists(ctx, "nfs-nas"); err != nil || existsAfter {
		t.Fatalf("expected StorageClass deleted, exists=%v err=%v", existsAfter, err)
	}
}

func TestKubeFenceClientStampLegacyStoragePruneDisabled(t *testing.T) {
	ctx := context.Background()
	cs := k8sfake.NewSimpleClientset(
		&storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "local-path"},
			Provisioner: "rancher.io/local-path",
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "local-path-config", Namespace: "local-path-storage"},
		},
	)
	scheme := runtime.NewScheme()
	hrGVR := schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	newHR := func(ns, name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "helm.toolkit.fluxcd.io/v2",
				"kind":       "HelmRelease",
				"metadata": map[string]any{
					"name":      name,
					"namespace": ns,
				},
			},
		}
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
		scheme,
		map[schema.GroupVersionResource]string{hrGVR: "HelmReleaseList"},
		newHR("csi-nfs", "csi-driver-nfs"),
		newHR("democratic-csi", "democratic-csi"),
		newHR("longhorn-system", "longhorn"),
		newHR("rook-ceph", "rook-ceph"),
	)

	client := NewKubeFenceClusterClientWithDynamic(cs, dyn, &rest.Config{})
	if err := client.StampLegacyStoragePruneDisabled(ctx); err != nil {
		t.Fatalf("StampLegacyStoragePruneDisabled: %v", err)
	}

	sc, err := cs.StorageV1().StorageClasses().Get(ctx, "local-path", metav1.GetOptions{})
	if err != nil || sc.Annotations[AnnotationFluxPrune] != "disabled" {
		t.Fatalf("expected local-path StorageClass prune=disabled, got anns=%+v err=%v", sc.Annotations, err)
	}
	cm, err := cs.CoreV1().ConfigMaps("local-path-storage").Get(ctx, "local-path-config", metav1.GetOptions{})
	if err != nil || cm.Annotations[AnnotationFluxPrune] != "disabled" {
		t.Fatalf("expected local-path-config prune=disabled, got anns=%+v err=%v", cm.Annotations, err)
	}
	for _, target := range []struct{ ns, name string }{
		{"csi-nfs", "csi-driver-nfs"},
		{"democratic-csi", "democratic-csi"},
		{"longhorn-system", "longhorn"},
		{"rook-ceph", "rook-ceph"},
	} {
		hr, gErr := dyn.Resource(hrGVR).Namespace(target.ns).Get(ctx, target.name, metav1.GetOptions{})
		if gErr != nil || hr.GetAnnotations()[AnnotationFluxPrune] != "disabled" {
			t.Fatalf("expected HelmRelease %s/%s prune=disabled, got anns=%+v err=%v", target.ns, target.name, hr.GetAnnotations(), gErr)
		}
	}

	emptyClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(
		scheme, map[schema.GroupVersionResource]string{hrGVR: "HelmReleaseList"},
	), &rest.Config{})
	if err := emptyClient.StampLegacyStoragePruneDisabled(ctx); err != nil {
		t.Fatalf("expected missing legacy targets tolerated, got %v", err)
	}

	errCS := k8sfake.NewSimpleClientset(&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "local-path"}})
	errCS.PrependReactor("patch", "storageclasses", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "storageclasses"}, "local-path", errors.New("forbidden"))
	})
	errClient := NewKubeFenceClusterClient(errCS, &rest.Config{})
	if err := errClient.StampLegacyStoragePruneDisabled(ctx); err == nil {
		t.Fatalf("expected patch error to fail closed")
	}
}

type recordedDelete struct {
	target string
	uid    string
	rv     string
}

type preconditionDynamicClient struct {
	inner                dynamic.Interface
	requirePreconditions bool
	deleted              []recordedDelete
	onDelete             func(ns, name string, opts metav1.DeleteOptions) (bool, error)
}

func (c *preconditionDynamicClient) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &preconditionResourceClient{
		parent: c,
		nsRes:  c.inner.Resource(gvr),
		res:    c.inner.Resource(gvr),
	}
}

type preconditionResourceClient struct {
	parent    *preconditionDynamicClient
	nsRes     dynamic.NamespaceableResourceInterface
	res       dynamic.ResourceInterface
	namespace string
}

func (r *preconditionResourceClient) Namespace(ns string) dynamic.ResourceInterface {
	return &preconditionResourceClient{
		parent:    r.parent,
		nsRes:     r.nsRes,
		res:       r.nsRes.Namespace(ns),
		namespace: ns,
	}
}

func (r *preconditionResourceClient) Create(ctx context.Context, obj *unstructured.Unstructured, options metav1.CreateOptions, subresources ...string) (*unstructured.Unstructured, error) {
	return r.res.Create(ctx, obj, options, subresources...)
}

func (r *preconditionResourceClient) Update(ctx context.Context, obj *unstructured.Unstructured, options metav1.UpdateOptions, subresources ...string) (*unstructured.Unstructured, error) {
	return r.res.Update(ctx, obj, options, subresources...)
}

func (r *preconditionResourceClient) UpdateStatus(ctx context.Context, obj *unstructured.Unstructured, options metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return r.res.UpdateStatus(ctx, obj, options)
}

func (r *preconditionResourceClient) Delete(ctx context.Context, name string, options metav1.DeleteOptions, subresources ...string) error {
	var uidStr, rvStr string
	if options.Preconditions != nil {
		if options.Preconditions.UID != nil {
			uidStr = string(*options.Preconditions.UID)
		}
		if options.Preconditions.ResourceVersion != nil {
			rvStr = *options.Preconditions.ResourceVersion
		}
	}
	if r.parent.requirePreconditions && (uidStr == "" || rvStr == "") {
		return errors.New("missing UID or ResourceVersion delete preconditions")
	}
	if r.parent.onDelete != nil {
		handled, err := r.parent.onDelete(r.namespace, name, options)
		if handled {
			return err
		}
	}
	r.parent.deleted = append(r.parent.deleted, recordedDelete{
		target: r.namespace + "/" + name,
		uid:    uidStr,
		rv:     rvStr,
	})
	return r.res.Delete(ctx, name, options, subresources...)
}

func (r *preconditionResourceClient) DeleteCollection(ctx context.Context, options metav1.DeleteOptions, listOptions metav1.ListOptions) error {
	return r.res.DeleteCollection(ctx, options, listOptions)
}

func (r *preconditionResourceClient) Get(ctx context.Context, name string, options metav1.GetOptions, subresources ...string) (*unstructured.Unstructured, error) {
	return r.res.Get(ctx, name, options, subresources...)
}

func (r *preconditionResourceClient) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return r.res.List(ctx, opts)
}

func (r *preconditionResourceClient) Watch(ctx context.Context, opts metav1.ListOptions) (watch.Interface, error) {
	return r.res.Watch(ctx, opts)
}

func (r *preconditionResourceClient) Patch(ctx context.Context, name string, pt types.PatchType, data []byte, options metav1.PatchOptions, subresources ...string) (*unstructured.Unstructured, error) {
	return r.res.Patch(ctx, name, pt, data, options, subresources...)
}

func (r *preconditionResourceClient) Apply(ctx context.Context, name string, obj *unstructured.Unstructured, options metav1.ApplyOptions, subresources ...string) (*unstructured.Unstructured, error) {
	return r.res.Apply(ctx, name, obj, options, subresources...)
}

func (r *preconditionResourceClient) ApplyStatus(ctx context.Context, name string, obj *unstructured.Unstructured, options metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return r.res.ApplyStatus(ctx, name, obj, options)
}

func TestHelmReleaseUninstallManagerAndConvergence(t *testing.T) {
	ctx := context.Background()
	hrGVR := schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	gitGVR := schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	ksGVR := schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
	listKinds := map[schema.GroupVersionResource]string{
		hrGVR:  "HelmReleaseList",
		gitGVR: "GitRepositoryList",
		ksGVR:  "KustomizationList",
	}
	scheme := runtime.NewScheme()
	makeHR := func(spec BackendSpec, rv, uid string, suspended, pruneDisabled bool, labels map[string]any, status map[string]any) *unstructured.Unstructured {
		metaLabels := map[string]any{
			LabelManagedByArk:                      "true",
			"kustomize.toolkit.fluxcd.io/name":      "ark-storage-infra",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		}
		for k, v := range labels {
			if v == nil {
				delete(metaLabels, k)
			} else {
				metaLabels[k] = v
			}
		}
		metaObj := map[string]any{
			"name":      spec.ID,
			"namespace": spec.Namespace,
			"labels":    metaLabels,
		}
		if rv != "" {
			metaObj["resourceVersion"] = rv
		}
		if uid != "" {
			metaObj["uid"] = uid
		}
		if pruneDisabled {
			metaObj["annotations"] = map[string]any{AnnotationFluxPrune: "disabled"}
		}
		obj := map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata":   metaObj,
			"spec": map[string]any{
				"suspend": suspended,
				"chart": map[string]any{
					"spec": map[string]any{
						"chart":   spec.ChartName,
						"version": spec.ChartVer,
						"sourceRef": map[string]any{
							"kind":      "HelmRepository",
							"name":      spec.RepoName,
							"namespace": "flux-system",
						},
					},
				},
			},
		}
		if status != nil {
			obj["status"] = status
		}
		return &unstructured.Unstructured{Object: obj}
	}

	nfsSpec, _ := BackendSpecByID("csi-driver-nfs")
	lhSpec, _ := BackendSpecByID("longhorn")
	iscsiSpec, _ := BackendSpecByID("democratic-csi")
	rookSpec, _ := BackendSpecByID("rook-ceph")

	deployedStatus := map[string]any{
		"storageNamespace": "csi-nfs",
		"history": []any{
			map[string]any{"version": int64(1), "status": "deployed", "chartVersion": "4.13.6"},
		},
		"conditions": []any{
			map[string]any{"type": "Released", "status": "True", "reason": "InstallSucceeded"},
			map[string]any{"type": "Ready", "status": "True", "reason": "InstallSucceeded"},
		},
	}
	uninstalledStatus := map[string]any{
		"history": []any{
			map[string]any{"version": int64(1), "status": "uninstalled", "deleted": "2026-12-19T10:00:00Z"},
		},
		"conditions": []any{
			map[string]any{"type": "Released", "status": "False", "reason": "UninstallSucceeded"},
			map[string]any{"type": "Ready", "status": "False", "reason": "Suspended"},
		},
	}
	storageNSOnlyStatus := map[string]any{
		"storageNamespace": "csi-nfs",
		"conditions": []any{
			map[string]any{"type": "Ready", "status": "False", "reason": "FactoryError"},
		},
	}

	t.Run("preflight is read-only and cleanup applies suspend-safe delete preconditions", func(t *testing.T) {
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			scheme,
			listKinds,
			makeHR(nfsSpec, "10", "uid-nfs", true, true, nil, deployedStatus),
			makeHR(lhSpec, "11", "uid-lh", true, true, nil, nil),
			makeHR(iscsiSpec, "12", "uid-iscsi", false, false, nil, deployedStatus),
			makeHR(rookSpec, "13", "uid-rook", true, true, nil, uninstalledStatus),
		)
		var patched []string
		rvCounter := 100
		dyn.PrependReactor("patch", "helmreleases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pa := action.(k8stesting.PatchAction)
			patched = append(patched, pa.GetNamespace()+"/"+pa.GetName())
			var ops []map[string]any
			if err := json.Unmarshal(pa.GetPatch(), &ops); err != nil {
				return true, nil, err
			}
			curObj, gErr := dyn.Tracker().Get(hrGVR, pa.GetNamespace(), pa.GetName())
			if gErr != nil {
				return true, nil, gErr
			}
			u := curObj.(*unstructured.Unstructured).DeepCopy()
			rvCounter++
			for _, op := range ops {
				if op["op"] == "test" {
					switch op["path"] {
					case "/metadata/resourceVersion":
						if u.GetResourceVersion() != op["value"] {
							return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "helm.toolkit.fluxcd.io", Resource: "helmreleases"}, u.GetName(), errors.New("rv mismatch"))
						}
					case "/metadata/uid":
						if string(u.GetUID()) != op["value"] {
							return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "helm.toolkit.fluxcd.io", Resource: "helmreleases"}, u.GetName(), errors.New("uid mismatch"))
						}
					}
				}
				if op["op"] == "replace" && op["path"] == "/spec/suspend" {
					_ = unstructured.SetNestedField(u.Object, op["value"], "spec", "suspend")
				}
				if op["op"] == "remove" && op["path"] == fluxPruneAnnotationJSONPointer {
					anns := u.GetAnnotations()
					delete(anns, AnnotationFluxPrune)
					u.SetAnnotations(anns)
				}
			}
			u.SetResourceVersion(strconv.Itoa(rvCounter))
			if err := dyn.Tracker().Update(hrGVR, u, pa.GetNamespace()); err != nil {
				return true, nil, err
			}
			return true, u.DeepCopy(), nil
		})
		wrappedDyn := &preconditionDynamicClient{inner: dyn, requirePreconditions: true}

		client := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wrappedDyn, &rest.Config{})
		for _, spec := range []BackendSpec{nfsSpec, lhSpec, iscsiSpec, rookSpec} {
			if err := client.PreflightHelmReleaseUninstall(ctx, spec); err != nil {
				t.Fatalf("PreflightHelmReleaseUninstall(%s): %v", spec.ID, err)
			}
			live, err := client.HasLiveHelmRelease(ctx, spec)
			if err != nil || !live {
				t.Fatalf("HasLiveHelmRelease(%s) = (%v, %v), want (true, nil)", spec.ID, live, err)
			}
		}
		if len(patched) != 0 || len(wrappedDyn.deleted) != 0 {
			t.Fatalf("preflight must be strictly read-only, patched=%+v deleted=%+v", patched, wrappedDyn.deleted)
		}

		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); err != nil {
			t.Fatalf("cleanup deployed suspended nfs: %v", err)
		}
		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, lhSpec); err != nil {
			t.Fatalf("cleanup never-installed suspended longhorn: %v", err)
		}
		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, iscsiSpec); err != nil {
			t.Fatalf("cleanup already-unsuspended iscsi: %v", err)
		}
		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, rookSpec); err != nil {
			t.Fatalf("cleanup uninstalled suspended rook: %v", err)
		}
		if len(patched) != 1 || patched[0] != "csi-nfs/csi-driver-nfs" {
			t.Fatalf("only deployed suspended csi-driver-nfs may be patched, got %+v", patched)
		}
		wantDeleted := []recordedDelete{
			{target: "csi-nfs/csi-driver-nfs", uid: "uid-nfs", rv: "101"},
			{target: "longhorn-system/longhorn", uid: "uid-lh", rv: "11"},
			{target: "democratic-csi/democratic-csi", uid: "uid-iscsi", rv: "12"},
			{target: "rook-ceph/rook-ceph", uid: "uid-rook", rv: "13"},
		}
		if !reflect.DeepEqual(wrappedDyn.deleted, wantDeleted) {
			t.Fatalf("deleted=%+v, want=%+v", wrappedDyn.deleted, wantDeleted)
		}
		if live, err := client.HasLiveHelmRelease(ctx, nfsSpec); err != nil || live {
			t.Fatalf("expected deleted nfs absent, got (%v, %v)", live, err)
		}
	})

	t.Run("wire-level HTTP DELETE carries metav1.DeleteOptions preconditions", func(t *testing.T) {
		var gotPatchBody []byte
		var gotDeleteBody []byte
		var gotDeleteMethod string
		hrObj := makeHR(nfsSpec, "10", "uid-wire-nfs", true, true, nil, deployedStatus)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(hrObj.Object)
			case http.MethodPatch:
				gotPatchBody, _ = io.ReadAll(r.Body)
				updated := hrObj.DeepCopy()
				updated.SetResourceVersion("11")
				_ = unstructured.SetNestedField(updated.Object, false, "spec", "suspend")
				anns := updated.GetAnnotations()
				delete(anns, AnnotationFluxPrune)
				updated.SetAnnotations(anns)
				_ = json.NewEncoder(w).Encode(updated.Object)
			case http.MethodDelete:
				gotDeleteMethod = r.Method
				gotDeleteBody, _ = io.ReadAll(r.Body)
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Success"})
			default:
				http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			}
		}))
		defer ts.Close()
		wireDyn, err := dynamic.NewForConfig(&rest.Config{Host: ts.URL})
		if err != nil {
			t.Fatal(err)
		}
		client := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wireDyn, &rest.Config{Host: ts.URL})
		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); err != nil {
			t.Fatalf("wire cleanup: %v", err)
		}
		if len(gotPatchBody) == 0 || gotDeleteMethod != http.MethodDelete {
			t.Fatalf("expected PATCH then DELETE, patchLen=%d method=%s", len(gotPatchBody), gotDeleteMethod)
		}
		var delOpts metav1.DeleteOptions
		if err := json.Unmarshal(gotDeleteBody, &delOpts); err != nil {
			t.Fatalf("decode delete body %q: %v", string(gotDeleteBody), err)
		}
		if delOpts.Preconditions == nil || delOpts.Preconditions.UID == nil || delOpts.Preconditions.ResourceVersion == nil {
			t.Fatalf("missing wire preconditions in %q", string(gotDeleteBody))
		}
		if string(*delOpts.Preconditions.UID) != "uid-wire-nfs" || *delOpts.Preconditions.ResourceVersion != "11" {
			t.Fatalf("unexpected wire preconditions: uid=%s rv=%s", *delOpts.Preconditions.UID, *delOpts.Preconditions.ResourceVersion)
		}
	})

	t.Run("409 conflict retries with fresh RV and aborts on UID or suspend drift", func(t *testing.T) {
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			scheme,
			listKinds,
			makeHR(nfsSpec, "10", "uid-nfs-r", true, true, nil, deployedStatus),
		)
		deleteAttempts := 0
		dyn.PrependReactor("patch", "helmreleases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pa := action.(k8stesting.PatchAction)
			curObj, _ := dyn.Tracker().Get(hrGVR, pa.GetNamespace(), pa.GetName())
			u := curObj.(*unstructured.Unstructured).DeepCopy()
			_ = unstructured.SetNestedField(u.Object, false, "spec", "suspend")
			u.SetResourceVersion("11")
			_ = dyn.Tracker().Update(hrGVR, u, pa.GetNamespace())
			return true, u.DeepCopy(), nil
		})
		wrappedDyn := &preconditionDynamicClient{
			inner:                dyn,
			requirePreconditions: true,
			onDelete: func(ns, name string, opts metav1.DeleteOptions) (bool, error) {
				deleteAttempts++
				pre := opts.Preconditions
				if deleteAttempts == 1 {
					if string(*pre.UID) != "uid-nfs-r" || *pre.ResourceVersion != "11" {
						return true, fmt.Errorf("unexpected first preconditions: uid=%s rv=%s", *pre.UID, *pre.ResourceVersion)
					}
					curObj, _ := dyn.Tracker().Get(hrGVR, ns, name)
					u := curObj.(*unstructured.Unstructured).DeepCopy()
					u.SetResourceVersion("12")
					_ = dyn.Tracker().Update(hrGVR, u, ns)
					return true, apierrors.NewConflict(schema.GroupResource{Group: "helm.toolkit.fluxcd.io", Resource: "helmreleases"}, name, errors.New("status bumped"))
				}
				if string(*pre.UID) != "uid-nfs-r" || *pre.ResourceVersion != "12" {
					return true, fmt.Errorf("unexpected retry preconditions: uid=%s rv=%s", *pre.UID, *pre.ResourceVersion)
				}
				return false, nil
			},
		}
		client := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wrappedDyn, &rest.Config{})
		if err := client.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); err != nil {
			t.Fatalf("expected 409 retry to succeed, got %v", err)
		}
		if deleteAttempts != 2 {
			t.Fatalf("expected 2 delete attempts, got %d", deleteAttempts)
		}

		uidDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			scheme,
			listKinds,
			makeHR(iscsiSpec, "20", "uid-old", false, false, nil, deployedStatus),
		)
		uidAttempts := 0
		wrappedUID := &preconditionDynamicClient{
			inner:                uidDyn,
			requirePreconditions: true,
			onDelete: func(ns, name string, _ metav1.DeleteOptions) (bool, error) {
				uidAttempts++
				curObj, _ := uidDyn.Tracker().Get(hrGVR, ns, name)
				u := curObj.(*unstructured.Unstructured).DeepCopy()
				u.SetUID("uid-replaced")
				u.SetResourceVersion("21")
				_ = uidDyn.Tracker().Update(hrGVR, u, ns)
				return true, apierrors.NewConflict(schema.GroupResource{Group: "helm.toolkit.fluxcd.io", Resource: "helmreleases"}, name, errors.New("replaced"))
			},
		}
		uidClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wrappedUID, &rest.Config{})
		if err := uidClient.CleanupOrphanedDisabledHelmRelease(ctx, iscsiSpec); err == nil || !strings.Contains(err.Error(), "UID changed") {
			t.Fatalf("expected UID drift abort, got %v", err)
		}
		if uidAttempts != 1 {
			t.Fatalf("expected 1 delete attempt before UID drift abort, got %d", uidAttempts)
		}

		suspDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			scheme,
			listKinds,
			makeHR(iscsiSpec, "30", "uid-s", false, false, nil, deployedStatus),
		)
		suspAttempts := 0
		wrappedSusp := &preconditionDynamicClient{
			inner:                suspDyn,
			requirePreconditions: true,
			onDelete: func(ns, name string, _ metav1.DeleteOptions) (bool, error) {
				suspAttempts++
				curObj, _ := suspDyn.Tracker().Get(hrGVR, ns, name)
				u := curObj.(*unstructured.Unstructured).DeepCopy()
				_ = unstructured.SetNestedField(u.Object, true, "spec", "suspend")
				u.SetResourceVersion("31")
				_ = suspDyn.Tracker().Update(hrGVR, u, ns)
				return true, apierrors.NewConflict(schema.GroupResource{Group: "helm.toolkit.fluxcd.io", Resource: "helmreleases"}, name, errors.New("re-suspended"))
			},
		}
		suspClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wrappedSusp, &rest.Config{})
		if err := suspClient.CleanupOrphanedDisabledHelmRelease(ctx, iscsiSpec); err == nil || !strings.Contains(err.Error(), "re-suspended") {
			t.Fatalf("expected re-suspend abort, got %v", err)
		}
		if suspAttempts != 1 {
			t.Fatalf("expected 1 delete attempt before re-suspend abort, got %d", suspAttempts)
		}
	})

	t.Run("ambiguous, non-ark, terminating, and missing-rv fail closed", func(t *testing.T) {
		ambiguousCases := []struct {
			name   string
			status map[string]any
		}{
			{name: "storageNamespace-only", status: storageNSOnlyStatus},
			{name: "failed-history", status: map[string]any{"storageNamespace": "csi-nfs", "history": []any{map[string]any{"version": int64(1), "status": "failed"}}}},
			{name: "pending-install-history", status: map[string]any{"storageNamespace": "csi-nfs", "history": []any{map[string]any{"version": int64(1), "status": "pending-install"}}}},
			{name: "deployed-missing-storageNamespace", status: map[string]any{"history": []any{map[string]any{"version": int64(1), "status": "deployed"}}}},
			{name: "deployed-with-failures", status: map[string]any{"storageNamespace": "csi-nfs", "failures": float64(2), "history": []any{map[string]any{"version": float64(1), "status": "deployed"}}}},
			{name: "uninstalling-with-deleted-timestamp", status: map[string]any{"history": []any{map[string]any{"version": int64(1), "status": "uninstalling", "deleted": "2026-12-19T10:00:00Z"}}}},
			{name: "deployed-with-deleted-timestamp", status: map[string]any{"storageNamespace": "csi-nfs", "history": []any{map[string]any{"version": int64(1), "status": "deployed", "deleted": "2026-12-19T10:00:00Z"}}}},
			{name: "empty-status-with-deleted-timestamp", status: map[string]any{"history": []any{map[string]any{"version": int64(1), "status": "", "deleted": "2026-12-19T10:00:00Z"}}}},
		}
		for _, tc := range ambiguousCases {
			ambDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, makeHR(nfsSpec, "20", "uid-amb", true, true, nil, tc.status))
			muts := 0
			ambDyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			ambDyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			ambClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), ambDyn, &rest.Config{})
			if err := ambClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
				t.Fatalf("preflight %s: got %v, want ErrHelmReleaseStateAmbiguous", tc.name, err)
			}
			if err := ambClient.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
				t.Fatalf("cleanup %s: got %v, want ErrHelmReleaseStateAmbiguous", tc.name, err)
			}
			if muts != 0 {
				t.Fatalf("case %s: expected 0 mutations, got %d", tc.name, muts)
			}
		}

		wrongChart := makeHR(nfsSpec, "30", "uid-wc", true, true, nil, deployedStatus)
		_ = unstructured.SetNestedField(wrongChart.Object, "other-chart", "spec", "chart", "spec", "chart")
		for _, tc := range []struct {
			name string
			obj  *unstructured.Unstructured
		}{
			{name: "missing-managed-label", obj: makeHR(nfsSpec, "30", "uid-ext1", true, true, map[string]any{LabelManagedByArk: nil}, deployedStatus)},
			{name: "missing-both-flux-labels", obj: makeHR(nfsSpec, "30", "uid-ext-noflux", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/name": nil, "kustomize.toolkit.fluxcd.io/namespace": nil}, deployedStatus)},
			{name: "missing-flux-name-label", obj: makeHR(nfsSpec, "30", "uid-ext-noname", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/name": nil}, deployedStatus)},
			{name: "missing-flux-namespace-label", obj: makeHR(nfsSpec, "30", "uid-ext-nons", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/namespace": nil}, deployedStatus)},
			{name: "wrong-kustomization-label", obj: makeHR(nfsSpec, "30", "uid-ext2", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/name": "user-apps"}, deployedStatus)},
			{name: "wrong-kustomization-namespace", obj: makeHR(nfsSpec, "30", "uid-ext-badns", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/namespace": "other-ns"}, deployedStatus)},
			{name: "whitespace-padded-flux-label", obj: makeHR(nfsSpec, "30", "uid-ext-ws", true, true, map[string]any{"kustomize.toolkit.fluxcd.io/name": " ark-storage-infra "}, deployedStatus)},
			{name: "wrong-chart", obj: wrongChart},
		} {
			extDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, tc.obj)
			muts := 0
			extDyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			extDyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			extClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), extDyn, &rest.Config{})
			if err := extClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseNotArkManaged) {
				t.Fatalf("preflight case %s: got %v, want ErrHelmReleaseNotArkManaged", tc.name, err)
			}
			if err := extClient.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseNotArkManaged) {
				t.Fatalf("cleanup case %s: got %v, want ErrHelmReleaseNotArkManaged", tc.name, err)
			}
			if muts != 0 {
				t.Fatalf("case %s: expected 0 mutations, got %d", tc.name, muts)
			}
		}

		noRVDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, makeHR(nfsSpec, "", "uid-norv", true, true, nil, deployedStatus))
		noRVClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), noRVDyn, &rest.Config{})
		if err := noRVClient.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); err == nil {
			t.Fatal("expected missing resourceVersion to fail closed")
		}

		termHR := makeHR(nfsSpec, "50", "uid-term", true, true, nil, deployedStatus)
		now := metav1.Now()
		termHR.SetDeletionTimestamp(&now)
		termDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, termHR)
		termClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), termDyn, &rest.Config{})
		if live, err := termClient.HasLiveHelmRelease(ctx, nfsSpec); err != nil || live {
			t.Fatalf("terminating HelmRelease HasLiveHelmRelease = (%v, %v), want (false, nil)", live, err)
		}
		if err := termClient.CleanupOrphanedDisabledHelmRelease(ctx, nfsSpec); err != nil {
			t.Fatalf("terminating HelmRelease cleanup should be no-op, got %v", err)
		}
	})

	t.Run("PreflightHelmReleaseUninstall guards installed suspended release without prune disabled", func(t *testing.T) {
		noPruneInstalled := makeHR(nfsSpec, "60", "uid-np-inst", true, false, nil, deployedStatus)
		noPruneInstalledClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, noPruneInstalled), &rest.Config{})
		if err := noPruneInstalledClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
			t.Fatalf("expected ErrHelmReleaseStateAmbiguous for installed suspended release without prune=disabled, got %v", err)
		}

		for _, wsVal := range []string{" disabled ", "disabled ", " disabled", "disabled\n"} {
			wsHR := makeHR(nfsSpec, "63", "uid-ws-inst", true, false, nil, deployedStatus)
			wsHR.SetAnnotations(map[string]string{AnnotationFluxPrune: wsVal})
			wsClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, wsHR), &rest.Config{})
			if err := wsClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
				t.Fatalf("expected ErrHelmReleaseStateAmbiguous for prune=%q, got %v", wsVal, err)
			}
		}

		upperHR := makeHR(nfsSpec, "64", "uid-upper-inst", true, false, nil, deployedStatus)
		upperHR.SetAnnotations(map[string]string{AnnotationFluxPrune: "DISABLED"})
		upperClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, upperHR), &rest.Config{})
		if err := upperClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); err != nil {
			t.Fatalf("expected installed suspended release with prune=DISABLED to pass preflight, got %v", err)
		}

		pruneInstalled := makeHR(nfsSpec, "61", "uid-p-inst", true, true, nil, deployedStatus)
		pruneInstalledClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, pruneInstalled), &rest.Config{})
		if err := pruneInstalledClient.PreflightHelmReleaseUninstall(ctx, nfsSpec); err != nil {
			t.Fatalf("expected installed suspended release with prune=disabled to pass preflight, got %v", err)
		}

		noPruneNever := makeHR(lhSpec, "62", "uid-np-never", true, false, nil, nil)
		noPruneNeverClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, noPruneNever), &rest.Config{})
		if err := noPruneNeverClient.PreflightHelmReleaseUninstall(ctx, lhSpec); err != nil {
			t.Fatalf("expected never-installed suspended release without prune=disabled to pass preflight, got %v", err)
		}
	})

	t.Run("UncachedListPVCs populates storage provisioner annotations", func(t *testing.T) {
		scName := "nas-fast"
		cs := k8sfake.NewSimpleClientset(
			&corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "pvc-v1",
					Namespace:   "prod",
					Annotations: map[string]string{"volume.kubernetes.io/storage-provisioner": "nfs.csi.k8s.io"},
				},
				Spec:   corev1.PersistentVolumeClaimSpec{StorageClassName: &scName},
				Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
			},
			&corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "pvc-beta",
					Namespace:   "prod",
					Annotations: map[string]string{"volume.beta.kubernetes.io/storage-provisioner": "driver.longhorn.io"},
				},
				Spec:   corev1.PersistentVolumeClaimSpec{StorageClassName: &scName},
				Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
			},
		)
		client := NewKubeFenceClusterClient(cs, &rest.Config{})
		got, err := client.UncachedListPVCs(ctx)
		if err != nil {
			t.Fatalf("UncachedListPVCs: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("expected 2 PVCs, got %+v", got)
		}
		byName := make(map[string]PVCStatusSummary, len(got))
		for _, item := range got {
			byName[item.Name] = item
		}
		if byName["pvc-v1"].Provisioner != "nfs.csi.k8s.io" {
			t.Fatalf("expected pvc-v1 provisioner nfs.csi.k8s.io, got %+v", byName["pvc-v1"])
		}
		if byName["pvc-beta"].Provisioner != "driver.longhorn.io" {
			t.Fatalf("expected pvc-beta provisioner driver.longhorn.io, got %+v", byName["pvc-beta"])
		}
	})

	t.Run("ReadFluxStorageInfraConvergence validates GitRepository and Kustomization strictly", func(t *testing.T) {
		sha1 := strings.Repeat("a", 40)
		sha2 := strings.Repeat("b", 40)
		makeGit := func(gen, obsGen int64, readyStatus, rev string, susp bool) *unstructured.Unstructured {
			return &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "source.toolkit.fluxcd.io/v1",
				"kind":       "GitRepository",
				"metadata":   map[string]any{"name": "ark-state-git", "namespace": "flux-system", "generation": gen},
				"spec":       map[string]any{"suspend": susp},
				"status": map[string]any{
					"observedGeneration": obsGen,
					"artifact":           map[string]any{"revision": rev},
					"conditions":         []any{map[string]any{"type": "Ready", "status": readyStatus, "observedGeneration": obsGen}},
				},
			}}
		}
		makeKS := func(gen, obsGen int64, srcKind, srcName, specPath, readyStatus, stalledStatus, applied, attempted string, susp bool) *unstructured.Unstructured {
			return &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
				"kind":       "Kustomization",
				"metadata":   map[string]any{"name": "ark-storage-infra", "namespace": "flux-system", "generation": gen},
				"spec": map[string]any{
					"suspend":   susp,
					"prune":     true,
					"path":      specPath,
					"sourceRef": map[string]any{"kind": srcKind, "name": srcName, "namespace": "flux-system"},
				},
				"status": map[string]any{
					"observedGeneration":    obsGen,
					"lastAppliedRevision":   applied,
					"lastAttemptedRevision": attempted,
					"conditions": []any{
						map[string]any{"type": "Ready", "status": readyStatus, "observedGeneration": obsGen},
						map[string]any{"type": "Stalled", "status": stalledStatus, "observedGeneration": obsGen},
					},
				},
			}}
		}

		dynOK := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds,
			makeGit(2, 2, "True", "main@sha1:"+sha1, false),
			makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "main@sha1:"+sha2, false),
		)
		okClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dynOK, &rest.Config{}).
			WithFluxConvergenceTarget("flux-system", "ark-state-git", "ark-storage-infra")
		conv, err := okClient.ReadFluxStorageInfraConvergence(ctx)
		if err != nil || !conv.Ready || conv.GitRevisionSHA != sha1 || conv.AppliedRevisionSHA != sha2 || conv.AttemptedRevisionSHA != sha2 {
			t.Fatalf("expected Ready convergence, got conv=%+v err=%v", conv, err)
		}

		badCases := []struct {
			name string
			git  *unstructured.Unstructured
			ks   *unstructured.Unstructured
		}{
			{name: "stale-git-obsgen", git: makeGit(2, 1, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			{name: "git-suspended", git: makeGit(2, 2, "True", "main@sha1:"+sha1, true), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			{name: "stale-ks-obsgen", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 2, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			{name: "ks-ready-false", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "False", "False", "main@sha1:"+sha2, "", false)},
			{name: "ks-stalled", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "True", "main@sha1:"+sha2, "", false)},
			{name: "ks-suspended", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", true)},
			{name: "wrong-path", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./tenants", "True", "False", "main@sha1:"+sha2, "", false)},
			{name: "wrong-sourceref", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "other-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			{name: "malformed-applied-sha", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:short", "", false)},
			{name: "malformed-attempted-sha", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "main@sha256:bad", false)},
		}
		gitStalled := makeGit(2, 2, "True", "main@sha1:"+sha1, false)
		_ = unstructured.SetNestedSlice(gitStalled.Object, []any{
			map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)},
			map[string]any{"type": "Stalled", "status": "True", "observedGeneration": int64(2)},
		}, "status", "conditions")
		ksPruneFalse := makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)
		_ = unstructured.SetNestedField(ksPruneFalse.Object, false, "spec", "prune")
		ksPruneMissing := makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)
		unstructured.RemoveNestedField(ksPruneMissing.Object, "spec", "prune")
		gitReconciling := makeGit(2, 2, "True", "main@sha1:"+sha1, false)
		_ = unstructured.SetNestedSlice(gitReconciling.Object, []any{
			map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)},
			map[string]any{"type": "Reconciling", "status": "True", "observedGeneration": int64(2)},
		}, "status", "conditions")
		ksReconciling := makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)
		_ = unstructured.SetNestedSlice(ksReconciling.Object, []any{
			map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)},
			map[string]any{"type": "Stalled", "status": "False", "observedGeneration": int64(3)},
			map[string]any{"type": "Reconciling", "status": "True", "observedGeneration": int64(3)},
		}, "status", "conditions")
		ksTerminating := makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)
		termNow := metav1.Now()
		ksTerminating.SetDeletionTimestamp(&termNow)
		badCases = append(badCases,
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "git-stalled", git: gitStalled, ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "ks-prune-false", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: ksPruneFalse},
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "ks-prune-missing", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: ksPruneMissing},
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "git-reconciling", git: gitReconciling, ks: makeKS(3, 3, "GitRepository", "ark-state-git", "./storage/infra", "True", "False", "main@sha1:"+sha2, "", false)},
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "ks-reconciling", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: ksReconciling},
			struct {
				name string
				git  *unstructured.Unstructured
				ks   *unstructured.Unstructured
			}{name: "ks-terminating", git: makeGit(2, 2, "True", "main@sha1:"+sha1, false), ks: ksTerminating},
		)
		for _, tc := range badCases {
			badDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, tc.git, tc.ks)
			badClient := NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), badDyn, &rest.Config{})
			badConv, bErr := badClient.ReadFluxStorageInfraConvergence(ctx)
			if bErr != nil || badConv.Ready {
				t.Fatalf("case %s: expected Ready=false nil err, got conv=%+v err=%v", tc.name, badConv, bErr)
			}
		}
	})
}

func TestRenderTombstoneYAMLDecodesAsValidKubernetesObjects(t *testing.T) {
	poolName := "e2e-stage1-nfs"
	raw, err := RenderTombstoneYAML(poolName)
	if err != nil {
		t.Fatalf("RenderTombstoneYAML: %v", err)
	}
	text := string(raw)
	for _, forbidden := range []string{"typemeta:", "objectmeta:", "creationTimestamp:", "\nstatus:"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("rendered tombstone YAML must not contain %q:\n%s", forbidden, text)
		}
	}
	if strings.HasPrefix(text, "status:") {
		t.Fatalf("rendered tombstone YAML must not start with status:\n%s", text)
	}
	if IsLegacyMalformedTombstoneYAML(poolName, raw) {
		t.Fatalf("fresh tombstone YAML must not be flagged as legacy malformed:\n%s", text)
	}

	wantVAP, wantBind := BuildPoolFenceObjects(poolName, true, "")

	unstrDec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var unstrDocs []unstructured.Unstructured
	for {
		var u unstructured.Unstructured
		dErr := unstrDec.Decode(&u)
		if errors.Is(dErr, io.EOF) {
			break
		}
		if dErr != nil {
			t.Fatalf("decode unstructured tombstone doc: %v", dErr)
		}
		if len(u.Object) == 0 {
			continue
		}
		unstrDocs = append(unstrDocs, u)
	}
	if len(unstrDocs) != 2 {
		t.Fatalf("expected 2 unstructured tombstone docs, got %d", len(unstrDocs))
	}
	if unstrDocs[0].GetAPIVersion() != "admissionregistration.k8s.io/v1" ||
		unstrDocs[0].GetKind() != "ValidatingAdmissionPolicy" ||
		unstrDocs[0].GetName() != wantVAP.Name ||
		!reflect.DeepEqual(unstrDocs[0].GetLabels(), wantVAP.Labels) ||
		!reflect.DeepEqual(unstrDocs[0].GetAnnotations(), wantVAP.Annotations) {
		t.Fatalf("unexpected unstructured ValidatingAdmissionPolicy: %+v", unstrDocs[0].Object)
	}
	if unstrDocs[1].GetAPIVersion() != "admissionregistration.k8s.io/v1" ||
		unstrDocs[1].GetKind() != "ValidatingAdmissionPolicyBinding" ||
		unstrDocs[1].GetName() != wantBind.Name ||
		!reflect.DeepEqual(unstrDocs[1].GetLabels(), wantBind.Labels) ||
		!reflect.DeepEqual(unstrDocs[1].GetAnnotations(), wantBind.Annotations) {
		t.Fatalf("unexpected unstructured ValidatingAdmissionPolicyBinding: %+v", unstrDocs[1].Object)
	}

	typedDec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var gotVAP admissionv1.ValidatingAdmissionPolicy
	if err := typedDec.Decode(&gotVAP); err != nil {
		t.Fatalf("decode typed ValidatingAdmissionPolicy: %v", err)
	}
	var gotBind admissionv1.ValidatingAdmissionPolicyBinding
	if err := typedDec.Decode(&gotBind); err != nil {
		t.Fatalf("decode typed ValidatingAdmissionPolicyBinding: %v", err)
	}
	if !reflect.DeepEqual(&gotVAP, wantVAP) {
		t.Fatalf("decoded ValidatingAdmissionPolicy mismatch:\ngot:  %+v\nwant: %+v", &gotVAP, wantVAP)
	}
	if !reflect.DeepEqual(&gotBind, wantBind) {
		t.Fatalf("decoded ValidatingAdmissionPolicyBinding mismatch:\ngot:  %+v\nwant: %+v", &gotBind, wantBind)
	}
}

func TestDeployRBACMigratorHelmReleaseDeleteLeastPrivilege(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/k8s/rbac.yaml")
	if err != nil {
		t.Fatalf("read deploy/k8s/rbac.yaml: %v", err)
	}
	type rule struct {
		APIGroups     []string `yaml:"apiGroups"`
		Resources     []string `yaml:"resources"`
		ResourceNames []string `yaml:"resourceNames"`
		Verbs         []string `yaml:"verbs"`
	}
	type roleDoc struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
		Rules []rule `yaml:"rules"`
	}
	got := make(map[string][]rule)
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var doc roleDoc
		dErr := dec.Decode(&doc)
		if errors.Is(dErr, io.EOF) {
			break
		}
		if dErr != nil {
			t.Fatalf("decode rbac doc: %v", dErr)
		}
		if doc.Kind == "Role" {
			got[doc.Metadata.Namespace+"/"+doc.Metadata.Name] = doc.Rules
		}
	}
	want := map[string]rule{
		"csi-nfs/ark-csi-nfs-migrator": {
			APIGroups:     []string{"helm.toolkit.fluxcd.io"},
			Resources:     []string{"helmreleases"},
			ResourceNames: []string{"csi-driver-nfs"},
			Verbs:         []string{"get", "patch", "delete"},
		},
		"democratic-csi/ark-democratic-csi-migrator": {
			APIGroups:     []string{"helm.toolkit.fluxcd.io"},
			Resources:     []string{"helmreleases"},
			ResourceNames: []string{"democratic-csi"},
			Verbs:         []string{"get", "patch", "delete"},
		},
		"longhorn-system/ark-longhorn-migrator": {
			APIGroups:     []string{"helm.toolkit.fluxcd.io"},
			Resources:     []string{"helmreleases"},
			ResourceNames: []string{"longhorn"},
			Verbs:         []string{"get", "patch", "delete"},
		},
		"rook-ceph/ark-rook-ceph-migrator": {
			APIGroups:     []string{"helm.toolkit.fluxcd.io"},
			Resources:     []string{"helmreleases"},
			ResourceNames: []string{"rook-ceph"},
			Verbs:         []string{"get", "patch", "delete"},
		},
		"local-path-storage/ark-local-path-config-migrator": {
			APIGroups:     []string{""},
			Resources:     []string{"configmaps"},
			ResourceNames: []string{"local-path-config"},
			Verbs:         []string{"get", "patch"},
		},
	}
	for key, wantRule := range want {
		rules, ok := got[key]
		if !ok || len(rules) != 1 || !reflect.DeepEqual(rules[0], wantRule) {
			t.Fatalf("role %s rules = %+v, want [%+v]", key, rules, wantRule)
		}
	}
}
