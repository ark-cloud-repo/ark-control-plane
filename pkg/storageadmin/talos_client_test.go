package storageadmin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"google.golang.org/protobuf/encoding/protowire"
)

type testTalosCerts struct {
	caPEM      []byte
	serverCert tls.Certificate
	clientPEM  []byte
	clientKey  []byte
}

func generateTestTalosMTLS(t *testing.T) testTalosCerts {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-talos-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		key, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kErr != nil {
			t.Fatalf("generate leaf key: %v", kErr)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
		}
		der, cErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if cErr != nil {
			t.Fatalf("create leaf cert: %v", cErr)
		}
		keyDER, mErr := x509.MarshalECPrivateKey(key)
		if mErr != nil {
			t.Fatalf("marshal key: %v", mErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	srvPEM, srvKeyPEM := makeLeaf(2, "127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	srvCert, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}
	cliPEM, cliKeyPEM := makeLeaf(3, "ark-control-plane", x509.ExtKeyUsageClientAuth, nil)
	return testTalosCerts{
		caPEM:      caPEM,
		serverCert: srvCert,
		clientPEM:  cliPEM,
		clientKey:  cliKeyPEM,
	}
}

func writeTestTalosConfig(t *testing.T, dir string, endpoints []string, certs testTalosCerts) string {
	t.Helper()
	var epLines strings.Builder
	for _, ep := range endpoints {
		epLines.WriteString("      - " + ep + "\n")
	}
	content := "context: ark\ncontexts:\n  ark:\n    endpoints:\n" + epLines.String() +
		"    ca: " + base64.StdEncoding.EncodeToString(certs.caPEM) + "\n" +
		"    crt: " + base64.StdEncoding.EncodeToString(certs.clientPEM) + "\n" +
		"    key: " + base64.StdEncoding.EncodeToString(certs.clientKey) + "\n"
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write talosconfig: %v", err)
	}
	return path
}

func frameGRPC(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

func encodeTestCOSIGetResponse(mcYAML []byte) []byte {
	var mcSpec []byte
	mcSpec = protowire.AppendTag(mcSpec, 1, protowire.BytesType)
	mcSpec = protowire.AppendBytes(mcSpec, mcYAML)
	var spec []byte
	spec = protowire.AppendTag(spec, 1, protowire.BytesType)
	spec = protowire.AppendBytes(spec, mcSpec)
	var res []byte
	res = protowire.AppendTag(res, 2, protowire.BytesType)
	res = protowire.AppendBytes(res, spec)
	var resp []byte
	resp = protowire.AppendTag(resp, 1, protowire.BytesType)
	resp = protowire.AppendBytes(resp, res)
	return resp
}

func encodeTestApplyResponse(metaErr string, statusCode uint64, statusMsg string) []byte {
	var meta []byte
	if metaErr != "" {
		meta = protowire.AppendTag(meta, 2, protowire.BytesType)
		meta = protowire.AppendString(meta, metaErr)
	}
	if statusCode != 0 || statusMsg != "" {
		var st []byte
		st = protowire.AppendTag(st, 1, protowire.VarintType)
		st = protowire.AppendVarint(st, statusCode)
		if statusMsg != "" {
			st = protowire.AppendTag(st, 2, protowire.BytesType)
			st = protowire.AppendString(st, statusMsg)
		}
		meta = protowire.AppendTag(meta, 3, protowire.BytesType)
		meta = protowire.AppendBytes(meta, st)
	}
	var entry []byte
	entry = protowire.AppendTag(entry, 1, protowire.BytesType)
	entry = protowire.AppendBytes(entry, meta)
	var resp []byte
	resp = protowire.AppendTag(resp, 1, protowire.BytesType)
	resp = protowire.AppendBytes(resp, entry)
	return resp
}

func startFakeTalosServer(
	t *testing.T,
	certs testTalosCerts,
	baseMC []byte,
	applyHandler func(mergedYAML string, mode uint64) (grpcStatus, grpcMsg string, respPayload []byte),
) (*httptest.Server, *[]string, *[]string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var paths, nodeHeaders, appliedYAMLs []string

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(certs.caPEM)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) < 5 {
			http.Error(w, "bad frame", http.StatusBadRequest)
			return
		}
		payload := body[5:]
		mu.Lock()
		paths = append(paths, r.URL.Path)
		nodeHeaders = append(nodeHeaders, r.Header.Get("node"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.Header().Add("Trailer", "Grpc-Message")

		switch r.URL.Path {
		case talosCOSIGetMethod:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(frameGRPC(encodeTestCOSIGetResponse(baseMC)))
			w.Header().Set("Grpc-Status", "0")
		case talosApplyConfigMethod:
			var data []byte
			var mode uint64
			b := payload
			for len(b) > 0 {
				num, typ, n := protowire.ConsumeTag(b)
				b = b[n:]
				if num == 1 && typ == protowire.BytesType {
					v, vn := protowire.ConsumeBytes(b)
					data = v
					b = b[vn:]
				} else if num == 4 && typ == protowire.VarintType {
					v, vn := protowire.ConsumeVarint(b)
					mode = v
					b = b[vn:]
				} else {
					vn := protowire.ConsumeFieldValue(num, typ, b)
					b = b[vn:]
				}
			}
			mu.Lock()
			appliedYAMLs = append(appliedYAMLs, string(data))
			mu.Unlock()
			st, msg, respPayload := applyHandler(string(data), mode)
			w.WriteHeader(http.StatusOK)
			if len(respPayload) > 0 {
				_, _ = w.Write(frameGRPC(respPayload))
			}
			w.Header().Set("Grpc-Status", st)
			if msg != "" {
				w.Header().Set("Grpc-Message", msg)
			}
		default:
			w.WriteHeader(http.StatusOK)
			w.Header().Set("Grpc-Status", "12")
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certs.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		NextProtos:   []string{"h2"},
	}
	if err := http2.ConfigureServer(srv.Config, &http2.Server{}); err != nil {
		t.Fatalf("ConfigureServer h2: %v", err)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &paths, &nodeHeaders, &appliedYAMLs
}

func TestMergeTalosMachineConfigPatch(t *testing.T) {
	baseYAML := []byte(`version: v1alpha1
machine:
  kernel:
    modules:
      - name: openvswitch
      - name: iscsi_tcp
        parameters:
          - max_lun=512
  kubelet:
    extraMounts:
      - destination: /var/mnt/ark-11112222
        type: bind
        source: /var/mnt/ark-11112222
        options: [bind, rshared, rw, noatime]
cluster:
  clusterName: ark-lab
---
apiVersion: v1alpha1
kind: UserVolumeConfig
name: ark-11112222
encryption:
  provider: luks2
provisioning:
  diskSelector:
    match: disk.wwid == "same"
  minSize: 10GiB
  grow: false
filesystem:
  type: xfs
`)
	patchYAML := []byte(`machine:
  kernel:
    modules:
      - name: iscsi_tcp
      - name: configfs
  kubelet:
    extraMounts:
      - destination: /var/mnt/ark-11112222
        type: bind
        source: /var/mnt/ark-11112222
        options: [bind, rshared, rw]
      - destination: /var/mnt/ark-33334444
        type: bind
        source: /var/mnt/ark-33334444
        options: [bind, rshared, rw]
---
apiVersion: v1alpha1
kind: UserVolumeConfig
name: ark-11112222
provisioning:
  diskSelector:
    match: disk.wwid == "same"
  minSize: 96GiB
filesystem:
  type: xfs
---
apiVersion: v1alpha1
kind: UserVolumeConfig
name: ark-33334444
provisioning:
  diskSelector:
    match: disk.wwid == "new"
  minSize: 10GiB
filesystem:
  type: xfs
`)
	merged, err := MergeTalosMachineConfigPatch(baseYAML, patchYAML)
	if err != nil {
		t.Fatalf("MergeTalosMachineConfigPatch: %v", err)
	}
	text := string(merged)
	if strings.Count(text, "name: iscsi_tcp") != 1 || !strings.Contains(text, "max_lun=512") || !strings.Contains(text, "name: configfs") || !strings.Contains(text, "name: openvswitch") {
		t.Fatalf("kernel modules not deduplicated/preserved:\n%s", text)
	}
	if strings.Count(text, "destination: /var/mnt/ark-11112222") != 1 || !strings.Contains(text, "noatime") || !strings.Contains(text, "destination: /var/mnt/ark-33334444") {
		t.Fatalf("extraMounts not preserved/appended:\n%s", text)
	}
	if strings.Count(text, "name: ark-11112222") != 1 || !strings.Contains(text, `disk.wwid == "same"`) || !strings.Contains(text, "provider: luks2") || !strings.Contains(text, "minSize: 10GiB") || strings.Contains(text, "96GiB") || !strings.Contains(text, "grow: false") || !strings.Contains(text, "name: ark-33334444") {
		t.Fatalf("UserVolumeConfig existing fields not preserved or new doc missing:\n%s", text)
	}
	if !strings.Contains(text, "clusterName: ark-lab") {
		t.Fatalf("cluster section lost during merge:\n%s", text)
	}
}

func TestInClusterTalosClientGRPCAndErrors(t *testing.T) {
	ctx := context.Background()
	certs := generateTestTalosMTLS(t)
	baseMC := []byte("version: v1alpha1\nmachine:\n  type: controlplane\ncluster:\n  clusterName: ark\n")
	patchYAML, _, _, err := RenderTalosUserVolumePatch("ark-lab-01", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4", 107374182400, "naa.5000c500a1b2c3d4", "SER123")
	if err != nil {
		t.Fatalf("RenderTalosUserVolumePatch: %v", err)
	}

	missingCli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: filepath.Join(t.TempDir(), "absent")})
	if missingCli.Configured() {
		t.Fatalf("expected Configured()=false for missing talosconfig")
	}

	var gotMode uint64
	srv, paths, nodeHeaders, appliedYAMLs := startFakeTalosServer(t, certs, baseMC, func(_ string, mode uint64) (string, string, []byte) {
		gotMode = mode
		return "0", "", encodeTestApplyResponse("", 0, "")
	})
	cfgPath := writeTestTalosConfig(t, t.TempDir(), []string{srv.Listener.Addr().String()}, certs)
	cli := NewInClusterTalosClient(InClusterTalosClientOptions{
		ConfigPath: cfgPath,
		NodeAddress: func(nodeName string) string {
			if nodeName == "ark-lab-01" {
				return "192.168.200.72"
			}
			return ""
		},
	})
	if !cli.Configured() {
		t.Fatalf("expected Configured()=true for valid talosconfig")
	}
	if err := cli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML); err != nil {
		t.Fatalf("ApplyConfigurationNoReboot: %v", err)
	}
	if len(*paths) != 2 || (*paths)[0] != talosCOSIGetMethod || (*paths)[1] != talosApplyConfigMethod {
		t.Fatalf("unexpected RPC sequence: %v", *paths)
	}
	if (*nodeHeaders)[0] != "192.168.200.72" || (*nodeHeaders)[1] != "192.168.200.72" {
		t.Fatalf("expected node header 192.168.200.72, got %v", *nodeHeaders)
	}
	if gotMode != talosApplyModeNoReboot {
		t.Fatalf("expected NO_REBOOT mode (2), got %d", gotMode)
	}
	if len(*appliedYAMLs) != 1 || !strings.Contains((*appliedYAMLs)[0], "kind: UserVolumeConfig") || !strings.Contains((*appliedYAMLs)[0], "clusterName: ark") {
		t.Fatalf("unexpected merged YAML:\n%v", *appliedYAMLs)
	}
	validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, (*appliedYAMLs)[0]))

	errCases := []struct {
		name    string
		handler func(string, uint64) (string, string, []byte)
		wantSub string
	}{
		{
			name: "grpc_trailer_error",
			handler: func(string, uint64) (string, string, []byte) {
				return "9", "reboot%20required", nil
			},
			wantSub: "reboot required",
		},
		{
			name: "metadata_error_string",
			handler: func(string, uint64) (string, string, []byte) {
				return "0", "", encodeTestApplyResponse("validation failed", 0, "")
			},
			wantSub: "validation failed",
		},
		{
			name: "metadata_status_code",
			handler: func(string, uint64) (string, string, []byte) {
				return "0", "", encodeTestApplyResponse("", 3, "invalid diskSelector")
			},
			wantSub: "invalid diskSelector",
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			errSrv, _, _, _ := startFakeTalosServer(t, certs, baseMC, tc.handler)
			errCfgPath := writeTestTalosConfig(t, t.TempDir(), []string{errSrv.Listener.Addr().String()}, certs)
			errCli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: errCfgPath})
			err := errCli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestInClusterTalosClientConflictRejectsBeforeApplyAndRetryPreservesConfig(t *testing.T) {
	ctx := context.Background()
	certs := generateTestTalosMTLS(t)
	stableID := "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4"
	patchYAML, _, mountPath, err := RenderTalosUserVolumePatch("ark-lab-01", stableID, 107374182400, "naa.5000c500a1b2c3d4", "SER123")
	if err != nil {
		t.Fatalf("RenderTalosUserVolumePatch: %v", err)
	}
	volName := strings.TrimPrefix(mountPath, "/var/mnt/")

	conflictCases := []struct {
		name   string
		baseMC string
	}{
		{
			name: "user_volume_selector_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && disk.wwid == \"naa.other\"'\n  minSize: 10GiB\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "user_volume_filesystem_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 10GiB\nfilesystem:\n  type: ext4\n",
		},
		{
			name: "user_volume_missing_size_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "user_volume_zero_size_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 0\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "user_volume_invalid_size_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: not-a-size\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "user_volume_min_gt_max_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 80GiB\n  maxSize: 50GiB\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "user_volume_zero_max_size_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
				"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 10GiB\n  maxSize: 0\nfilesystem:\n  type: xfs\n",
		},
		{
			name: "extra_mount_source_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  kubelet:\n    extraMounts:\n      - destination: " + mountPath +
				"\n        type: bind\n        source: /var/mnt/other-disk\n        options: [bind, rshared, rw]\n",
		},
		{
			name: "extra_mount_options_conflict",
			baseMC: "version: v1alpha1\nmachine:\n  kubelet:\n    extraMounts:\n      - destination: " + mountPath +
				"\n        type: bind\n        source: " + mountPath + "\n        options: [bind, ro]\n",
		},
	}

	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			srv, paths, _, appliedYAMLs := startFakeTalosServer(t, certs, []byte(tc.baseMC), func(string, uint64) (string, string, []byte) {
				return "0", "", encodeTestApplyResponse("", 0, "")
			})
			cfgPath := writeTestTalosConfig(t, t.TempDir(), []string{srv.Listener.Addr().String()}, certs)
			cli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: cfgPath})
			err := cli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML)
			if !errors.Is(err, ErrTalosConfigConflict) {
				t.Fatalf("expected ErrTalosConfigConflict, got %v", err)
			}
			if len(*paths) != 1 || (*paths)[0] != talosCOSIGetMethod || len(*appliedYAMLs) != 0 {
				t.Fatalf("expected 0 ApplyConfiguration calls on conflict, paths=%v applied=%d", *paths, len(*appliedYAMLs))
			}
		})
	}

	t.Run("idempotent_retry_preserves_existing_fields_and_options", func(t *testing.T) {
		baseMC := "version: v1alpha1\nmachine:\n  kernel:\n    modules:\n      - name: iscsi_tcp\n        parameters:\n          - max_lun=512\n  kubelet:\n    extraMounts:\n      - destination: " + mountPath +
			"\n        type: bind\n        source: " + mountPath + "\n        options: [bind, rshared, rw, noatime]\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
			"\nencryption:\n  provider: luks2\n  keys:\n    - slot: 0\n      tpm: {}\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 10GiB\n  grow: false\nfilesystem:\n  type: xfs\n"
		srv, paths, _, appliedYAMLs := startFakeTalosServer(t, certs, []byte(baseMC), func(string, uint64) (string, string, []byte) {
			return "0", "", encodeTestApplyResponse("", 0, "")
		})
		cfgPath := writeTestTalosConfig(t, t.TempDir(), []string{srv.Listener.Addr().String()}, certs)
		cli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: cfgPath})
		if err := cli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML); err != nil {
			t.Fatalf("expected idempotent retry to succeed, got %v", err)
		}
		if len(*paths) != 2 || (*paths)[1] != talosApplyConfigMethod || len(*appliedYAMLs) != 1 {
			t.Fatalf("expected 1 ApplyConfiguration call, paths=%v applied=%d", *paths, len(*appliedYAMLs))
		}
		sent := (*appliedYAMLs)[0]
		for _, want := range []string{"max_lun=512", "noatime", "provider: luks2", "minSize: 10GiB", "grow: false"} {
			if !strings.Contains(sent, want) {
				t.Fatalf("expected retry YAML to preserve %q:\n%s", want, sent)
			}
		}
		if strings.Contains(sent, "102384MiB") {
			t.Fatalf("expected retry YAML not to overwrite minSize with 102384MiB:\n%s", sent)
		}
		validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, sent))
	})

	t.Run("idempotent_retry_preserves_existing_max_size_only", func(t *testing.T) {
		baseMC := "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
			"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  maxSize: 50GiB\nfilesystem:\n  type: xfs\n"
		srv, _, _, appliedYAMLs := startFakeTalosServer(t, certs, []byte(baseMC), func(string, uint64) (string, string, []byte) {
			return "0", "", encodeTestApplyResponse("", 0, "")
		})
		cfgPath := writeTestTalosConfig(t, t.TempDir(), []string{srv.Listener.Addr().String()}, certs)
		cli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: cfgPath})
		if err := cli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML); err != nil {
			t.Fatalf("expected maxSize-only retry to succeed, got %v", err)
		}
		sent := (*appliedYAMLs)[0]
		if !strings.Contains(sent, "maxSize: 50GiB") || strings.Contains(sent, "minSize:") {
			t.Fatalf("expected maxSize-only retry to preserve maxSize and omit minSize:\n%s", sent)
		}
		validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, sent))
	})

	t.Run("idempotent_retry_preserves_existing_min_and_max_size", func(t *testing.T) {
		baseMC := "version: v1alpha1\nmachine:\n  type: controlplane\n---\napiVersion: v1alpha1\nkind: UserVolumeConfig\nname: " + volName +
			"\nprovisioning:\n  diskSelector:\n    match: '!system_disk && !disk.readonly && disk.wwid == \"naa.5000c500a1b2c3d4\" && disk.size == 107374182400u'\n  minSize: 10GiB\n  maxSize: 50GiB\nfilesystem:\n  type: xfs\n"
		srv, _, _, appliedYAMLs := startFakeTalosServer(t, certs, []byte(baseMC), func(string, uint64) (string, string, []byte) {
			return "0", "", encodeTestApplyResponse("", 0, "")
		})
		cfgPath := writeTestTalosConfig(t, t.TempDir(), []string{srv.Listener.Addr().String()}, certs)
		cli := NewInClusterTalosClient(InClusterTalosClientOptions{ConfigPath: cfgPath})
		if err := cli.ApplyConfigurationNoReboot(ctx, "ark-lab-01", patchYAML); err != nil {
			t.Fatalf("expected min+max retry to succeed, got %v", err)
		}
		sent := (*appliedYAMLs)[0]
		if !strings.Contains(sent, "minSize: 10GiB") || !strings.Contains(sent, "maxSize: 50GiB") || strings.Contains(sent, "102384MiB") {
			t.Fatalf("expected min+max retry to preserve both sizes:\n%s", sent)
		}
		validateRenderedTalosV110UserVolumeYAML(t, extractUserVolumeConfigDocBytes(t, sent))
	})

	t.Run("duplicate_extra_mount_second_entry_conflict_rejected", func(t *testing.T) {
		cases := []struct {
			name   string
			second string
		}{
			{
				name:   "source_conflict",
				second: "\n      - destination: " + mountPath + "\n        type: bind\n        source: /var/mnt/other-disk\n        options: [bind, rshared, rw]\n",
			},
			{
				name:   "options_conflict",
				second: "\n      - destination: " + mountPath + "\n        type: bind\n        source: " + mountPath + "\n        options: [bind, ro]\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				baseMC := "version: v1alpha1\nmachine:\n  kubelet:\n    extraMounts:\n      - destination: " + mountPath +
					"\n        type: bind\n        source: " + mountPath + "\n        options: [bind, rshared, rw]" + tc.second
				_, err := MergeTalosMachineConfigPatch([]byte(baseMC), []byte(patchYAML))
				if !errors.Is(err, ErrTalosConfigConflict) {
					t.Fatalf("expected ErrTalosConfigConflict on duplicate extraMount %s, got %v", tc.name, err)
				}
			})
		}
	})
}
