package diskprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
)

func TestValidateHardwareStableIDAndWWN(t *testing.T) {
	if DeterministicMountPath("/dev/disk/by-id/wwn-0x5000c500a1b2c3d9") != "/var/mnt/ark-59f851b2" {
		t.Fatalf("unexpected mount path: %s", DeterministicMountPath("/dev/disk/by-id/wwn-0x5000c500a1b2c3d9"))
	}
	if !IsValidHardwareWWN("naa.5000c500a1b2c3d9") || !IsValidHardwareWWN("0x5000c500a1b2c3d9") {
		t.Fatal("expected valid hardware WWNs to pass")
	}
	for _, badWWN := range []string{"naa.0000000000000000", "0x0000000000000000", "0xffffffffffffffff", "unknown", "00000000"} {
		if IsValidHardwareWWN(badWWN) {
			t.Fatalf("expected zero/placeholder WWN %q to fail", badWWN)
		}
	}
	for _, good := range []string{
		"/dev/disk/by-id/wwn-0x5000c500a1b2c3d4",
		"/dev/disk/by-id/nvme-eui.0025388901001234",
		"/dev/disk/by-id/nvme-uuid.12345678-1234-1234-1234-1234567890ab",
		"/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_ARK-DISK-02",
	} {
		if err := ValidateHardwareStableID(good); err != nil {
			t.Fatalf("expected %q to pass, got %v", good, err)
		}
	}
	for _, bad := range []struct {
		id      string
		wantErr error
	}{
		{"", ErrDiskStableIDUnavailable},
		{"/dev/disk/by-path/pci-0000:00:1f.2-ata-2", ErrDiskByPathForbidden},
		{"/dev/disk/by-id/bus_path-1", ErrDiskByPathForbidden},
		{"/dev/disk/by-id/unknown", ErrDiskStableIDUnavailable},
		{"/dev/disk/by-id/wwn-0x0000000000000000", ErrDiskStableIDUnavailable},
		{"/dev/disk/by-id/nvme-eui.0000000000000000", ErrDiskStableIDUnavailable},
		{"/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_unknown", ErrDiskStableIDUnavailable},
		{"/dev/disk/by-id/wwn-0x5000c500a1b2c3d4-part1", ErrDiskByPathForbidden},
	} {
		err := ValidateHardwareStableID(bad.id)
		if !errors.Is(err, bad.wantErr) {
			t.Fatalf("ValidateHardwareStableID(%q) err=%v, want %v", bad.id, err, bad.wantErr)
		}
	}
}

func TestNormalizeAndClassifyDisksProtectionAndDuplicates(t *testing.T) {
	now := time.Now().UTC()
	out := NormalizeAndClassifyDisks([]RawDisk{
		{
			NodeName:              "n1",
			DevPath:               "/dev/sda",
			ByIDLinks:             []string{"/dev/disk/by-id/scsi-0QEMU_HARDDISK_OSDISK01"},
			Serial:                "OSDISK01",
			SizeBytes:             32 * MinHCIDiskBytes,
			BackingOS:             true,
			HasProtectedPartLabel: true,
			ObservedAt:            now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sdb",
			ByIDLinks:  []string{"/dev/disk/by-id/wwn-0x5000c500a1b2c3d4"},
			WWN:        "naa.5000c500a1b2c3d4",
			Serial:     "UNIQUE01",
			SizeBytes:  100 * MinHCIDiskBytes,
			BusPath:    "pci-0000:00:1f.2-ata-2",
			ObservedAt: now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sdc",
			ByIDLinks:  []string{"/dev/disk/by-id/scsi-0QEMU_HARDDISK_DUP01"},
			Serial:     "DUP01",
			SizeBytes:  100 * MinHCIDiskBytes,
			ObservedAt: now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sdd",
			ByIDLinks:  []string{"/dev/disk/by-id/scsi-0QEMU_HARDDISK_DUP01"},
			Serial:     "DUP01",
			SizeBytes:  100 * MinHCIDiskBytes,
			ObservedAt: now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sde",
			ByIDLinks:  []string{"/dev/disk/by-id/wwn-0x5000c500a1b2c3d9"},
			WWN:        "naa.0000000000000000",
			Serial:     "ZEROWWN01",
			SizeBytes:  100 * MinHCIDiskBytes,
			ObservedAt: now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sdf",
			SizeBytes:  MinHCIDiskBytes / 2,
			ObservedAt: now,
		},
		{
			NodeName:   "n1",
			DevPath:    "/dev/sdg",
			SizeBytes:  100 * MinHCIDiskBytes,
			ReadOnly:   true,
			ObservedAt: now,
		},
	})
	byDev := make(map[string]*arkv1.NodeDisk)
	for _, d := range out {
		byDev[d.DevPath] = d
	}
	if byDev["/dev/sda"].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("sda class = %v", byDev["/dev/sda"].Classification)
	}
	if byDev["/dev/sdf"].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("small disk must be OS_PROTECTED, got %v", byDev["/dev/sdf"].Classification)
	}
	if byDev["/dev/sdg"].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("ro disk must be OS_PROTECTED, got %v", byDev["/dev/sdg"].Classification)
	}
	if byDev["/dev/sdb"].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
		byDev["/dev/sdb"].StableId != "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4" ||
		byDev["/dev/sdb"].BusPath != "pci-0000:00:1f.2-ata-2" {
		t.Fatalf("unexpected sdb: %+v", byDev["/dev/sdb"])
	}
	if byDev["/dev/sdc"].StableId != "" || byDev["/dev/sdd"].StableId != "" {
		t.Fatalf("duplicate serial must clear both stable_ids: sdc=%q sdd=%q", byDev["/dev/sdc"].StableId, byDev["/dev/sdd"].StableId)
	}
	if byDev["/dev/sde"].StableId != "" {
		t.Fatalf("zero-filled WWN must clear stable_id, got %q", byDev["/dev/sde"].StableId)
	}

	sole := NormalizeAndClassifyDisks([]RawDisk{{
		NodeName:  "n1",
		DevPath:   "/dev/sda",
		SizeBytes: 100 * MinHCIDiskBytes,
	}})
	if sole[0].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("sole node disk must be OS_PROTECTED, got %v", sole[0].Classification)
	}
}

func TestHostScannerSyntheticRoot(t *testing.T) {
	root := t.TempDir()
	hostRoot := filepath.Join(root, "host")
	for _, dir := range []string{
		filepath.Join(hostRoot, "sys", "block", "sda", "device"),
		filepath.Join(hostRoot, "sys", "block", "sda", "queue"),
		filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
		filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
		filepath.Join(hostRoot, "sys", "block", "loop0"),
		filepath.Join(hostRoot, "udev"),
		filepath.Join(hostRoot, "dev-disk", "by-id"),
		filepath.Join(hostRoot, "dev-disk", "by-path"),
		filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	writeFile := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "queue", "rotational"), "0\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")

	if err := os.MkdirAll(filepath.Join(hostRoot, "sys", "block", "sdb", "queue"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sdb", "queue", "rotational"), "0\n")
	writeFile(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "model"), "ARK NVME\n")
	writeFile(filepath.Join(hostRoot, "udev", "b8:16"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d4\nE:ID_SERIAL_SHORT=SN-SDB-01\nE:ID_BUS=nvme\n")

	if err := os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d4")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:00:1f.2-ata-2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../sda1", filepath.Join(hostRoot, "dev-disk", "by-partlabel", "EPHEMERAL")); err != nil {
		t.Fatal(err)
	}

	mountinfo := filepath.Join(root, "mountinfo")
	writeFile(mountinfo, "22 1 8:1 / /host/var rw,relatime - ext4 /dev/sda1 rw\n")

	scanner := &HostScanner{HostRoot: hostRoot, MountinfoPath: mountinfo, NodeName: "ark-lab-01"}
	disks, gen, _, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if gen != 1 || len(disks) != 2 {
		t.Fatalf("unexpected scan result gen=%d len=%d", gen, len(disks))
	}
	if disks[0].DevPath != "/dev/sda" || disks[0].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("expected sda OS_PROTECTED, got %+v", disks[0])
	}
	if disks[1].DevPath != "/dev/sdb" ||
		disks[1].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
		disks[1].StableId != "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4" ||
		disks[1].BusPath != "pci-0000:00:1f.2-ata-2" {
		t.Fatalf("unexpected sdb scan: %+v", disks[1])
	}
}

func TestProbeServerMTLS(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	signClient := func(dns string) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: dns},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{dns},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	staticScanner := staticScannerStub{disks: []*arkv1.NodeDisk{{NodeName: "n1", DevPath: "/dev/sdb"}}}
	ps, err := NewProbeServer(staticScanner, "n1", caPEM, DefaultAllowedControlPlaneDNS)
	if err != nil {
		t.Fatalf("NewProbeServer: %v", err)
	}
	ts := httptest.NewUnstartedServer(ps.Handler())
	ts.TLS = ps.TLSConfig()
	ts.StartTLS()
	defer ts.Close()

	pinClient := func(cCert *tls.Certificate) arkv1connect.NodeDiskProbeServiceClient {
		tCfg := &tls.Config{
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				sum := sha256.Sum256(rawCerts[0])
				if hex.EncodeToString(sum[:]) != ps.CertSHA256() {
					return errors.New("cert sha mismatch")
				}
				return nil
			},
		}
		if cCert != nil {
			tCfg.Certificates = []tls.Certificate{*cCert}
		}
		return arkv1connect.NewNodeDiskProbeServiceClient(&http.Client{
			Transport: &http.Transport{TLSClientConfig: tCfg},
		}, ts.URL)
	}

	goodCert := signClient(DefaultAllowedControlPlaneDNS)
	resp, err := pinClient(&goodCert).ProbeNodeDisks(context.Background(), connect.NewRequest(&arkv1.ProbeNodeDisksRequest{}))
	if err != nil || len(resp.Msg.Disks) != 1 {
		t.Fatalf("expected valid mTLS probe to succeed, got resp=%v err=%v", resp, err)
	}

	wrongDNSCert := signClient("evil.example.com")
	if _, err := pinClient(&wrongDNSCert).ProbeNodeDisks(context.Background(), connect.NewRequest(&arkv1.ProbeNodeDisksRequest{})); err == nil {
		t.Fatal("expected wrong DNSName client cert to be rejected")
	}
	if _, err := pinClient(nil).ProbeNodeDisks(context.Background(), connect.NewRequest(&arkv1.ProbeNodeDisksRequest{})); err == nil {
		t.Fatal("expected missing client cert to be rejected")
	}
}

type staticScannerStub struct {
	disks []*arkv1.NodeDisk
}

func (s staticScannerStub) Scan(_ context.Context) ([]*arkv1.NodeDisk, uint64, time.Time, error) {
	return s.disks, 1, time.Now().UTC(), nil
}

func TestWaitForCAPEM(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	ctxTimeout, cancelTimeout := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancelTimeout()
	if _, err := WaitForCAPEM(ctxTimeout, caPath, 10*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded when CA missing, got %v", err)
	}

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	if err := os.WriteFile(caPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = os.WriteFile(caPath, caPEM, 0o644)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := WaitForCAPEM(ctx, caPath, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForCAPEM failed after CA populated: %v", err)
	}
	if string(got) != string(caPEM) {
		t.Fatal("returned CA PEM mismatch")
	}
}

func TestFailClosedScannerDuplicateSerialPriority1AndMountNormalization(t *testing.T) {
	now := time.Now().UTC()
	dupEUI := NormalizeAndClassifyDisks([]RawDisk{
		{NodeName: "n1", DevPath: "/dev/sda", ByIDLinks: []string{"/dev/disk/by-id/scsi-0QEMU_OS"}, Serial: "OS-01", SizeBytes: 32 * MinHCIDiskBytes, BackingOS: true, ObservedAt: now},
		{NodeName: "n1", DevPath: "/dev/nvme0n1", ByIDLinks: []string{"/dev/disk/by-id/nvme-eui.0025388901001111"}, Serial: "DUP-SER-01", SizeBytes: 100 * MinHCIDiskBytes, ObservedAt: now},
		{NodeName: "n1", DevPath: "/dev/nvme1n1", ByIDLinks: []string{"/dev/disk/by-id/nvme-eui.0025388901002222"}, Serial: "DUP-SER-01", SizeBytes: 100 * MinHCIDiskBytes, ObservedAt: now},
	})
	for _, d := range dupEUI {
		if d.DevPath != "/dev/sda" && d.StableId != "" {
			t.Fatalf("expected duplicate serial without WWN to clear stable_id on %s, got %q", d.DevPath, d.StableId)
		}
	}

	buildSynthetic := func(t *testing.T, writeUdev, writeRO bool, mountContent string) (*HostScanner, string) {
		t.Helper()
		root := t.TempDir()
		hostRoot := filepath.Join(root, "host")
		for _, dir := range []string{
			filepath.Join(hostRoot, "sys", "block", "sda", "device"),
			filepath.Join(hostRoot, "sys", "block", "sda", "queue"),
			filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
			filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "queue"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
			filepath.Join(hostRoot, "udev"),
			filepath.Join(hostRoot, "dev-disk", "by-id"),
			filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
		} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeF := func(p, content string) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")
		_ = os.Symlink("../../sda1", filepath.Join(hostRoot, "dev-disk", "by-partlabel", "EPHEMERAL"))

		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
		if writeRO {
			writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
		}
		if writeUdev {
			writeF(filepath.Join(hostRoot, "udev", "b8:16"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d9\nE:ID_SERIAL_SHORT=SN-SDB\n")
		}
		_ = os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d9"))

		mp := filepath.Join(root, "mountinfo")
		if mountContent != "" {
			writeF(mp, mountContent)
		}
		return &HostScanner{HostRoot: hostRoot, MountinfoPath: mp, NodeName: "n1"}, mp
	}

	sNoUdev, _ := buildSynthetic(t, false, true, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
	disks, _, _, err := sNoUdev.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan with missing udev: %v", err)
	}
	if disks[1].Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW || disks[1].StableId != "" {
		t.Fatalf("missing udev must never classify as FREE_RAW or keep stable_id: %+v", disks[1])
	}

	sNoRO, _ := buildSynthetic(t, true, false, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
	disksNoRO, _, _, err := sNoRO.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan with missing ro: %v", err)
	}
	if disksNoRO[1].Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW || disksNoRO[1].StableId != "" {
		t.Fatalf("missing ro must never classify as FREE_RAW or keep stable_id: %+v", disksNoRO[1])
	}

	sNoMountinfo, mpPath := buildSynthetic(t, true, true, "")
	_ = os.Remove(mpPath)
	if _, _, _, err := sNoMountinfo.Scan(context.Background()); err == nil {
		t.Fatal("missing mountinfo must fail closed with error")
	}

	mountinfoWithData := "22 1 8:1 / /host/var rw,relatime - ext4 /dev/sda1 rw\n" +
		"23 1 8:16 / /host/var/mnt/ark-59f851b2 rw,relatime - xfs /dev/sdb rw\n"
	sMounted, _ := buildSynthetic(t, true, true, mountinfoWithData)
	disksMounted, _, _, err := sMounted.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan mounted ark disk: %v", err)
	}
	if disksMounted[0].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("sda must remain OS_PROTECTED, got %v", disksMounted[0].Classification)
	}
	if disksMounted[1].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK ||
		disksMounted[1].Mountpoint != "/var/mnt/ark-59f851b2" {
		t.Fatalf("mounted /host/var/mnt/ark-59f851b2 must normalize to MOUNTED_ARK /var/mnt/ark-59f851b2, got %+v", disksMounted[1])
	}

	mountinfoSimilarPrefix := "22 1 8:1 / /host/var rw,relatime - ext4 /dev/sda1 rw\n" +
		"23 1 8:16 / /host/var/mnt/ark-59f851b20 rw,relatime - xfs /dev/sdb rw\n"
	sSimilar, _ := buildSynthetic(t, true, true, mountinfoSimilarPrefix)
	disksSim, _, _, err := sSimilar.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan similar prefix: %v", err)
	}
	if disksSim[1].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE {
		t.Fatalf("similar-prefix mount must be IN_USE, not MOUNTED_ARK: %+v", disksSim[1])
	}
}

func TestR3Block3EmptyAndCorruptedUdevObservationsFailClosed(t *testing.T) {
	setup := func(t *testing.T, udevContent, roContent, devContent, mountContent string) *HostScanner {
		t.Helper()
		root := t.TempDir()
		hostRoot := filepath.Join(root, "host")
		for _, dir := range []string{
			filepath.Join(hostRoot, "sys", "block", "sda", "device"),
			filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
			filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
			filepath.Join(hostRoot, "udev"),
			filepath.Join(hostRoot, "dev-disk", "by-id"),
			filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
		} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeF := func(p, content string) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")
		_ = os.Symlink("../../sda1", filepath.Join(hostRoot, "dev-disk", "by-partlabel", "EPHEMERAL"))

		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), devContent)
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), roContent)
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "serial"), "SN-SDB\n")
		writeF(filepath.Join(hostRoot, "udev", "b8:16"), udevContent)
		_ = os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d9"))

		mp := filepath.Join(root, "mountinfo")
		writeF(mp, mountContent)
		return &HostScanner{HostRoot: hostRoot, MountinfoPath: mp, NodeName: "n1"}
	}

	validMount := "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n"
	udevCases := []struct {
		name    string
		udev    string
		ro      string
		dev     string
		wantErr bool
	}{
		{"0-byte udev", "", "0\n", "8:16\n", false},
		{"whitespace-only udev", "   \n\t\n", "0\n", "8:16\n", false},
		{"non-property udev only", "N:sdb\nS:disk/by-id/wwn-0x5000c500a1b2c3d9\n", "0\n", "8:16\n", false},
		{"empty-value udev props", "E:ID_BUS=\nE:ID_FS_TYPE=\n", "0\n", "8:16\n", false},
		{"corrupted udev line", "garbage-line\n", "0\n", "8:16\n", false},
		{"malformed udev property", "E:NO_EQUALS\n", "0\n", "8:16\n", false},
		{"nul byte udev", "E:ID_WWN=naa.5000c500a1b2c3d9\x00\n", "0\n", "8:16\n", false},
		{"corrupted ro value", "E:ID_WWN=naa.5000c500a1b2c3d9\n", "2\n", "8:16\n", false},
		{"corrupted dev major:minor", "E:ID_WWN=naa.5000c500a1b2c3d9\n", "0\n", "baddev\n", false},
	}
	for _, tc := range udevCases {
		t.Run(tc.name, func(t *testing.T) {
			sc := setup(t, tc.udev, tc.ro, tc.dev, validMount)
			disks, _, _, err := sc.Scan(context.Background())
			if err != nil {
				t.Fatalf("Scan error: %v", err)
			}
			var sdb *arkv1.NodeDisk
			for _, d := range disks {
				if d.DevPath == "/dev/sdb" {
					sdb = d
					break
				}
			}
			if sdb == nil {
				t.Fatal("sdb missing from scan")
			}
			if sdb.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW || sdb.StableId != "" {
				t.Fatalf("case %s allowed FREE_RAW or non-empty stable_id: %+v", tc.name, sdb)
			}
		})
	}

	t.Run("corrupted mountinfo fails closed", func(t *testing.T) {
		sc := setup(t, "E:ID_WWN=naa.5000c500a1b2c3d9\n", "0\n", "8:16\n", "corrupted-mountinfo-line\n")
		if _, _, _, err := sc.Scan(context.Background()); err == nil {
			t.Fatal("expected corrupted mountinfo to fail closed with error")
		}
	})
}

func TestHostScannerHoldersClassification(t *testing.T) {
	setup := func(t *testing.T) (*HostScanner, string) {
		t.Helper()
		root := t.TempDir()
		hostRoot := filepath.Join(root, "host")
		for _, dir := range []string{
			filepath.Join(hostRoot, "sys", "block", "sda", "device"),
			filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
			filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
			filepath.Join(hostRoot, "udev"),
			filepath.Join(hostRoot, "dev-disk", "by-id"),
			filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
		} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeF := func(p, content string) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")
		_ = os.Symlink("../../sda1", filepath.Join(hostRoot, "dev-disk", "by-partlabel", "EPHEMERAL"))

		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "udev", "b8:16"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d4\nE:ID_SERIAL_SHORT=SN-SDB-01\n")
		_ = os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d4"))

		mp := filepath.Join(root, "mountinfo")
		writeF(mp, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
		return &HostScanner{HostRoot: hostRoot, MountinfoPath: mp, NodeName: "n1"}, hostRoot
	}

	findSDB := func(t *testing.T, sc *HostScanner) *arkv1.NodeDisk {
		t.Helper()
		disks, _, _, err := sc.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		for _, d := range disks {
			if d.DevPath == "/dev/sdb" {
				return d
			}
		}
		t.Fatal("sdb missing from scan")
		return nil
	}

	t.Run("empty holders directory allows FREE_RAW", func(t *testing.T) {
		sc, _ := setup(t)
		sdb := findSDB(t, sc)
		if sdb.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
			sdb.StableId != "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4" {
			t.Fatalf("expected FREE_RAW with valid stable_id for empty holders, got %+v", sdb)
		}
	})

	t.Run("non-empty holders directory locks disk as IN_USE", func(t *testing.T) {
		sc, hostRoot := setup(t)
		if err := os.Symlink("../../dm-0", filepath.Join(hostRoot, "sys", "block", "sdb", "holders", "dm-0")); err != nil {
			t.Fatal(err)
		}
		sdb := findSDB(t, sc)
		if sdb.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE {
			t.Fatalf("expected IN_USE when holders/dm-0 present, got %+v", sdb)
		}
	})

	t.Run("missing holders directory is incomplete and IN_USE", func(t *testing.T) {
		sc, hostRoot := setup(t)
		if err := os.RemoveAll(filepath.Join(hostRoot, "sys", "block", "sdb", "holders")); err != nil {
			t.Fatal(err)
		}
		sdb := findSDB(t, sc)
		if sdb.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE || sdb.StableId != "" {
			t.Fatalf("expected IN_USE and empty stable_id when holders missing, got %+v", sdb)
		}
	})

	t.Run("non-directory holders entry fails closed as IN_USE", func(t *testing.T) {
		sc, hostRoot := setup(t)
		holdersPath := filepath.Join(hostRoot, "sys", "block", "sdb", "holders")
		if err := os.RemoveAll(holdersPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(holdersPath, []byte("not-a-dir"), 0o644); err != nil {
			t.Fatal(err)
		}
		sdb := findSDB(t, sc)
		if sdb.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE || sdb.StableId != "" {
			t.Fatalf("expected IN_USE and empty stable_id when holders read fails, got %+v", sdb)
		}
	})
}

func TestHostScannerStandaloneHostMountinfoDynamicDetection(t *testing.T) {
	hostRoot := filepath.Join(t.TempDir(), "host")
	for _, dir := range []string{
		filepath.Join(hostRoot, "sys", "block", "sda", "device"),
		filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
		filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
		filepath.Join(hostRoot, "sys", "block", "sda", "sda2"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
		filepath.Join(hostRoot, "udev"),
		filepath.Join(hostRoot, "dev-disk", "by-id"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(hostRoot, "var")); !os.IsNotExist(err) {
		t.Fatalf("expected no host/var directory, got err=%v", err)
	}
	writeF := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
	writeF(filepath.Join(hostRoot, "udev", "b8:0"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d1\nE:ID_SERIAL_SHORT=SN-SDA-OS\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda2", "partition"), "2\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda2", "dev"), "8:2\n")

	writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
	writeF(filepath.Join(hostRoot, "udev", "b8:16"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d9\nE:ID_SERIAL_SHORT=SN-SDB-DATA\n")
	if err := os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d9")); err != nil {
		t.Fatal(err)
	}

	mountinfoPath := filepath.Join(hostRoot, "mountinfo")
	longOverlay := "90 22 0:99 / /run/containerd/io.containerd.runtime.v2.task/k8s.io/pod/rootfs rw,relatime shared:40 - overlay overlay rw,lowerdir=" + strings.Repeat("layer/", 12000) + "base\n"
	if len(longOverlay) <= 64*1024 {
		t.Fatalf("expected synthetic overlay mount line > 64 KiB, got %d bytes", len(longOverlay))
	}
	initialMountinfo := "22 1 8:1 / /var rw,relatime shared:10 - ext4 /dev/sda1 rw\n" +
		"23 1 8:2 / /system/state rw,relatime shared:11 - xfs /dev/sda2 rw\n" +
		longOverlay
	writeF(mountinfoPath, initialMountinfo)

	scanner := &HostScanner{
		HostRoot:      hostRoot,
		MountinfoPath: mountinfoPath,
		NodeName:      "ark-lab-01",
	}

	findDisk := func(t *testing.T, disks []*arkv1.NodeDisk, devPath string) *arkv1.NodeDisk {
		t.Helper()
		for _, d := range disks {
			if d.DevPath == devPath {
				return d
			}
		}
		t.Fatalf("disk %s missing from scan", devPath)
		return nil
	}

	disksBefore, _, _, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("initial Scan: %v", err)
	}
	sdaBefore := findDisk(t, disksBefore, "/dev/sda")
	if sdaBefore.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
		t.Fatalf("expected /dev/sda OS_PROTECTED, got %+v", sdaBefore)
	}
	sdbBefore := findDisk(t, disksBefore, "/dev/sdb")
	if sdbBefore.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
		sdbBefore.StableId != "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9" {
		t.Fatalf("expected /dev/sdb FREE_RAW before mount, got %+v", sdbBefore)
	}

	liveMount := "95 22 8:16 / /var/mnt/ark-59f851b2 rw,relatime shared:45 - xfs /dev/sdb rw\n"
	writeF(mountinfoPath, initialMountinfo+liveMount)

	disksAfter, _, _, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("post-mount Scan: %v", err)
	}
	sdbAfter := findDisk(t, disksAfter, "/dev/sdb")
	if sdbAfter.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK ||
		sdbAfter.Mountpoint != "/var/mnt/ark-59f851b2" {
		t.Fatalf("expected /dev/sdb MOUNTED_ARK at /var/mnt/ark-59f851b2, got %+v", sdbAfter)
	}
}

func TestHostScannerTalosV195VM2072Layout(t *testing.T) {
	setupBase := func(t *testing.T) string {
		t.Helper()
		hostRoot := filepath.Join(t.TempDir(), "host")
		dirs := []string{
			filepath.Join(hostRoot, "sys", "block", "sda", "device"),
			filepath.Join(hostRoot, "sys", "block", "sda", "queue"),
			filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "queue"),
			filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
			filepath.Join(hostRoot, "udev"),
			filepath.Join(hostRoot, "dev-disk", "by-id"),
			filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:0a:01.0-scsi-0:0:0:0-part", "by-label"),
			filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:0a:01.0-scsi-0:0:0:0-part", "by-partlabel"),
			filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:0a:01.0-scsi-0:0:0:0-part", "by-partnum"),
			filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:0a:01.0-scsi-0:0:0:0-part", "by-partuuid"),
			filepath.Join(hostRoot, "dev-disk", "by-path", "pci-0000:0a:01.0-scsi-0:0:0:0-part", "by-uuid"),
			filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
			filepath.Join(hostRoot, "dev-disk", "by-label", "BOOT"),
		}
		for i := 1; i <= 7; i++ {
			dirs = append(dirs, filepath.Join(hostRoot, "sys", "block", "sda", "sda"+string(rune('0'+i))))
		}
		for _, d := range dirs {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeF := func(p, content string) {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "queue", "rotational"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "device", "model"), "QEMU HARDDISK   \n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sda", "device", "wwid"), "\n")
		for i := 1; i <= 7; i++ {
			part := "sda" + string(rune('0'+i))
			writeF(filepath.Join(hostRoot, "sys", "block", "sda", part, "partition"), string(rune('0'+i))+"\n")
			writeF(filepath.Join(hostRoot, "sys", "block", "sda", part, "dev"), "8:"+string(rune('0'+i))+"\n")
		}
		writeF(filepath.Join(hostRoot, "udev", "b8:0"), strings.Join([]string{
			"S:disk/by-path/pci-0000:0a:01.0-scsi-0:0:0:0",
			"S:disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0",
			"E:ID_SCSI=1",
			"E:ID_MODEL=QEMU_HARDDISK",
			"E:ID_SERIAL=0QEMU_QEMU_HARDDISK_drive-scsi0",
			"E:ID_SERIAL_SHORT=drive-scsi0",
			"E:ID_BUS=scsi",
		}, "\n")+"\n")

		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "20971520\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "queue", "rotational"), "0\n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "model"), "QEMU HARDDISK   \n")
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "wwid"), "naa.5000c500a1b2c3d4\n")
		writeF(filepath.Join(hostRoot, "udev", "b8:16"), strings.Join([]string{
			"S:disk/by-id/wwn-0x5000c500a1b2c3d4",
			"S:disk/by-id/scsi-35000c500a1b2c3d4",
			"S:disk/by-path/pci-0000:0a:02.0-scsi-0:0:0:1",
			"E:ID_SCSI=1",
			"E:ID_MODEL=QEMU_HARDDISK",
			"E:ID_SERIAL=35000c500a1b2c3d4",
			"E:ID_SERIAL_SHORT=5000c500a1b2c3d4",
			"E:ID_WWN=0x5000c500a1b2c3d4",
			"E:ID_WWN_WITH_EXTENSION=0x5000c500a1b2c3d4",
			"E:ID_SCSI_SERIAL=ARKLABHCI01",
			"E:ID_BUS=scsi",
		}, "\n")+"\n")

		for name, target := range map[string]string{
			"scsi-0QEMU_QEMU_HARDDISK_drive-scsi0": "../../sda",
			"scsi-35000c500a1b2c3d4":               "../../sdb",
			"wwn-0x5000c500a1b2c3d4":               "../../sdb",
		} {
			if err := os.Symlink(target, filepath.Join(hostRoot, "dev-disk", "by-id", name)); err != nil {
				t.Fatal(err)
			}
		}
		for name, target := range map[string]string{
			"pci-0000:0a:01.0-scsi-0:0:0:0": "../../sda",
			"pci-0000:0a:02.0-scsi-0:0:0:1": "../../sdb",
		} {
			if err := os.Symlink(target, filepath.Join(hostRoot, "dev-disk", "by-path", name)); err != nil {
				t.Fatal(err)
			}
		}
		for name, target := range map[string]string{
			"EFI":       "../../sda1",
			"BIOS":      "../../sda2",
			"BOOT":      "../../sda3",
			"META":      "../../sda4",
			"STATE":     "../../sda5",
			"EPHEMERAL": "../../sda6",
			"CIDATA":    "../../sda7",
		} {
			if err := os.Symlink(target, filepath.Join(hostRoot, "dev-disk", "by-partlabel", name)); err != nil {
				t.Fatal(err)
			}
		}
		writeF(filepath.Join(hostRoot, "mountinfo"), strings.Join([]string{
			"61 37 8:5 / /system/state rw,relatime shared:26 - xfs /dev/sda5 rw",
			"80 48 8:6 / /var rw,relatime shared:27 - xfs /dev/sda6 rw",
		}, "\n")+"\n")
		return hostRoot
	}

	findDisk := func(t *testing.T, disks []*arkv1.NodeDisk, devPath string) *arkv1.NodeDisk {
		t.Helper()
		for _, d := range disks {
			if d.DevPath == devPath {
				return d
			}
		}
		t.Fatalf("disk %s missing", devPath)
		return nil
	}

	t.Run("exact VM 2072 layout skips by-path and by-label directories and preserves sysfs wwid", func(t *testing.T) {
		hostRoot := setupBase(t)
		scanner := &HostScanner{
			HostRoot:      hostRoot,
			MountinfoPath: filepath.Join(hostRoot, "mountinfo"),
			NodeName:      "ark-lab-01",
		}
		disks, _, _, err := scanner.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		sda := findDisk(t, disks, "/dev/sda")
		if sda.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED {
			t.Fatalf("expected sda OS_PROTECTED, got %+v", sda)
		}
		sdb := findDisk(t, disks, "/dev/sdb")
		if sdb.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
			sdb.StableId != "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4" ||
			sdb.Wwn != "naa.5000c500a1b2c3d4" ||
			sdb.SizeBytes != 10737418240 ||
			sdb.BusPath != "pci-0000:0a:02.0-scsi-0:0:0:1" {
			t.Fatalf("unexpected sdb result: %+v", sdb)
		}
	})

	t.Run("block wwid fallback preserved over udev ID_WWN_WITH_EXTENSION", func(t *testing.T) {
		hostRoot := setupBase(t)
		if err := os.Remove(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "wwid")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hostRoot, "sys", "block", "sdb", "wwid"), []byte("eui.0025388901001234\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		scanner := &HostScanner{
			HostRoot:      hostRoot,
			MountinfoPath: filepath.Join(hostRoot, "mountinfo"),
			NodeName:      "ark-lab-01",
		}
		disks, _, _, err := scanner.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		sdb := findDisk(t, disks, "/dev/sdb")
		if sdb.Wwn != "eui.0025388901001234" {
			t.Fatalf("expected blockDir/wwid preserved, got %q", sdb.Wwn)
		}
	})

	t.Run("zero-filled sysfs wwid is not masked by valid udev wwn", func(t *testing.T) {
		hostRoot := setupBase(t)
		if err := os.WriteFile(filepath.Join(hostRoot, "sys", "block", "sdb", "device", "wwid"), []byte("naa.0000000000000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		scanner := &HostScanner{
			HostRoot:      hostRoot,
			MountinfoPath: filepath.Join(hostRoot, "mountinfo"),
			NodeName:      "ark-lab-01",
		}
		disks, _, _, err := scanner.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		sdb := findDisk(t, disks, "/dev/sdb")
		if sdb.Wwn != "naa.0000000000000000" || sdb.StableId != "" {
			t.Fatalf("zero-filled sysfs wwid must remain unmasked and clear stable_id: %+v", sdb)
		}
	})

	t.Run("ID_SCSI_SERIAL fallback when device serial and ID_SERIAL_SHORT are absent", func(t *testing.T) {
		hostRoot := setupBase(t)
		if err := os.WriteFile(filepath.Join(hostRoot, "udev", "b8:16"), []byte(strings.Join([]string{
			"S:disk/by-id/wwn-0x5000c500a1b2c3d4",
			"E:ID_WWN_WITH_EXTENSION=0x5000c500a1b2c3d4",
			"E:ID_SCSI_SERIAL=ARKLABHCI01",
			"E:ID_BUS=scsi",
		}, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		scanner := &HostScanner{
			HostRoot:      hostRoot,
			MountinfoPath: filepath.Join(hostRoot, "mountinfo"),
			NodeName:      "ark-lab-01",
		}
		disks, _, _, err := scanner.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		sdb := findDisk(t, disks, "/dev/sdb")
		if sdb.Serial != "ARKLABHCI01" {
			t.Fatalf("expected ID_SCSI_SERIAL fallback ARKLABHCI01, got %q", sdb.Serial)
		}
	})
}
