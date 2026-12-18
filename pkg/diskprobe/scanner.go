package diskprobe

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type HostScanner struct {
	HostRoot      string
	MountinfoPath string
	NodeName      string
	Now           func() time.Time
	gen           atomic.Uint64
}

func (s *HostScanner) Scan(ctx context.Context) ([]*arkv1.NodeDisk, uint64, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, time.Time{}, err
	}
	hostRoot := strings.TrimSpace(s.HostRoot)
	if hostRoot == "" {
		hostRoot = "/host"
	}
	mountPath := strings.TrimSpace(s.MountinfoPath)
	if mountPath == "" {
		mountPath = "/proc/self/mountinfo"
	}
	nowFn := s.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	gen := s.gen.Add(1)

	sysBlockDir := filepath.Join(hostRoot, "sys", "block")
	entries, err := os.ReadDir(sysBlockDir)
	if err != nil {
		return nil, gen, now, fmt.Errorf("read %s: %w", sysBlockDir, err)
	}

	mountsByMajorMinor, mountsByDevPath, osParentMajorMinor := parseMountinfo(mountPath)
	byIDMap := scanSymlinkDir(filepath.Join(hostRoot, "dev-disk", "by-id"))
	byPathMap := scanSymlinkDir(filepath.Join(hostRoot, "dev-disk", "by-path"))
	protectedDevs := scanProtectedLabelDevs(filepath.Join(hostRoot, "dev-disk"))

	var raws []RawDisk
	for _, entry := range entries {
		name := entry.Name()
		if isVirtualBlockDevice(name) {
			continue
		}
		blockDir := filepath.Join(sysBlockDir, name)
		devDir := filepath.Join(blockDir, "device")
		if _, statErr := os.Stat(devDir); statErr != nil {
			continue
		}

		sectors, _ := readUint64File(filepath.Join(blockDir, "size"))
		roVal, _ := readUint64File(filepath.Join(blockDir, "ro"))
		rotVal, _ := readUint64File(filepath.Join(blockDir, "queue", "rotational"))
		majorMinor := readTrimmedFile(filepath.Join(blockDir, "dev"))
		model := readTrimmedFile(filepath.Join(devDir, "model"))
		serial := readTrimmedFile(filepath.Join(devDir, "serial"))
		wwn := readTrimmedFile(filepath.Join(devDir, "wwid"))

		udev := readUdevProperties(filepath.Join(hostRoot, "udev", "b"+majorMinor))
		if udev["ID_WWN_WITH_EXTENSION"] != "" {
			wwn = udev["ID_WWN_WITH_EXTENSION"]
		} else if udev["ID_WWN"] != "" && wwn == "" {
			wwn = udev["ID_WWN"]
		}
		if udev["ID_SERIAL_SHORT"] != "" {
			serial = udev["ID_SERIAL_SHORT"]
		}
		if udev["ID_MODEL"] != "" && model == "" {
			model = udev["ID_MODEL"]
		}

		partNames, partMajorMinors := scanPartitions(blockDir, name)
		backingOS := osParentMajorMinor[majorMinor]
		hasProtectedLabel := protectedDevs[name]
		mountpoint := mountsByMajorMinor[majorMinor]
		if mountpoint == "" {
			mountpoint = mountsByDevPath["/dev/"+name]
		}
		for i, pName := range partNames {
			pmm := partMajorMinors[i]
			if osParentMajorMinor[pmm] {
				backingOS = true
			}
			if protectedDevs[pName] {
				hasProtectedLabel = true
			}
			if mountpoint == "" {
				if mp := mountsByMajorMinor[pmm]; mp != "" {
					mountpoint = mp
				} else if mp := mountsByDevPath["/dev/"+pName]; mp != "" {
					mountpoint = mp
				}
			}
		}

		busPath := ""
		if paths := byPathMap[name]; len(paths) > 0 {
			busPath = paths[0]
		}

		raws = append(raws, RawDisk{
			NodeName:              s.NodeName,
			DevPath:               "/dev/" + name,
			ByIDLinks:             byIDMap[name],
			WWN:                   wwn,
			Serial:                serial,
			Model:                 model,
			SizeBytes:             sectors * 512,
			Rotational:            rotVal == 1,
			Transport:             detectTransport(name, rotVal == 1, udev["ID_BUS"]),
			PartitionCount:        uint32(len(partNames)),
			Filesystem:            udev["ID_FS_TYPE"],
			Mountpoint:            mountpoint,
			BusPath:               busPath,
			ReadOnly:              roVal == 1,
			BackingOS:             backingOS,
			HasProtectedPartLabel: hasProtectedLabel,
			ObservedAt:            now,
			ReportGeneration:      gen,
		})
	}

	return NormalizeAndClassifyDisks(raws), gen, now, nil
}

func isVirtualBlockDevice(name string) bool {
	for _, prefix := range []string{"loop", "ram", "dm-", "zram", "sr", "nbd", "rbd", "fd"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func detectTransport(devName string, rotational bool, bus string) arkv1.DiskTransport {
	switch {
	case strings.HasPrefix(devName, "nvme") || strings.EqualFold(bus, "nvme"):
		return arkv1.DiskTransport_DISK_TRANSPORT_NVME
	case strings.HasPrefix(devName, "vd") || strings.EqualFold(bus, "virtio"):
		return arkv1.DiskTransport_DISK_TRANSPORT_VIRTIO
	case rotational:
		return arkv1.DiskTransport_DISK_TRANSPORT_HDD
	case strings.HasPrefix(devName, "sd") && strings.EqualFold(bus, "scsi"):
		return arkv1.DiskTransport_DISK_TRANSPORT_SCSI
	case strings.HasPrefix(devName, "sd"):
		return arkv1.DiskTransport_DISK_TRANSPORT_SSD
	default:
		return arkv1.DiskTransport_DISK_TRANSPORT_UNSPECIFIED
	}
}

func scanPartitions(blockDir, devName string) ([]string, []string) {
	entries, err := os.ReadDir(blockDir)
	if err != nil {
		return nil, nil
	}
	var names []string
	var majorMinors []string
	for _, e := range entries {
		pName := e.Name()
		if !strings.HasPrefix(pName, devName) || pName == devName {
			continue
		}
		if _, pErr := os.Stat(filepath.Join(blockDir, pName, "partition")); pErr != nil {
			continue
		}
		names = append(names, pName)
		majorMinors = append(majorMinors, readTrimmedFile(filepath.Join(blockDir, pName, "dev")))
	}
	return names, majorMinors
}

func scanSymlinkDir(dir string) map[string][]string {
	out := make(map[string][]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	prefix := filepath.Base(dir)
	for _, e := range entries {
		target, rErr := os.Readlink(filepath.Join(dir, e.Name()))
		if rErr != nil {
			continue
		}
		base := filepath.Base(target)
		if prefix == "by-id" {
			out[base] = append(out[base], "/dev/disk/by-id/"+e.Name())
		} else {
			out[base] = append(out[base], e.Name())
		}
	}
	return out
}

func scanProtectedLabelDevs(devDiskRoot string) map[string]bool {
	out := make(map[string]bool)
	for _, sub := range []string{"by-partlabel", "by-label"} {
		dir := filepath.Join(devDiskRoot, sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !IsProtectedPartitionLabel(e.Name()) {
				continue
			}
			target, rErr := os.Readlink(filepath.Join(dir, e.Name()))
			if rErr != nil {
				continue
			}
			out[filepath.Base(target)] = true
		}
	}
	return out
}

func parseMountinfo(path string) (byMajorMinor map[string]string, byDevPath map[string]string, osBacking map[string]bool) {
	byMajorMinor = make(map[string]string)
	byDevPath = make(map[string]string)
	osBacking = make(map[string]bool)

	f, err := os.Open(path)
	if err != nil {
		return byMajorMinor, byDevPath, osBacking
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lFields := strings.Fields(left)
		rFields := strings.Fields(right)
		if len(lFields) < 5 || len(rFields) < 2 {
			continue
		}
		mm := lFields[2]
		mountPoint := lFields[4]
		source := rFields[1]

		if strings.HasPrefix(mountPoint, "/host/var") || mountPoint == "/var" || strings.HasPrefix(mountPoint, "/system/state") {
			osBacking[mm] = true
		}
		if _, exists := byMajorMinor[mm]; !exists {
			byMajorMinor[mm] = mountPoint
		}
		if strings.HasPrefix(source, "/dev/") {
			if _, exists := byDevPath[source]; !exists {
				byDevPath[source] = mountPoint
			}
		}
	}
	return byMajorMinor, byDevPath, osBacking
}

func readUdevProperties(path string) map[string]string {
	out := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "E:") {
			continue
		}
		kv := strings.TrimPrefix(line, "E:")
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func readTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readUint64File(path string) (uint64, bool) {
	s := readTrimmedFile(path)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
