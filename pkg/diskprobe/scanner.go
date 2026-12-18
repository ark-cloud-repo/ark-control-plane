package diskprobe

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path"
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

	mountsByMajorMinor, mountsByDevPath, osParentMajorMinor, err := parseMountinfo(mountPath, hostRoot)
	if err != nil {
		return nil, gen, now, fmt.Errorf("read mountinfo %s: %w", mountPath, err)
	}
	byIDMap, err := scanSymlinkDir(filepath.Join(hostRoot, "dev-disk", "by-id"))
	if err != nil {
		return nil, gen, now, fmt.Errorf("scan dev-disk by-id: %w", err)
	}
	byPathMap, err := scanSymlinkDir(filepath.Join(hostRoot, "dev-disk", "by-path"))
	if err != nil {
		return nil, gen, now, fmt.Errorf("scan dev-disk by-path: %w", err)
	}
	protectedDevs, err := scanProtectedLabelDevs(filepath.Join(hostRoot, "dev-disk"))
	if err != nil {
		return nil, gen, now, fmt.Errorf("scan protected disk labels: %w", err)
	}

	var raws []RawDisk
	for _, entry := range entries {
		name := entry.Name()
		if isVirtualBlockDevice(name) {
			continue
		}
		blockDir := filepath.Join(sysBlockDir, name)
		devDir := filepath.Join(blockDir, "device")
		if _, statErr := os.Stat(devDir); statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			return nil, gen, now, fmt.Errorf("stat %s: %w", devDir, statErr)
		}

		obsIncomplete := false
		sectors, sizeOK := readUint64File(filepath.Join(blockDir, "size"))
		if !sizeOK {
			obsIncomplete = true
		}
		roVal, roOK := readUint64File(filepath.Join(blockDir, "ro"))
		if !roOK {
			obsIncomplete = true
		}
		rotVal, _ := readUint64File(filepath.Join(blockDir, "queue", "rotational"))
		majorMinor := readTrimmedFile(filepath.Join(blockDir, "dev"))
		if majorMinor == "" {
			obsIncomplete = true
		}
		model := readTrimmedFile(filepath.Join(devDir, "model"))
		serial := readTrimmedFile(filepath.Join(devDir, "serial"))
		wwn := readTrimmedFile(filepath.Join(devDir, "wwid"))

		var udev map[string]string
		if majorMinor == "" {
			obsIncomplete = true
		} else {
			var udevErr error
			udev, udevErr = readUdevProperties(filepath.Join(hostRoot, "udev", "b"+majorMinor))
			if udevErr != nil {
				obsIncomplete = true
				udev = map[string]string{}
			}
		}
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

		partNames, partMajorMinors, partErr := scanPartitions(blockDir, name)
		if partErr != nil {
			obsIncomplete = true
		}
		backingOS := osParentMajorMinor[majorMinor]
		hasProtectedLabel := protectedDevs[name]
		mountpoint := pickMountpoint("", mountsByMajorMinor[majorMinor])
		mountpoint = pickMountpoint(mountpoint, mountsByDevPath["/dev/"+name])
		for i, pName := range partNames {
			pmm := partMajorMinors[i]
			if osParentMajorMinor[pmm] {
				backingOS = true
			}
			if protectedDevs[pName] {
				hasProtectedLabel = true
			}
			mountpoint = pickMountpoint(mountpoint, mountsByMajorMinor[pmm])
			mountpoint = pickMountpoint(mountpoint, mountsByDevPath["/dev/"+pName])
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
			ObservationIncomplete: obsIncomplete,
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

func pickMountpoint(cur, cand string) string {
	if cand == "" {
		return cur
	}
	if cur == "" {
		return cand
	}
	if !IsExactArkMountPath(cur) && IsExactArkMountPath(cand) {
		return cand
	}
	return cur
}

func scanPartitions(blockDir, devName string) ([]string, []string, error) {
	entries, err := os.ReadDir(blockDir)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	var majorMinors []string
	for _, e := range entries {
		pName := e.Name()
		if !strings.HasPrefix(pName, devName) || pName == devName {
			continue
		}
		if _, pErr := os.Stat(filepath.Join(blockDir, pName, "partition")); pErr != nil {
			if os.IsNotExist(pErr) {
				continue
			}
			return nil, nil, pErr
		}
		pmm := readTrimmedFile(filepath.Join(blockDir, pName, "dev"))
		if pmm == "" {
			return nil, nil, fmt.Errorf("missing partition dev major:minor for %s", pName)
		}
		names = append(names, pName)
		majorMinors = append(majorMinors, pmm)
	}
	return names, majorMinors, nil
}

func scanSymlinkDir(dir string) (map[string][]string, error) {
	out := make(map[string][]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	prefix := filepath.Base(dir)
	for _, e := range entries {
		target, rErr := os.Readlink(filepath.Join(dir, e.Name()))
		if rErr != nil {
			return nil, rErr
		}
		base := filepath.Base(target)
		if prefix == "by-id" {
			out[base] = append(out[base], "/dev/disk/by-id/"+e.Name())
		} else {
			out[base] = append(out[base], e.Name())
		}
	}
	return out, nil
}

func scanProtectedLabelDevs(devDiskRoot string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, sub := range []string{"by-partlabel", "by-label"} {
		dir := filepath.Join(devDiskRoot, sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !IsProtectedPartitionLabel(e.Name()) {
				continue
			}
			target, rErr := os.Readlink(filepath.Join(dir, e.Name()))
			if rErr != nil {
				return nil, rErr
			}
			out[filepath.Base(target)] = true
		}
	}
	return out, nil
}

func normalizeHostMountPoint(rawMP, hostRoot string) string {
	cleaned := path.Clean(strings.TrimSpace(rawMP))
	cleanHostRoot := path.Clean(filepath.ToSlash(strings.TrimSpace(hostRoot)))
	if cleanHostRoot != "" && cleanHostRoot != "/" && cleanHostRoot != "." {
		if cleaned == cleanHostRoot {
			return "/"
		}
		if strings.HasPrefix(cleaned, cleanHostRoot+"/") {
			return strings.TrimPrefix(cleaned, cleanHostRoot)
		}
	}
	if cleaned == "/host" {
		return "/"
	}
	if strings.HasPrefix(cleaned, "/host/") {
		return strings.TrimPrefix(cleaned, "/host")
	}
	return cleaned
}

func isOSBackingMountPoint(normMP string) bool {
	if normMP == "/" || normMP == "/var" || normMP == "/system/state" || normMP == "/boot" {
		return true
	}
	return strings.HasPrefix(normMP, "/system/state/") || strings.HasPrefix(normMP, "/boot/")
}

func parseMountinfo(mountPath, hostRoot string) (byMajorMinor map[string]string, byDevPath map[string]string, osBacking map[string]bool, err error) {
	byMajorMinor = make(map[string]string)
	byDevPath = make(map[string]string)
	osBacking = make(map[string]bool)

	f, err := os.Open(mountPath)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = f.Close() }()

	parsedCount := 0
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
		parsedCount++
		mm := lFields[2]
		normMP := normalizeHostMountPoint(lFields[4], hostRoot)
		source := rFields[1]

		if isOSBackingMountPoint(normMP) {
			osBacking[mm] = true
		}
		byMajorMinor[mm] = pickMountpoint(byMajorMinor[mm], normMP)
		if strings.HasPrefix(source, "/dev/") {
			byDevPath[source] = pickMountpoint(byDevPath[source], normMP)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, nil, err
	}
	if parsedCount == 0 {
		return nil, nil, nil, fmt.Errorf("mountinfo %s contained zero valid mount entries", mountPath)
	}
	return byMajorMinor, byDevPath, osBacking, nil
}

func readUdevProperties(udevPath string) (map[string]string, error) {
	out := make(map[string]string)
	f, err := os.Open(udevPath)
	if err != nil {
		return nil, err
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
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
