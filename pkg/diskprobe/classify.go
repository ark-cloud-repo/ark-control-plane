package diskprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MinHCIDiskBytes uint64 = 1 << 30

var (
	ErrDiskStableIDUnavailable = errors.New("DISK_STABLE_ID_UNAVAILABLE")
	ErrDiskByPathForbidden     = errors.New("DISK_BY_PATH_FORBIDDEN")

	rePriority1WWN   = regexp.MustCompile(`^wwn-0x[0-9a-f]{8,}$`)
	rePriority1EUI   = regexp.MustCompile(`^nvme-eui\.[0-9a-f]{16,}$`)
	rePriority1UUID  = regexp.MustCompile(`^nvme-uuid\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	rePriority2ByID  = regexp.MustCompile(`^(nvme|scsi|ata|virtio|usb|mmc)-[A-Za-z0-9.+:_-]+_[A-Za-z0-9.+:-]+$`)
	reWWNWithPrefix  = regexp.MustCompile(`^(?i)(?:0x|naa\.|eui\.|t10\.|uuid\.)?([0-9a-fA-F-]{8,})$`)
	reAllZeroOrFX    = regexp.MustCompile(`^[0fx]+$`)
	reHexNonZero     = regexp.MustCompile(`[1-9a-fA-F]`)
	reAllZeroUUID    = regexp.MustCompile(`^nvme-uuid\.0+(-0+)*$`)
	reAllZeroWWN     = regexp.MustCompile(`^wwn-0x0+$`)
	reAllZeroEUI     = regexp.MustCompile(`^nvme-eui\.0+$`)
	reArkMountPath   = regexp.MustCompile(`^/var/mnt/ark-[0-9a-f]{8}$`)
	placeholderToken = map[string]bool{
		"unknown":     true,
		"none":        true,
		"null":        true,
		"n/a":         true,
		"na":          true,
		"default":     true,
		"generic":     true,
		"unassigned":  true,
		"invalid":     true,
		"placeholder": true,
	}
	osProtectedLabels = map[string]bool{
		"EFI":       true,
		"BIOS":      true,
		"BOOT":      true,
		"META":      true,
		"STATE":     true,
		"EPHEMERAL": true,
		"CIDATA":    true,
	}
)

type RawDisk struct {
	NodeName              string
	DevPath               string
	ByIDLinks             []string
	WWN                   string
	Serial                string
	Model                 string
	SizeBytes             uint64
	Rotational            bool
	Transport             arkv1.DiskTransport
	PartitionCount        uint32
	Filesystem            string
	Mountpoint            string
	BusPath               string
	ReadOnly              bool
	BackingOS             bool
	HasProtectedPartLabel bool
	HasHolders            bool
	ObservationIncomplete bool
	ObservedAt            time.Time
	ReportGeneration      uint64
}

func IsExactArkMountPath(mp string) bool {
	trimmed := strings.TrimSpace(mp)
	if trimmed == "" || path.Clean(trimmed) != trimmed {
		return false
	}
	return reArkMountPath.MatchString(trimmed)
}

func IsPlaceholderValue(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return true
	}
	lower := strings.ToLower(trimmed)
	if placeholderToken[lower] {
		return true
	}
	stripped := strings.NewReplacer("-", "", ".", "", ":", "", "_", "").Replace(lower)
	return reAllZeroOrFX.MatchString(stripped)
}

func IsValidHardwareWWN(wwn string) bool {
	trimmed := strings.TrimSpace(wwn)
	if trimmed == "" || IsPlaceholderValue(trimmed) {
		return false
	}
	m := reWWNWithPrefix.FindStringSubmatch(trimmed)
	if len(m) != 2 {
		return false
	}
	body := m[1]
	if IsPlaceholderValue(body) {
		return false
	}
	return reHexNonZero.MatchString(body)
}

func IsValidHardwareSerial(serial string) bool {
	trimmed := strings.TrimSpace(serial)
	if len(trimmed) < 3 {
		return false
	}
	if strings.ContainsAny(trimmed, " \t\r\n/") || strings.Contains(trimmed, "..") {
		return false
	}
	return !IsPlaceholderValue(trimmed)
}

func isPriority1Suffix(suffix string) bool {
	lower := strings.ToLower(suffix)
	switch {
	case rePriority1WWN.MatchString(lower):
		return !reAllZeroWWN.MatchString(lower)
	case rePriority1EUI.MatchString(lower):
		return !reAllZeroEUI.MatchString(lower)
	case rePriority1UUID.MatchString(lower):
		return !reAllZeroUUID.MatchString(lower)
	default:
		return false
	}
}

func isPriority2Suffix(suffix string) bool {
	if !rePriority2ByID.MatchString(suffix) {
		return false
	}
	sep := strings.LastIndex(suffix, "_")
	if sep < 0 {
		return false
	}
	serialSuffix := suffix[sep+1:]
	return len(serialSuffix) >= 3 && !IsPlaceholderValue(serialSuffix)
}

func ValidateHardwareStableID(stableID string) error {
	trimmed := strings.TrimSpace(stableID)
	if trimmed == "" {
		return fmt.Errorf("%w: disk lacks a verified hardware WWN, EUI-64, NGUID, or unique serial", ErrDiskStableIDUnavailable)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") ||
		strings.Contains(trimmed, "by-path") ||
		strings.Contains(trimmed, "bus_path") ||
		strings.Contains(trimmed, "..") {
		return fmt.Errorf("%w: bus_path and /dev/disk/by-path selectors are forbidden (%q)", ErrDiskByPathForbidden, trimmed)
	}
	if !strings.HasPrefix(trimmed, "/dev/disk/by-id/") {
		return fmt.Errorf("%w: stable_id must live under /dev/disk/by-id/ (%q)", ErrDiskByPathForbidden, trimmed)
	}
	suffix := strings.TrimPrefix(trimmed, "/dev/disk/by-id/")
	if suffix == "" || strings.Contains(suffix, "/") || strings.Contains(suffix, "-part") {
		return fmt.Errorf("%w: invalid hardware stable_id %q", ErrDiskByPathForbidden, trimmed)
	}
	if isPriority1Suffix(suffix) || isPriority2Suffix(suffix) {
		return nil
	}
	return fmt.Errorf("%w: unverified non-hardware stable_id %q", ErrDiskStableIDUnavailable, trimmed)
}

func IsPriority1StableID(stableID string) bool {
	if ValidateHardwareStableID(stableID) != nil {
		return false
	}
	suffix := strings.TrimPrefix(strings.TrimSpace(stableID), "/dev/disk/by-id/")
	return isPriority1Suffix(suffix)
}

func DeterministicMountPath(stableID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(stableID)))
	return "/var/mnt/ark-" + hex.EncodeToString(sum[:])[:8]
}

func selectCandidateStableID(raw RawDisk) string {
	sorted := make([]string, 0, len(raw.ByIDLinks))
	for _, link := range raw.ByIDLinks {
		clean := strings.TrimSpace(link)
		if clean == "" {
			continue
		}
		if !strings.HasPrefix(clean, "/dev/disk/by-id/") {
			clean = "/dev/disk/by-id/" + filepath.Base(clean)
		}
		if ValidateHardwareStableID(clean) == nil {
			sorted = append(sorted, clean)
		}
	}
	sort.Strings(sorted)
	for _, cand := range sorted {
		if IsPriority1StableID(cand) {
			return cand
		}
	}
	serialLower := strings.ToLower(strings.TrimSpace(raw.Serial))
	if !IsValidHardwareSerial(raw.Serial) {
		return ""
	}
	for _, cand := range sorted {
		suffix := strings.TrimPrefix(cand, "/dev/disk/by-id/")
		if isPriority2Suffix(suffix) && strings.HasSuffix(strings.ToLower(suffix), "_"+serialLower) {
			return cand
		}
	}
	return ""
}

func NormalizeAndClassifyDisks(rawDisks []RawDisk) []*arkv1.NodeDisk {
	candidates := make([]string, len(rawDisks))
	wwnCounts := make(map[string]int, len(rawDisks))
	serialCounts := make(map[string]int, len(rawDisks))
	stableCounts := make(map[string]int, len(rawDisks))

	for i, d := range rawDisks {
		candidates[i] = selectCandidateStableID(d)
		if w := strings.ToLower(strings.TrimSpace(d.WWN)); w != "" {
			wwnCounts[w]++
		}
		if s := strings.ToLower(strings.TrimSpace(d.Serial)); s != "" {
			serialCounts[s]++
		}
		if candidates[i] != "" {
			stableCounts[candidates[i]]++
		}
	}

	out := make([]*arkv1.NodeDisk, 0, len(rawDisks))
	for i, d := range rawDisks {
		sid := candidates[i]
		if d.ObservationIncomplete {
			sid = ""
		}
		if sid != "" {
			if stableCounts[sid] != 1 {
				sid = ""
			}
		}
		if sid != "" {
			w := strings.TrimSpace(d.WWN)
			if w != "" && (!IsValidHardwareWWN(w) || wwnCounts[strings.ToLower(w)] != 1) {
				sid = ""
			}
		}
		if sid != "" && !IsPriority1StableID(sid) {
			s := strings.TrimSpace(d.Serial)
			suffix := strings.TrimPrefix(sid, "/dev/disk/by-id/")
			if !IsValidHardwareSerial(s) ||
				serialCounts[strings.ToLower(s)] != 1 ||
				!strings.HasSuffix(strings.ToLower(suffix), "_"+strings.ToLower(s)) {
				sid = ""
			}
		}
		if sid != "" && !IsValidHardwareWWN(d.WWN) {
			s := strings.TrimSpace(d.Serial)
			if s != "" && serialCounts[strings.ToLower(s)] != 1 {
				sid = ""
			}
		}

		class := classifyDisk(d, len(rawDisks))
		var obsTS *timestamppb.Timestamp
		if !d.ObservedAt.IsZero() {
			obsTS = timestamppb.New(d.ObservedAt.UTC())
		}
		out = append(out, &arkv1.NodeDisk{
			NodeName:         d.NodeName,
			DevPath:          d.DevPath,
			StableId:         sid,
			Wwn:              strings.TrimSpace(d.WWN),
			Serial:           strings.TrimSpace(d.Serial),
			Model:            strings.TrimSpace(d.Model),
			SizeBytes:        d.SizeBytes,
			Rotational:       d.Rotational,
			Transport:        d.Transport,
			PartitionCount:   d.PartitionCount,
			Filesystem:       strings.TrimSpace(d.Filesystem),
			Mountpoint:       strings.TrimSpace(d.Mountpoint),
			Classification:   class,
			ClaimPhase:       arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_UNCLAIMED,
			BusPath:          strings.TrimSpace(d.BusPath),
			ObservedAt:       obsTS,
			ReportGeneration: d.ReportGeneration,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DevPath < out[j].DevPath
	})
	return out
}

func classifyDisk(d RawDisk, totalDisks int) arkv1.DiskClassification {
	if d.BackingOS || d.HasProtectedPartLabel || d.ReadOnly || d.SizeBytes < MinHCIDiskBytes || totalDisks <= 1 {
		return arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED
	}
	if d.ObservationIncomplete {
		return arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE
	}
	mp := strings.TrimSpace(d.Mountpoint)
	if IsExactArkMountPath(mp) && !d.HasHolders {
		return arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK
	}
	if d.HasHolders || d.PartitionCount > 0 || strings.TrimSpace(d.Filesystem) != "" || mp != "" {
		return arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE
	}
	return arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW
}

func IsProtectedPartitionLabel(label string) bool {
	return osProtectedLabels[strings.ToUpper(strings.TrimSpace(label))]
}
