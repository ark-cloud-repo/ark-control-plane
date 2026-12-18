package images

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

const (
	GiB                   uint64 = 1 << 30
	DefaultMaxPvcGiB      uint64 = 1024
	DefaultMaxUploadBytes uint64 = 32 * GiB
	MaxChunkBytes         uint32 = 4 * 1024 * 1024
	HeaderProbeBytes      int    = 36 * 1024
	isoVolumeDescOffset   int    = 32769
)

func MinHeaderBytes(format arkv1.ImageFormat) int {
	switch format {
	case arkv1.ImageFormat_IMAGE_FORMAT_QCOW2:
		return 32
	case arkv1.ImageFormat_IMAGE_FORMAT_ISO:
		return isoVolumeDescOffset + 5
	case arkv1.ImageFormat_IMAGE_FORMAT_RAW, arkv1.ImageFormat_IMAGE_FORMAT_IMG:
		return 1
	default:
		return 1
	}
}

var (
	ErrDiskSizeOverflow       = errors.New("DISK_SIZE_OVERFLOW: virtual disk size exceeds maximum allowed GiB")
	ErrVirtualSizeExceedsDisk = errors.New("VIRTUAL_SIZE_EXCEEDS_DISK: image virtual disk size exceeds target PVC capacity")
	ErrInvalidImageHeader     = errors.New("INVALID_IMAGE_HEADER: image header magic bytes failed validation")
)

var qcow2Magic = []byte{'Q', 'F', 'I', 0xfb}

func ComputePvcGiBAndMaxVirtualBytes(expectedSizeBytes, requestedVirtualDiskGiB, maxPvcGiB uint64) (uint64, uint64, error) {
	if maxPvcGiB == 0 {
		maxPvcGiB = DefaultMaxPvcGiB
	}
	maxSafeGiB := math.MaxUint64 / GiB
	if requestedVirtualDiskGiB > maxPvcGiB || requestedVirtualDiskGiB > maxSafeGiB {
		return 0, 0, fmt.Errorf("%w: requested %d GiB exceeds cap %d GiB", ErrDiskSizeOverflow, requestedVirtualDiskGiB, minU64(maxPvcGiB, maxSafeGiB))
	}

	var overheadBytes uint64
	if expectedSizeBytes > 0 {
		if expectedSizeBytes > (math.MaxUint64-19)/23 {
			return 0, 0, fmt.Errorf("%w: expected_size_bytes %d overflows PVC size calculation", ErrDiskSizeOverflow, expectedSizeBytes)
		}
		overheadBytes = (expectedSizeBytes*23 + 19) / 20
	}

	var ceilGiB uint64
	if overheadBytes > 0 {
		if overheadBytes > math.MaxUint64-(GiB-1) {
			ceilGiB = overheadBytes/GiB + 1
		} else {
			ceilGiB = (overheadBytes + GiB - 1) / GiB
		}
	}

	pvcGiB := requestedVirtualDiskGiB
	if ceilGiB > pvcGiB {
		pvcGiB = ceilGiB
	}
	if pvcGiB < 1 {
		pvcGiB = 1
	}
	if pvcGiB > maxPvcGiB || pvcGiB > maxSafeGiB {
		return 0, 0, fmt.Errorf("%w: computed PVC size %d GiB exceeds cap %d GiB", ErrDiskSizeOverflow, pvcGiB, minU64(maxPvcGiB, maxSafeGiB))
	}
	return pvcGiB, pvcGiB * GiB, nil
}

func InspectImageHeader(format arkv1.ImageFormat, header []byte, maxVirtualBytes uint64) (uint64, error) {
	if len(header) == 0 {
		return 0, fmt.Errorf("%w: empty image stream", ErrInvalidImageHeader)
	}
	switch format {
	case arkv1.ImageFormat_IMAGE_FORMAT_QCOW2:
		if len(header) < 32 {
			return 0, fmt.Errorf("%w: truncated QCOW2 header (%d bytes)", ErrInvalidImageHeader, len(header))
		}
		if !bytes.Equal(header[0:4], qcow2Magic) {
			return 0, fmt.Errorf("%w: expected QCOW2 magic QFI\\xfb", ErrInvalidImageHeader)
		}
		virtualSizeBytes := binary.BigEndian.Uint64(header[24:32])
		if virtualSizeBytes == 0 {
			return 0, fmt.Errorf("%w: QCOW2 virtual size cannot be zero", ErrInvalidImageHeader)
		}
		if maxVirtualBytes > 0 && virtualSizeBytes > maxVirtualBytes {
			return 0, fmt.Errorf("%w: QCOW2 virtual size %d bytes exceeds target capacity %d bytes", ErrVirtualSizeExceedsDisk, virtualSizeBytes, maxVirtualBytes)
		}
		if virtualSizeBytes > math.MaxUint64-(GiB-1) {
			return virtualSizeBytes/GiB + 1, nil
		}
		virtualGiB := (virtualSizeBytes + GiB - 1) / GiB
		if virtualGiB == 0 {
			virtualGiB = 1
		}
		return virtualGiB, nil

	case arkv1.ImageFormat_IMAGE_FORMAT_ISO:
		if len(header) < isoVolumeDescOffset+5 {
			return 0, fmt.Errorf("%w: truncated ISO9660 stream (%d bytes)", ErrInvalidImageHeader, len(header))
		}
		if !bytes.Equal(header[isoVolumeDescOffset:isoVolumeDescOffset+5], []byte("CD001")) {
			return 0, fmt.Errorf("%w: expected ISO9660 primary volume descriptor CD001", ErrInvalidImageHeader)
		}
		return 1, nil

	case arkv1.ImageFormat_IMAGE_FORMAT_RAW, arkv1.ImageFormat_IMAGE_FORMAT_IMG:
		return 1, nil

	default:
		return 0, fmt.Errorf("%w: unsupported image format %s", ErrInvalidImageHeader, format.String())
	}
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
