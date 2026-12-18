package validator

import (
	"context"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestPhase6ImagePreflightValidation(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "ovn-cluster",
		TenantId:  "system",
		Name:      "ovn-cluster",
		CidrBlock: "10.20.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-app",
		CidrBlock: "10.20.1.0/24",
		Synced:    true,
	})
	store.UpsertStoragePool(&arkv1.StoragePool{
		Name:        "ceph-nvme-block",
		CsiDriver:   "rook-ceph.rbd.csi.ceph.com",
		DefaultPool: true,
	})

	catalog := map[string]*arkv1.CatalogImage{
		"img-ready": {
			Id:             "img-ready",
			Name:           "ubuntu-2404",
			Format:         arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			SourceType:     arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:    "ceph-nvme-block",
			MinDiskGib:     10,
			VirtualDiskGib: 20,
			Status:         arkv1.ImageStatus_IMAGE_STATUS_READY,
		},
		"img-uploading": {
			Id:         "img-uploading",
			Name:       "debian-12",
			Format:     arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			SourceType: arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			MinDiskGib: 8,
			Status:     arkv1.ImageStatus_IMAGE_STATUS_UPLOADING,
		},
	}

	val := NewValidator(store, StandaloneDryRunner{})
	val.SetImageLookup(func(id string) (*arkv1.CatalogImage, bool) {
		img, ok := catalog[id]
		return img, ok
	})

	makeOp := func(id string, spec map[string]any) *arkv1.TransactionOperation {
		st, _ := structpb.NewStruct(spec)
		return &arkv1.TransactionOperation{
			OperationId: id,
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-" + id,
			Spec:        st,
		}
	}

	for _, tc := range []struct {
		name     string
		spec     map[string]any
		wantCode string
	}{
		{
			name: "plaintext password in spec",
			spec: map[string]any{
				"vcpu":       2,
				"memory_mib": 2048,
				"image_ref":  "docker.io/library/ubuntu:24.04",
				"password":   "plain-leak",
				"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.20"}},
			},
			wantCode: "PLAINTEXT_SECRET_FORBIDDEN",
		},
		{
			name: "raw HTTP url in image_ref",
			spec: map[string]any{
				"vcpu":       2,
				"memory_mib": 2048,
				"image_ref":  "https://cloud-images.example.com/ubuntu.qcow2",
				"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.21"}},
			},
			wantCode: "URL_IMAGE_MUST_IMPORT_FIRST",
		},
		{
			name: "image still uploading",
			spec: map[string]any{
				"vcpu":              2,
				"memory_mib":        2048,
				"image_id":          "img-uploading",
				"boot_disk_gib":     20,
				"boot_storage_pool": "ceph-nvme-block",
				"nics":              []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.22"}},
			},
			wantCode: "IMAGE_NOT_READY",
		},
		{
			name: "boot disk smaller than virtual size",
			spec: map[string]any{
				"vcpu":              2,
				"memory_mib":        2048,
				"image_id":          "img-ready",
				"boot_disk_gib":     15,
				"boot_storage_pool": "ceph-nvme-block",
				"nics":              []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.23"}},
			},
			wantCode: "BOOT_DISK_TOO_SMALL",
		},
		{
			name: "missing boot storage pool",
			spec: map[string]any{
				"vcpu":              2,
				"memory_mib":        2048,
				"image_id":          "img-ready",
				"boot_disk_gib":     30,
				"boot_storage_pool": "missing-pool",
				"nics":              []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.24"}},
			},
			wantCode: "STORAGE_POOL_NOT_FOUND",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			valid, _, results := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{makeOp("t1", tc.spec)})
			if valid {
				t.Fatalf("expected validation failure %s, got valid", tc.wantCode)
			}
			if len(results) == 0 || results[0].ErrorCode != tc.wantCode {
				t.Fatalf("expected error code %s, got %+v", tc.wantCode, results)
			}
		})
	}

	okSpec := map[string]any{
		"vcpu":               2,
		"memory_mib":         2048,
		"image_id":           "img-ready",
		"image_format":       "IMAGE_FORMAT_QCOW2",
		"image_source_type":  "IMAGE_SOURCE_TYPE_UPLOAD",
		"image_min_disk_gib": 20,
		"boot_disk_gib":      25,
		"boot_storage_pool":  "ceph-nvme-block",
		"nics":               []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.25"}},
	}
	valid, _, results := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{makeOp("ok", okSpec)})
	if !valid {
		t.Fatalf("expected valid catalog VM op, got results=%+v", results)
	}
}
