package migration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrMigratorConflict = errors.New("WARM_MIGRATOR_CONFLICT")
	ErrMigratorNotFound = errors.New("WARM_MIGRATOR_NOT_FOUND")
	ErrMigratorBadReq   = errors.New("WARM_MIGRATOR_BAD_REQUEST")
)

type WireDiscoverRequest struct {
	Provider             string `json:"provider,omitempty"`
	EndpointURL          string `json:"endpoint_url"`
	NodeName             string `json:"node_name,omitempty"`
	TokenID              string `json:"token_id,omitempty"`
	TokenSecret          string `json:"token_secret,omitempty"`
	CAPEM                string `json:"ca_pem,omitempty"`
	TLSFingerprintSHA256 string `json:"tls_fingerprint_sha256,omitempty"`
	AllowPrivateLAN      bool   `json:"allow_private_lan"`
}

type WireDiscoveredDisk struct {
	DiskID    string `json:"disk_id"`
	Storage   string `json:"storage"`
	VolumeID  string `json:"volume_id"`
	SizeBytes uint64 `json:"size_bytes"`
	Format    string `json:"format"`
	Bootable  bool   `json:"bootable"`
}

type WireDiscoveredNic struct {
	InterfaceName string   `json:"interface_name"`
	Model         string   `json:"model"`
	MACAddress    string   `json:"mac_address"`
	SourceNetwork string   `json:"source_network"`
	VlanID        uint32   `json:"vlan_id"`
	DetectedIPs   []string `json:"detected_ips"`
}

type WireDiscoveredVm struct {
	SourceVMID string               `json:"source_vm_id"`
	Name       string               `json:"name"`
	NodeName   string               `json:"node_name"`
	PowerState string               `json:"power_state"`
	VCPU       uint32               `json:"vcpu"`
	MemoryMiB  uint64               `json:"memory_mib"`
	GuestOS    string               `json:"guest_os"`
	Firmware   string               `json:"firmware"`
	Disks      []WireDiscoveredDisk `json:"disks"`
	NICs       []WireDiscoveredNic  `json:"nics"`
}

type WireDiscoverResponse struct {
	VMs []WireDiscoveredVm `json:"vms"`
}

type WireDiskSpec struct {
	DiskID            string  `json:"disk_id"`
	SourceURI         string  `json:"source_uri"`
	TargetURI         string  `json:"target_uri"`
	SizeBytes         uint64  `json:"size_bytes"`
	ExpectedSHA256    *string `json:"expected_sha256,omitempty"`
	TransferredBytes  uint64  `json:"transferred_bytes"`
	Extents           []any   `json:"extents"`
	ScannedBytes      uint64  `json:"scanned_bytes"`
	ZeroChunksSkipped uint64  `json:"zero_chunks_skipped"`
	SHA256Checksum    *string `json:"sha256_checksum,omitempty"`
	TargetDataVolume  *string `json:"target_datavolume,omitempty"`
}

type WireCreateMigrationRequest struct {
	ID                string         `json:"id,omitempty"`
	Name              string         `json:"name"`
	TenantID          string         `json:"tenant_id"`
	Provider          string         `json:"provider"`
	Disks             []WireDiskSpec `json:"disks"`
	NBDPullURIs       []string       `json:"nbd_pull_uris"`
	AllowPrivateLAN   bool           `json:"allow_private_lan"`
	SourceEndpoint    string         `json:"source_endpoint,omitempty"`
	SourceNode        string         `json:"source_node,omitempty"`
	SourceVMID        string         `json:"source_vm_id,omitempty"`
	VCPU              uint32         `json:"vcpu"`
	MemoryMiB         uint64         `json:"memory_mib"`
	TargetStoragePool string         `json:"target_storage_pool,omitempty"`
}

type WireCutoverRequest struct {
	EndpointURL             string   `json:"endpoint_url,omitempty"`
	NodeName                string   `json:"node_name,omitempty"`
	VMID                    uint32   `json:"vm_id,omitempty"`
	TokenID                 string   `json:"token_id,omitempty"`
	TokenSecret             string   `json:"token_secret,omitempty"`
	CAPEM                   string   `json:"ca_pem,omitempty"`
	TLSFingerprintSHA256    string   `json:"tls_fingerprint_sha256,omitempty"`
	AllowPrivateLAN         bool     `json:"allow_private_lan"`
	SkipVirtIOInject        bool     `json:"skip_virtio_inject"`
	GuestOS                 string   `json:"guest_os,omitempty"`
	CDIUploadURL            string   `json:"cdi_upload_url,omitempty"`
	CDIUploadToken          string   `json:"cdi_upload_token,omitempty"`
	CDICAPEM                string   `json:"cdi_ca_pem,omitempty"`
	CDITLSFingerprintSHA256 string   `json:"cdi_tls_fingerprint_sha256,omitempty"`
	NBDPullURIs             []string `json:"nbd_pull_uris,omitempty"`
	ShutdownTimeoutSecs     uint64   `json:"shutdown_timeout_secs,omitempty"`
}

type WireMarkBootedRequest struct {
	TargetWorkloadID  string `json:"target_workload_id,omitempty"`
	CutoverRevisionID string `json:"cutover_revision_id,omitempty"`
	Success           bool   `json:"success"`
	ErrorMessage      string `json:"error_message,omitempty"`
}

type WireRollbackRequest struct {
	EndpointURL          string `json:"endpoint_url,omitempty"`
	NodeName             string `json:"node_name,omitempty"`
	VMID                 uint32 `json:"vm_id,omitempty"`
	TokenID              string `json:"token_id,omitempty"`
	TokenSecret          string `json:"token_secret,omitempty"`
	CAPEM                string `json:"ca_pem,omitempty"`
	TLSFingerprintSHA256 string `json:"tls_fingerprint_sha256,omitempty"`
	AllowPrivateLAN      bool   `json:"allow_private_lan"`
}

type WireMigrationJob struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	TenantID          string         `json:"tenant_id"`
	Provider          string         `json:"provider"`
	State             string         `json:"state"`
	StateHistory      []string       `json:"state_history"`
	SourceVMUntouched bool           `json:"source_vm_untouched"`
	Disks             []WireDiskSpec `json:"disks"`
	CheckpointVersion uint64         `json:"checkpoint_version"`
	ErrorMessage      *string        `json:"error_message,omitempty"`
	CreatedAtEpochS   uint64         `json:"created_at_epoch_s"`
	UpdatedAtEpochS   uint64         `json:"updated_at_epoch_s"`
	SourceEndpoint    *string        `json:"source_endpoint,omitempty"`
	SourceNode        *string        `json:"source_node,omitempty"`
	SourceVMID        *string        `json:"source_vm_id,omitempty"`
	ReadyForCutover   bool           `json:"ready_for_cutover"`
	VCPU              uint32         `json:"vcpu"`
	MemoryMiB         uint64         `json:"memory_mib"`
	TargetStoragePool *string        `json:"target_storage_pool,omitempty"`
	TargetWorkloadID  *string        `json:"target_workload_id,omitempty"`
	CutoverRevisionID *string        `json:"cutover_revision_id,omitempty"`
	DeltaPasses       uint64         `json:"delta_passes"`
}

type Client struct {
	httpClient *http.Client
}

func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 5 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Client) Discover(ctx context.Context, baseURL, token string, req WireDiscoverRequest) (*WireDiscoverResponse, error) {
	var resp WireDiscoverResponse
	if err := c.doJSON(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/discover", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) CreateMigration(ctx context.Context, baseURL, token string, req WireCreateMigrationRequest) (*WireMigrationJob, error) {
	if req.Disks == nil {
		req.Disks = []WireDiskSpec{}
	} else {
		disks := make([]WireDiskSpec, len(req.Disks))
		copy(disks, req.Disks)
		for i := range disks {
			if disks[i].Extents == nil {
				disks[i].Extents = []any{}
			}
		}
		req.Disks = disks
	}
	if req.NBDPullURIs == nil {
		req.NBDPullURIs = []string{}
	}
	var resp WireMigrationJob
	if err := c.doJSON(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/migrations", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) GetMigration(ctx context.Context, baseURL, token, id string) (*WireMigrationJob, error) {
	var resp WireMigrationJob
	if err := c.doJSON(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/migrations/"+id, token, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Cutover(ctx context.Context, baseURL, token, id string, req WireCutoverRequest) (*WireMigrationJob, error) {
	var resp WireMigrationJob
	if err := c.doJSON(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/migrations/"+id+"/cutover", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) MarkBooted(ctx context.Context, baseURL, token, id string, req WireMarkBootedRequest) (*WireMigrationJob, error) {
	var resp WireMigrationJob
	if err := c.doJSON(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/migrations/"+id+"/mark-booted", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Rollback(ctx context.Context, baseURL, token, id string, req WireRollbackRequest) (*WireMigrationJob, error) {
	var resp WireMigrationJob
	if err := c.doJSON(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/migrations/"+id+"/rollback", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) doJSON(ctx context.Context, method, targetURL, token string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("warm-migrator request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rawResp, &errBody)
		msg := strings.TrimSpace(errBody.Error)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		switch resp.StatusCode {
		case http.StatusNotFound:
			return fmt.Errorf("%w: %s", ErrMigratorNotFound, msg)
		case http.StatusConflict:
			return fmt.Errorf("%w: %s", ErrMigratorConflict, msg)
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %s", ErrMigratorBadReq, msg)
		default:
			return fmt.Errorf("warm-migrator error (%d): %s", resp.StatusCode, msg)
		}
	}
	if dst != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, dst); err != nil {
			return fmt.Errorf("decode warm-migrator response: %w", err)
		}
	}
	return nil
}
