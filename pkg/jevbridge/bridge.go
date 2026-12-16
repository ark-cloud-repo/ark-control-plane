package jevbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	ErrEmptyPrompt       = errors.New("intent prompt is required")
	ErrBlockedResource   = errors.New("resource kind is blocked from AI intent compilation")
	ErrTooManyOperations = errors.New("intent exceeds max 16 operations")
	ErrInvalidIntent     = errors.New("invalid intent reference or update target")
	errMCPFallback       = errors.New("ai-jev-mcp unavailable")
	reDNS1123            = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reNamed              = regexp.MustCompile(`(?i)\b(?:named|called|name)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reTarget             = regexp.MustCompile(`(?i)\b(?:vm|virtual\s*machine|pod|vpc|subnet|volume|disk|floating\s*ip|fip)\s+([a-z0-9][a-z0-9-]{0,62})`)
	reKorTarget          = regexp.MustCompile(`([a-z0-9][a-z0-9-]{1,62})`)
	reCIDR               = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b`)
	reIP                 = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reVCPU               = regexp.MustCompile(`(?i)\b(\d+)\s*(?:vcpu|cpu|cores?)\b`)
	reMemGiB             = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib|g)\s*(?:ram|mem|memory)?\b`)
	reSizeGiB            = regexp.MustCompile(`(?i)\b(\d+)\s*(?:gb|gib)\b`)
	reVLAN               = regexp.MustCompile(`(?i)\bvlan\s*(\d{1,4})\b`)
	reSplitConj          = regexp.MustCompile(`(?i)\s*(?:;|&&|\bthen\b|\band\b|,|\s+그리고\s+|\s+하고\s+)\s*`)
	reSubnetRefEN        = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within|using)\s+(?:the\s+)?subnet\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reSubnetRefKO        = regexp.MustCompile(`(?i)서브넷\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*서브넷\s*(?:에|에서|으로|로)`)
	reVPCRefEN           = regexp.MustCompile(`(?i)\b(?:in|on|under|into|to|within)\s+(?:the\s+)?vpc\s+([a-z0-9][a-z0-9-]{0,62})\b`)
	reVPCRefKO           = regexp.MustCompile(`(?i)vpc\s+([a-z0-9][a-z0-9-]{0,62})\s*(?:에|에서|으로|로)|([a-z0-9][a-z0-9-]{0,62})\s*vpc\s*(?:에|에서|으로|로)`)
	reSubnetKV           = regexp.MustCompile(`(?i)\b(?:subnet|vpc)\s*=\s*([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestEN             = regexp.MustCompile(`(?i)\b(?:from|to|into|onto|in|on|under|within|using|toward|towards)\s+(?:the\s+)?(?:(?:subnet|vpc)\s+)?([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)\b`)
	reDestKO             = regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로|에|에서)(?:\s|$|[.,;])`)
	reNICName            = regexp.MustCompile(`(?i)\b(eth\d+|net\d+|ens\d+)\b`)
	reNICKeyword         = regexp.MustCompile(`(?i)\b(?:nic|interface)\s+([a-z0-9][a-z0-9._-]*)\b`)
)

const (
	maxIntentOps   = 16
	defaultTimeout = 10 * time.Second
)

type VPCContext struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CIDRBlock string `json:"cidr_block"`
}

type SubnetContext struct {
	ID         string `json:"id"`
	VPCID      string `json:"vpc_id"`
	Name       string `json:"name"`
	CIDRBlock  string `json:"cidr_block"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	VLANID     uint32 `json:"vlan_id,omitempty"`
	NextFreeIP string `json:"next_free_ip,omitempty"`
}

type NICContext struct {
	NICName    string `json:"nic_name"`
	SubnetID   string `json:"subnet_id"`
	IPAddress  string `json:"ip_address,omitempty"`
	MACAddress string `json:"mac_address,omitempty"`
	VLANID     uint32 `json:"vlan_id,omitempty"`
	FloatingIP string `json:"floating_ip,omitempty"`
}

type VolumeContext struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PoolName   string `json:"pool_name,omitempty"`
	SizeGiB    int    `json:"size_gib,omitempty"`
	MountPath  string `json:"mount_path,omitempty"`
	Bootable   bool   `json:"bootable,omitempty"`
	AccessMode string `json:"access_mode,omitempty"`
}

type WorkloadContext struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	VCPU       int             `json:"vcpu,omitempty"`
	MemoryMiB  int             `json:"memory_mib,omitempty"`
	ImageRef   string          `json:"image_ref,omitempty"`
	GPUProfile string          `json:"gpu_profile,omitempty"`
	NodeName   string          `json:"node_name,omitempty"`
	SubnetID   string          `json:"subnet_id,omitempty"`
	IPAddress  string          `json:"ip_address,omitempty"`
	NICs       []NICContext    `json:"nics,omitempty"`
	Volumes    []VolumeContext `json:"volumes,omitempty"`
	RevisionID string          `json:"revision_id,omitempty"`
	Status     string          `json:"status,omitempty"`
}

type StoragePoolContext struct {
	Name      string `json:"name"`
	CSIDriver string `json:"csi_driver,omitempty"`
}

type TenantContext struct {
	TenantID     string               `json:"tenant_id"`
	VPCs         []VPCContext         `json:"vpcs,omitempty"`
	Subnets      []SubnetContext      `json:"subnets,omitempty"`
	Workloads    []WorkloadContext    `json:"workloads,omitempty"`
	Volumes      []VolumeContext      `json:"volumes,omitempty"`
	StoragePools []StoragePoolContext `json:"storage_pools,omitempty"`
	AllocatedIPs []string             `json:"allocated_ips,omitempty"`
}

type CompileResult struct {
	Mode           arkv1.TransactionMode
	Comment        string
	Operations     []*arkv1.TransactionOperation
	GhostPreview   *arkv1.GhostBlueprintPreview
	EngineSource   arkv1.DecisionEngineSource
	ModelID        string
	FallbackReason string
}

type Client struct {
	endpoint   string
	authToken  string
	httpClient *http.Client
}

type mcpRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type mcpToolCallParams struct {
	Name      string `json:"name"`
	Arguments any    `json:"arguments"`
}

type mcpCompileArgs struct {
	Prompt        string         `json:"prompt"`
	TenantID      string         `json:"tenant_id"`
	TenantContext *TenantContext `json:"tenant_context,omitempty"`
}

type mcpRPCResponse struct {
	Result *mcpToolResult `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type mcpToolResult struct {
	IsError           bool            `json:"isError"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	Content           []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

type mcpTxPayload struct {
	Mode           string         `json:"mode"`
	Comment        string         `json:"comment"`
	AutoCommit     bool           `json:"auto_commit"`
	Operations     []mcpOpPayload `json:"operations"`
	GhostState     mcpGhostState  `json:"ghost_state"`
	EngineSource   string         `json:"engine_source"`
	ModelID        string         `json:"model_id"`
	FallbackReason string         `json:"fallback_reason"`
}

type mcpOpPayload struct {
	OperationID                string         `json:"operation_id"`
	Action                     string         `json:"action"`
	Kind                       string         `json:"kind"`
	TenantID                   string         `json:"tenant_id"`
	TargetName                 string         `json:"target_name"`
	Spec                       map[string]any `json:"spec"`
	ExpectedResourceRevisionID string         `json:"expected_resource_revision_id,omitempty"`
	PartialNicRewire           bool           `json:"partial_nic_rewire,omitempty"`
	PatchUpdate                bool           `json:"patch_update,omitempty"`
}

type mcpGhostState struct {
	DecisionSummary string   `json:"decision_summary"`
	ReasoningTags   []string `json:"reasoning_tags"`
	ResourceDiffs   []struct {
		OperationID string `json:"operation_id"`
		Action      string `json:"action"`
		Kind        string `json:"kind"`
		TargetName  string `json:"target_name"`
		PreviewNote string `json:"preview_note"`
	} `json:"resource_diffs"`
}

type batchRefs struct {
	vpcs        []VPCContext
	subnets     []SubnetContext
	lastVPC     string
	lastSubnet  string
	lastSubCIDR string
}

func NewClient(endpoint string) *Client {
	return NewClientWithToken(endpoint, "")
}

func NewClientWithToken(endpoint, token string) *Client {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed != "" && !strings.HasSuffix(trimmed, "/mcp") {
		trimmed = strings.TrimRight(trimmed, "/") + "/mcp"
	}
	return &Client{
		endpoint:  trimmed,
		authToken: strings.TrimSpace(token),
		httpClient: &http.Client{
			Timeout: defaultTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func validateMCPEndpoint(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid ai-jev-mcp endpoint: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid ai-jev-mcp endpoint scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return errors.New("invalid ai-jev-mcp endpoint: missing host")
	}
	if port := parsed.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid ai-jev-mcp endpoint port %q", port)
		}
	}
	return nil
}

func isMCPTransportOutage(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func decodeStrictSingleJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("unexpected trailing data: %w", err)
	}
	return nil
}

func BuildTenantContext(store *cache.Store, tenant string) *TenantContext {
	normTenant := adapters.NormalizeTenant(tenant)
	tctx := &TenantContext{TenantID: normTenant}
	if store == nil {
		return tctx
	}

	usedIPs := make(map[string]bool)
	ipOwners := store.ListIPs()
	allocated := make([]string, 0, len(ipOwners))
	for ip := range ipOwners {
		usedIPs[ip] = true
		allocated = append(allocated, ip)
	}
	sort.Strings(allocated)
	tctx.AllocatedIPs = allocated

	for _, v := range store.ListVpcs(normTenant) {
		tctx.VPCs = append(tctx.VPCs, VPCContext{
			ID:        v.Id,
			Name:      v.Name,
			CIDRBlock: v.CidrBlock,
		})
	}
	for _, s := range store.ListSubnets(normTenant, "") {
		if s.GatewayIp != "" {
			usedIPs[s.GatewayIp] = true
		}
		tctx.Subnets = append(tctx.Subnets, SubnetContext{
			ID:         s.Id,
			VPCID:      s.VpcId,
			Name:       s.Name,
			CIDRBlock:  s.CidrBlock,
			GatewayIP:  s.GatewayIp,
			VLANID:     s.VlanId,
			NextFreeIP: allocateFreeIP(s.CidrBlock, usedIPs),
		})
	}
	for _, w := range store.ListWorkloads(normTenant, arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
		wCtx := WorkloadContext{
			ID:         w.Id,
			Name:       w.Name,
			Kind:       w.Kind.String(),
			NodeName:   w.NodeName,
			RevisionID: w.GetRevision().GetId(),
			Status:     w.Status.String(),
		}
		if w.Spec != nil {
			wCtx.VCPU = int(w.Spec.Vcpu)
			wCtx.MemoryMiB = int(w.Spec.MemoryMib)
			wCtx.ImageRef = w.Spec.ImageRef
			wCtx.GPUProfile = w.Spec.GpuProfile
			if len(w.Spec.Nics) > 0 {
				wCtx.SubnetID = w.Spec.Nics[0].SubnetId
				wCtx.IPAddress = w.Spec.Nics[0].IpAddress
			}
			for _, n := range w.Spec.Nics {
				wCtx.NICs = append(wCtx.NICs, NICContext{
					NICName:    n.NicName,
					SubnetID:   n.SubnetId,
					IPAddress:  n.IpAddress,
					MACAddress: n.MacAddress,
					VLANID:     n.VlanId,
					FloatingIP: n.FloatingIp,
				})
			}
			for _, vol := range w.Spec.Volumes {
				wCtx.Volumes = append(wCtx.Volumes, VolumeContext{
					ID:        vol.VolumeId,
					Name:      vol.VolumeId,
					PoolName:  vol.StoragePool,
					SizeGiB:   int(vol.SizeGib),
					MountPath: vol.MountPath,
					Bootable:  vol.Bootable,
				})
			}
		}
		tctx.Workloads = append(tctx.Workloads, wCtx)
	}
	for _, v := range store.ListVolumes(normTenant) {
		tctx.Volumes = append(tctx.Volumes, VolumeContext{
			ID:         v.Id,
			Name:       v.Name,
			PoolName:   v.PoolName,
			SizeGiB:    int(v.SizeGib),
			AccessMode: v.AccessMode.String(),
		})
	}
	for _, p := range store.ListStoragePools() {
		tctx.StoragePools = append(tctx.StoragePools, StoragePoolContext{
			Name:      p.Name,
			CSIDriver: p.CsiDriver,
		})
	}
	return tctx
}

func (c *Client) Compile(ctx context.Context, store *cache.Store, tenant, prompt string) (*CompileResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	trimmed := strings.TrimSpace(prompt)
	if trimmed == "" {
		return nil, ErrEmptyPrompt
	}
	normTenant := adapters.NormalizeTenant(tenant)
	tctx := BuildTenantContext(store, normTenant)

	fallbackReason := "ai-jev-mcp endpoint not configured"
	if c != nil && c.endpoint != "" {
		res, err := c.callMCP(ctx, store, normTenant, trimmed, tctx)
		if err == nil {
			if ctx != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
			}
			return res, nil
		}
		if !errors.Is(err, errMCPFallback) || (ctx != nil && ctx.Err() != nil) {
			return nil, err
		}
		fallbackReason = err.Error()
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return compileDeterministic(store, normTenant, trimmed, tctx, fallbackReason)
}

func (c *Client) callMCP(
	ctx context.Context,
	store *cache.Store,
	tenant string,
	prompt string,
	tctx *TenantContext,
) (*CompileResult, error) {
	if err := validateMCPEndpoint(c.endpoint); err != nil {
		return nil, err
	}
	rpcBody := mcpRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: mcpToolCallParams{
			Name: "compile_intent_to_staged_tx",
			Arguments: mcpCompileArgs{
				Prompt:        prompt,
				TenantID:      tenant,
				TenantContext: tctx,
			},
		},
	}
	rawReq, err := json.Marshal(rpcBody)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	httpClient := c.httpClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: defaultTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		if (ctx != nil && ctx.Err() != nil) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		if isMCPTransportOutage(err) {
			return nil, fmt.Errorf("%w: %v", errMCPFallback, err)
		}
		return nil, err
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode >= 500 && httpResp.StatusCode <= 599 {
		return nil, fmt.Errorf("%w: ai-jev-mcp returned HTTP %d", errMCPFallback, httpResp.StatusCode)
	}
	if httpResp.StatusCode == http.StatusBadRequest ||
		httpResp.StatusCode == http.StatusRequestEntityTooLarge ||
		httpResp.StatusCode == http.StatusUnprocessableEntity {
		return nil, fmt.Errorf("%w: ai-jev-mcp returned HTTP %d", ErrInvalidIntent, httpResp.StatusCode)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai-jev-mcp returned HTTP %d", httpResp.StatusCode)
	}

	var rpcResp mcpRPCResponse
	if err := decodeStrictSingleJSON(httpResp.Body, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode ai-jev-mcp rpc: %w", err)
	}
	if rpcResp.Error != nil {
		if rpcResp.Error.Code == -32602 {
			return nil, fmt.Errorf("%w: ai-jev-mcp rpc error %d: %s", ErrInvalidIntent, rpcResp.Error.Code, rpcResp.Error.Message)
		}
		return nil, fmt.Errorf("ai-jev-mcp rpc error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if rpcResp.Result == nil {
		return nil, errors.New("ai-jev-mcp returned empty result")
	}
	if rpcResp.Result.IsError {
		msg := "ai-jev-mcp tool error"
		if len(rpcResp.Result.Content) > 0 && rpcResp.Result.Content[0].Text != "" {
			msg = rpcResp.Result.Content[0].Text
		}
		return nil, fmt.Errorf("%w: %s", ErrInvalidIntent, msg)
	}

	rawPayload := rpcResp.Result.StructuredContent
	if len(rawPayload) == 0 && len(rpcResp.Result.Content) > 0 {
		rawPayload = []byte(rpcResp.Result.Content[0].Text)
	}
	var payload mcpTxPayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return nil, fmt.Errorf("decode structured blueprint: %w", err)
	}
	if len(payload.Operations) == 0 {
		return nil, fmt.Errorf("%w: ai-jev-mcp produced zero operations", ErrInvalidIntent)
	}
	if len(payload.Operations) > maxIntentOps {
		return nil, ErrTooManyOperations
	}

	notesByOp := make(map[string]string, len(payload.GhostState.ResourceDiffs))
	for _, d := range payload.GhostState.ResourceDiffs {
		if d.OperationID != "" && d.PreviewNote != "" {
			notesByOp[d.OperationID] = d.PreviewNote
		}
	}

	ops := make([]*arkv1.TransactionOperation, 0, len(payload.Operations))
	for i, item := range payload.Operations {
		action, err := parseAction(item.Action)
		if err != nil {
			return nil, fmt.Errorf("%w: operation[%d]: %v", ErrInvalidIntent, i, err)
		}
		kind, err := parseAllowedKind(item.Kind)
		if err != nil {
			return nil, fmt.Errorf("%w: operation[%d]: %v", ErrInvalidIntent, i, err)
		}
		target := strings.ToLower(strings.TrimSpace(item.TargetName))
		if !reDNS1123.MatchString(target) {
			return nil, fmt.Errorf("%w: operation[%d]: invalid target_name %q", ErrInvalidIntent, i, item.TargetName)
		}
		opID := strings.TrimSpace(item.OperationID)
		if opID == "" {
			opID = fmt.Sprintf("jev-op-%02d", i+1)
		}
		specMap := item.Spec
		if specMap == nil {
			specMap = map[string]any{}
		}
		expRev := strings.TrimSpace(item.ExpectedResourceRevisionID)
		patchUpdate := item.PatchUpdate
		partialNic := item.PartialNicRewire
		if action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			baseSpec, curRev := CurrentResourceSpecAndRevision(store, tenant, kind, target)
			if baseSpec == nil {
				return nil, fmt.Errorf("%w: operation[%d] target %s %q not found", ErrInvalidIntent, i, kind.String(), target)
			}
			specMap = MergeSpecPatch(baseSpec, specMap, partialNic)
			if expRev == "" {
				expRev = curRev
			}
			patchUpdate = true
		} else if _, hasID := specMap["id"]; !hasID {
			specMap["id"] = target
		}
		specStruct, err := structpb.NewStruct(NormalizeStructMap(specMap))
		if err != nil {
			return nil, fmt.Errorf("operation[%d] spec: %w", i, err)
		}
		ops = append(ops, &arkv1.TransactionOperation{
			OperationId:                opID,
			Action:                     action,
			Kind:                       kind,
			TenantId:                   tenant,
			TargetName:                 target,
			Spec:                       specStruct,
			ExpectedResourceRevisionId: expRev,
			PartialNicRewire:           partialNic,
			PatchUpdate:                patchUpdate,
		})
	}

	engineSource := arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK
	if strings.EqualFold(payload.EngineSource, "DECISION_ENGINE_SOURCE_GEMINI") ||
		strings.EqualFold(payload.EngineSource, "GEMINI") {
		engineSource = arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_GEMINI
	}

	return buildCompileResult(
		store,
		prompt,
		ops,
		payload.GhostState.DecisionSummary,
		payload.GhostState.ReasoningTags,
		notesByOp,
		engineSource,
		payload.ModelID,
		payload.FallbackReason,
	), nil
}

func compileDeterministic(
	store *cache.Store,
	tenant string,
	prompt string,
	tctx *TenantContext,
	fallbackReason string,
) (*CompileResult, error) {
	lowerPrompt := strings.ToLower(prompt)
	if strings.Contains(lowerPrompt, "node role") || strings.Contains(lowerPrompt, "node-roles") || strings.Contains(lowerPrompt, "plugin") {
		return nil, ErrBlockedResource
	}

	clauses := splitClauses(prompt)
	if len(clauses) > maxIntentOps {
		return nil, ErrTooManyOperations
	}

	usedIPs := make(map[string]bool)
	for _, ip := range tctx.AllocatedIPs {
		usedIPs[ip] = true
	}
	for _, sub := range tctx.Subnets {
		if sub.GatewayIP != "" {
			usedIPs[sub.GatewayIP] = true
		}
	}
	for _, wl := range tctx.Workloads {
		if wl.IPAddress != "" {
			usedIPs[wl.IPAddress] = true
		}
		for _, nic := range wl.NICs {
			if nic.IPAddress != "" {
				usedIPs[nic.IPAddress] = true
			}
		}
	}

	refs := &batchRefs{}
	ops := make([]*arkv1.TransactionOperation, 0, len(clauses))

	for idx, clause := range clauses {
		op, err := compileClause(idx+1, clause, tenant, tctx, refs, usedIPs)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}

	tags := []string{"deterministic-fallback", "staged-only", "context-bound"}
	summary := fmt.Sprintf("Compiled %d staged operation(s) via control-plane deterministic planner", len(ops))

	return buildCompileResult(
		store,
		prompt,
		ops,
		summary,
		tags,
		nil,
		arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK,
		"",
		fallbackReason,
	), nil
}

func extractExplicitRefs(clause string) (string, string, string) {
	stripped := clause
	var subnetRef string
	var vpcRef string

	if m := reSubnetRefEN.FindStringSubmatch(stripped); len(m) == 2 {
		subnetRef = strings.ToLower(strings.TrimSpace(m[1]))
		stripped = strings.Replace(stripped, m[0], " ", 1)
	} else if m := reSubnetRefKO.FindStringSubmatch(stripped); len(m) == 3 {
		if m[1] != "" {
			subnetRef = strings.ToLower(strings.TrimSpace(m[1]))
		} else {
			subnetRef = strings.ToLower(strings.TrimSpace(m[2]))
		}
		stripped = strings.Replace(stripped, m[0], " ", 1)
	}

	if m := reVPCRefEN.FindStringSubmatch(stripped); len(m) == 2 {
		vpcRef = strings.ToLower(strings.TrimSpace(m[1]))
		stripped = strings.Replace(stripped, m[0], " ", 1)
	} else if m := reVPCRefKO.FindStringSubmatch(stripped); len(m) == 3 {
		if m[1] != "" {
			vpcRef = strings.ToLower(strings.TrimSpace(m[1]))
		} else {
			vpcRef = strings.ToLower(strings.TrimSpace(m[2]))
		}
		stripped = strings.Replace(stripped, m[0], " ", 1)
	}

	return strings.TrimSpace(stripped), vpcRef, subnetRef
}

func buildCompileResult(
	store *cache.Store,
	prompt string,
	ops []*arkv1.TransactionOperation,
	decisionSummary string,
	reasoningTags []string,
	notesByOp map[string]string,
	engineSource arkv1.DecisionEngineSource,
	modelID string,
	fallbackReason string,
) *CompileResult {
	diffs := make([]*arkv1.GhostResourceDiff, 0, len(ops))
	for _, op := range ops {
		note := ""
		if notesByOp != nil {
			note = notesByOp[op.OperationId]
		}
		if note == "" {
			note = fmt.Sprintf("Ghost preview: %s %s %q (staged, not committed)", op.Action.String(), op.Kind.String(), op.TargetName)
		}
		diffs = append(diffs, &arkv1.GhostResourceDiff{
			OperationId:    op.OperationId,
			Action:         op.Action,
			Kind:           op.Kind,
			TargetName:     op.TargetName,
			PreviewSummary: note,
			Deltas:         computeOpDeltas(store, op),
		})
	}

	summary := strings.TrimSpace(decisionSummary)
	if summary == "" {
		summary = fmt.Sprintf("Staged %d infrastructure operation(s) from intent", len(ops))
	}

	return &CompileResult{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    fmt.Sprintf("Jev staged ghost blueprint: %s", prompt),
		Operations: ops,
		GhostPreview: &arkv1.GhostBlueprintPreview{
			StagedOnly:           true,
			AutoCommit:           false,
			RequiresConfirmation: true,
			DecisionSummary:      summary,
			ReasoningTags:        reasoningTags,
			ResourceDiffs:        diffs,
		},
		EngineSource:   engineSource,
		ModelID:        modelID,
		FallbackReason: fallbackReason,
	}
}

func computeOpDeltas(store *cache.Store, op *arkv1.TransactionOperation) []*arkv1.FieldDelta {
	if op == nil {
		return nil
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		return []*arkv1.FieldDelta{{
			Field:       "state",
			BeforeValue: "present",
			AfterValue:  "deleted",
		}}
	}
	targetSpec := map[string]any{}
	if op.Spec != nil {
		targetSpec = NormalizeStructMap(op.Spec.AsMap())
	}
	currentSpec, _ := CurrentResourceSpecAndRevision(store, op.TenantId, op.Kind, op.TargetName)
	if currentSpec != nil {
		currentSpec = NormalizeStructMap(currentSpec)
	}
	return gitengine.ComputeSpecDeltas(currentSpec, targetSpec)
}

func currentResourceSpec(store *cache.Store, tenant string, kind arkv1.ResourceKind, name string) map[string]any {
	spec, _ := CurrentResourceSpecAndRevision(store, tenant, kind, name)
	return spec
}

func CurrentResourceSpecAndRevision(store *cache.Store, tenant string, kind arkv1.ResourceKind, name string) (map[string]any, string) {
	if store == nil {
		return nil, ""
	}
	normTenant := adapters.NormalizeTenant(tenant)
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		w, ok := store.GetWorkload(normTenant, name)
		if !ok || w.Spec == nil {
			return nil, ""
		}
		nics := make([]any, 0, len(w.Spec.Nics))
		for _, n := range w.Spec.Nics {
			entry := map[string]any{
				"nic_name":   n.NicName,
				"subnet_id":  n.SubnetId,
				"ip_address": n.IpAddress,
			}
			if n.MacAddress != "" {
				entry["mac_address"] = n.MacAddress
			}
			if n.FloatingIp != "" {
				entry["floating_ip"] = n.FloatingIp
			}
			if n.VlanId > 0 {
				entry["vlan_id"] = n.VlanId
			}
			nics = append(nics, entry)
		}
		out := map[string]any{
			"id":         w.Name,
			"vcpu":       w.Spec.Vcpu,
			"memory_mib": w.Spec.MemoryMib,
			"image_ref":  w.Spec.ImageRef,
			"node_name":  w.NodeName,
			"nics":       nics,
		}
		if w.Spec.GpuProfile != "" {
			out["gpu_profile"] = w.Spec.GpuProfile
		}
		if len(w.Spec.Volumes) > 0 {
			vols := make([]any, 0, len(w.Spec.Volumes))
			for _, vol := range w.Spec.Volumes {
				vols = append(vols, map[string]any{
					"volume_id":    vol.VolumeId,
					"storage_pool": vol.StoragePool,
					"size_gib":     vol.SizeGib,
					"mount_path":   vol.MountPath,
					"bootable":     vol.Bootable,
				})
			}
			out["volumes"] = vols
		}
		return NormalizeStructMap(out), w.GetRevision().GetId()
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		v, ok := store.GetVpc(normTenant, name)
		if !ok {
			return nil, ""
		}
		return NormalizeStructMap(map[string]any{
			"id":          v.Name,
			"cidr_block":  v.CidrBlock,
			"router_name": v.RouterName,
			"vni":         v.Vni,
			"mtu":         v.Mtu,
		}), ""
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		s, ok := store.GetSubnet(normTenant, name)
		if !ok {
			return nil, ""
		}
		return NormalizeStructMap(map[string]any{
			"id":           s.Name,
			"vpc_id":       s.VpcId,
			"cidr_block":   s.CidrBlock,
			"gateway_ip":   s.GatewayIp,
			"vlan_id":      s.VlanId,
			"mtu":          s.Mtu,
			"nat_outgoing": s.NatOutgoing,
		}), ""
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		v, ok := store.GetVolume(normTenant, name)
		if !ok {
			return nil, ""
		}
		return NormalizeStructMap(map[string]any{
			"id":          v.Name,
			"pool_name":   v.PoolName,
			"size_gib":    v.SizeGib,
			"access_mode": v.AccessMode.String(),
		}), ""
	default:
		return nil, ""
	}
}

func MergeSpecPatch(baseSpec, patchSpec map[string]any, partialNicRewire bool) map[string]any {
	out := NormalizeStructMap(cloneAnyMap(baseSpec))
	patch := NormalizeStructMap(patchSpec)
	for k, v := range patch {
		if k == "id" {
			if existingID, ok := out["id"].(string); ok && existingID != "" {
				continue
			}
		}
		if k == "nics" {
			patchNICs, ok := v.([]any)
			if !ok || len(patchNICs) == 0 {
				continue
			}
			existingNICs, _ := out["nics"].([]any)
			out["nics"] = mergeNICList(existingNICs, patchNICs, partialNicRewire)
			continue
		}
		if k == "volumes" {
			if patchVols, ok := v.([]any); ok && len(patchVols) == 0 {
				continue
			}
		}
		if isEmptyPatchValue(v) {
			if _, exists := out[k]; exists {
				continue
			}
		}
		out[k] = cloneAnyValue(v)
	}
	return NormalizeStructMap(out)
}

func mergeNICList(existing, patches []any, _ bool) []any {
	merged := make([]any, len(existing))
	for i, item := range existing {
		merged[i] = cloneAnyValue(item)
	}
	for _, rawPatch := range patches {
		pm, ok := rawPatch.(map[string]any)
		if !ok {
			continue
		}
		nicName := strings.TrimSpace(strAny(pm["nic_name"]))
		if nicName == "" {
			nicName = "eth0"
		}
		replaced := false
		for i, rawExisting := range merged {
			em, ok := rawExisting.(map[string]any)
			if !ok {
				continue
			}
			if strings.TrimSpace(strAny(em["nic_name"])) != nicName {
				continue
			}
			next := cloneAnyMap(em)
			next["nic_name"] = nicName
			for pk, pv := range pm {
				if isEmptyPatchValue(pv) {
					continue
				}
				next[pk] = cloneAnyValue(pv)
			}
			merged[i] = next
			replaced = true
			break
		}
		if !replaced {
			entry := cloneAnyMap(pm)
			entry["nic_name"] = nicName
			merged = append(merged, entry)
		}
	}
	return merged
}

func isEmptyPatchValue(v any) bool {
	if v == nil {
		return true
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case int:
		return t == 0
	case int64:
		return t == 0
	case float64:
		return t == 0
	default:
		return false
	}
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneAnyMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneAnyValue(item)
		}
		return out
	default:
		return t
	}
}

func strAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func compileClause(
	idx int,
	clause string,
	tenant string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (*arkv1.TransactionOperation, error) {
	stripped, vpcRef, subnetRef := extractExplicitRefs(clause)
	if subnetRef == "" {
		stripped, subnetRef = extractImplicitSubnetRef(stripped, tctx, refs)
	}
	lower := strings.ToLower(stripped)
	action := detectAction(lower)
	kindLower := strings.ToLower(reNICKeyword.ReplaceAllString(stripped, " nic "))
	kind := detectKind(kindLower)
	target := extractTargetName(stripped, kind, idx)
	if (kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET || kind == arkv1.ResourceKind_RESOURCE_KIND_VPC) && action != arkv1.OperationAction_OPERATION_ACTION_CREATE && tctx != nil {
		if wl := findWorkloadContext(tctx, target); wl != nil {
			if (kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && findSubnetContext(tctx, target) == nil) ||
				(kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && findVPCContext(tctx, target) == nil) {
				if strings.Contains(strings.ToUpper(wl.Kind), "POD") {
					kind = arkv1.ResourceKind_RESOURCE_KIND_POD
				} else {
					kind = arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
				}
			}
		}
	}

	spec := map[string]any{"id": target}
	var expRev string
	partialNIC := false
	patchUpdate := false
	if action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		var err error
		spec, expRev, partialNIC, err = buildUpdateSpec(stripped, strings.ToLower(clause), kind, target, subnetRef, tctx, refs, usedIPs)
		if err != nil {
			return nil, err
		}
		patchUpdate = true
	} else if action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
		switch kind {
		case arkv1.ResourceKind_RESOURCE_KIND_VPC:
			cidr := pickCIDR(stripped, "10.60.0.0/16")
			refs.vpcs = append(refs.vpcs, VPCContext{ID: target, Name: target, CIDRBlock: cidr})
			refs.lastVPC = target
			spec["cidr_block"] = cidr
			spec["router_name"] = "ovn-cluster-router"
			spec["mtu"] = int64(1400)
		case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
			cidr := pickCIDR(stripped, "10.60.1.0/24")
			gw := gatewayFromCIDR(cidr)
			vpcID, err := resolveVPC(tctx, refs, vpcRef)
			if err != nil {
				return nil, err
			}
			refs.subnets = append(refs.subnets, SubnetContext{ID: target, Name: target, VPCID: vpcID, CIDRBlock: cidr})
			refs.lastSubnet = target
			refs.lastSubCIDR = cidr
			if gw != "" {
				usedIPs[gw] = true
			}
			spec["vpc_id"] = vpcID
			spec["cidr_block"] = cidr
			spec["gateway_ip"] = gw
			spec["vlan_id"] = parseVLAN(stripped, 100+uint32(idx))
			spec["nat_outgoing"] = !strings.Contains(strings.ToLower(clause), "private")
		case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
			vcpu, memMiB, sizeGiB := parseComputeSizing(stripped)
			subID, subCIDR, err := resolveSubnet(tctx, refs, subnetRef)
			if err != nil {
				return nil, err
			}
			ipAddr := pickClauseIP(stripped)
			if ipAddr == "" {
				ipAddr = allocateFreeIP(subCIDR, usedIPs)
			}
			if ipAddr != "" {
				usedIPs[ipAddr] = true
			}
			imageRef := "ubuntu:24.04"
			if kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
				imageRef = "nginx:1.27"
			}
			if strings.Contains(lower, "debian") {
				imageRef = "debian:12"
			} else if strings.Contains(lower, "alpine") {
				imageRef = "alpine:3.20"
			}
			spec["vcpu"] = vcpu
			spec["memory_mib"] = memMiB
			spec["image_ref"] = imageRef
			spec["nics"] = []any{
				map[string]any{
					"nic_name":   "eth0",
					"subnet_id":  subID,
					"ip_address": ipAddr,
				},
			}
			spec["volumes"] = []any{
				map[string]any{
					"volume_id":    target + "-root",
					"storage_pool": defaultPoolName(tctx),
					"size_gib":     sizeGiB,
					"mount_path":   "/",
					"bootable":     true,
				},
			}
		case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
			_, _, sizeGiB := parseComputeSizing(stripped)
			spec["size_gib"] = sizeGiB
			spec["pool_name"] = defaultPoolName(tctx)
			spec["access_mode"] = "ReadWriteOnce"
		case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
			spec["nic_name"] = "eth0"
			spec["workload_id"] = target
			if ip := pickClauseIP(stripped); ip != "" {
				spec["floating_ip"] = ip
			} else {
				spec["floating_ip"] = "203.0.113.50"
			}
		}
	}

	specStruct, err := structpb.NewStruct(NormalizeStructMap(spec))
	if err != nil {
		return nil, err
	}
	return &arkv1.TransactionOperation{
		OperationId:                fmt.Sprintf("jev-op-%02d", idx),
		Action:                     action,
		Kind:                       kind,
		TenantId:                   tenant,
		TargetName:                 target,
		Spec:                       specStruct,
		ExpectedResourceRevisionId: expRev,
		PartialNicRewire:           partialNIC,
		PatchUpdate:                patchUpdate,
	}, nil
}

func buildUpdateSpec(
	clause string,
	fullLower string,
	kind arkv1.ResourceKind,
	target string,
	subnetRef string,
	tctx *TenantContext,
	refs *batchRefs,
	usedIPs map[string]bool,
) (map[string]any, string, bool, error) {
	patch := map[string]any{"id": target}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		wl := findWorkloadContext(tctx, target)
		if wl == nil {
			return nil, "", false, fmt.Errorf("%w: workload %q not found in tenant context for safe update", ErrInvalidIntent, target)
		}
		base := workloadContextToMap(wl)
		changed := false
		if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
			if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 128 {
				patch["vcpu"] = parsed
				changed = true
			}
		}
		if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
			if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 512 {
				patch["memory_mib"] = parsed * 1024
				changed = true
			}
		}
		partialNIC := false
		explicitIP := pickClauseIP(clause)
		if subnetRef != "" || explicitIP != "" {
			subID := wl.SubnetID
			subCIDR := ""
			if subnetRef != "" {
				resolvedID, resolvedCIDR, err := resolveSubnet(tctx, refs, subnetRef)
				if err != nil {
					return nil, "", false, err
				}
				subID = resolvedID
				subCIDR = resolvedCIDR
			} else if sub := findSubnetContext(tctx, subID); sub != nil {
				subCIDR = sub.CIDRBlock
			}
			ipAddr := explicitIP
			if ipAddr == "" && subCIDR != "" {
				ipAddr = allocateFreeIP(subCIDR, usedIPs)
			}
			if ipAddr != "" {
				usedIPs[ipAddr] = true
			}
			extraSubnets := []string{subnetRef, subID}
			if refs != nil {
				for _, s := range refs.subnets {
					extraSubnets = append(extraSubnets, s.ID, s.Name)
				}
			}
			nicName, err := resolveUpdateNICName(clause, target, wl, tctx, extraSubnets...)
			if err != nil {
				return nil, "", false, fmt.Errorf("%w: %v", ErrInvalidIntent, err)
			}
			nicPatch := map[string]any{
				"nic_name":  nicName,
				"subnet_id": subID,
			}
			if ipAddr != "" {
				nicPatch["ip_address"] = ipAddr
			}
			patch["nics"] = []any{nicPatch}
			partialNIC = true
			changed = true
		}
		if !changed {
			return nil, "", false, fmt.Errorf("%w: update workload %q requires an explicit field change", ErrInvalidIntent, target)
		}
		return MergeSpecPatch(base, patch, partialNIC), wl.RevisionID, partialNIC, nil

	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		vpc := findVPCContext(tctx, target)
		if vpc == nil {
			return nil, "", false, fmt.Errorf("%w: vpc %q not found in tenant context for update", ErrInvalidIntent, target)
		}
		base := map[string]any{"id": vpc.Name, "cidr_block": vpc.CIDRBlock}
		if cidr := pickCIDR(clause, ""); cidr != "" {
			patch["cidr_block"] = cidr
			return MergeSpecPatch(base, patch, false), "", false, nil
		}
		return nil, "", false, fmt.Errorf("%w: update vpc %q requires an explicit field change", ErrInvalidIntent, target)

	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		sub := findSubnetContext(tctx, target)
		if sub == nil {
			return nil, "", false, fmt.Errorf("%w: subnet %q not found in tenant context for update", ErrInvalidIntent, target)
		}
		base := map[string]any{
			"id":         sub.Name,
			"vpc_id":     sub.VPCID,
			"cidr_block": sub.CIDRBlock,
			"gateway_ip": sub.GatewayIP,
			"vlan_id":    int64(sub.VLANID),
		}
		changed := false
		if cidr := pickCIDR(clause, ""); cidr != "" {
			patch["cidr_block"] = cidr
			changed = true
		}
		if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
			if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 4094 {
				patch["vlan_id"] = parsed
				changed = true
			}
		}
		if strings.Contains(fullLower, "private") {
			patch["nat_outgoing"] = false
			changed = true
		} else if strings.Contains(fullLower, "public") || strings.Contains(fullLower, "nat") {
			patch["nat_outgoing"] = true
			changed = true
		}
		if !changed {
			return nil, "", false, fmt.Errorf("%w: update subnet %q requires an explicit field change", ErrInvalidIntent, target)
		}
		return MergeSpecPatch(base, patch, false), "", false, nil

	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		vol := findVolumeContext(tctx, target)
		if vol == nil {
			return nil, "", false, fmt.Errorf("%w: volume %q not found in tenant context for update", ErrInvalidIntent, target)
		}
		base := map[string]any{
			"id":        vol.Name,
			"pool_name": vol.PoolName,
			"size_gib":  int64(vol.SizeGiB),
		}
		if vol.AccessMode != "" {
			base["access_mode"] = vol.AccessMode
		}
		if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
			if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 4096 {
				patch["size_gib"] = parsed
				return MergeSpecPatch(base, patch, false), "", false, nil
			}
		}
		return nil, "", false, fmt.Errorf("%w: update volume %q requires an explicit size_gib change", ErrInvalidIntent, target)

	default:
		return nil, "", false, fmt.Errorf("%w: unsupported update kind %s", ErrInvalidIntent, kind.String())
	}
}

func workloadContextToMap(wl *WorkloadContext) map[string]any {
	nodeName := wl.NodeName
	nics := make([]any, 0, len(wl.NICs))
	for _, n := range wl.NICs {
		entry := map[string]any{
			"nic_name":  n.NICName,
			"subnet_id": n.SubnetID,
		}
		if n.IPAddress != "" {
			entry["ip_address"] = n.IPAddress
		}
		if n.MACAddress != "" {
			entry["mac_address"] = n.MACAddress
		}
		if n.VLANID > 0 {
			entry["vlan_id"] = int64(n.VLANID)
		}
		if n.FloatingIP != "" {
			entry["floating_ip"] = n.FloatingIP
		}
		nics = append(nics, entry)
	}
	out := map[string]any{
		"id":         wl.Name,
		"vcpu":       int64(wl.VCPU),
		"memory_mib": int64(wl.MemoryMiB),
		"image_ref":  wl.ImageRef,
		"nics":       nics,
	}
	if nodeName != "" {
		out["node_name"] = nodeName
	}
	if wl.GPUProfile != "" {
		out["gpu_profile"] = wl.GPUProfile
	}
	if len(wl.Volumes) > 0 {
		vols := make([]any, 0, len(wl.Volumes))
		for _, v := range wl.Volumes {
			vols = append(vols, map[string]any{
				"volume_id":    v.ID,
				"storage_pool": v.PoolName,
				"size_gib":     int64(v.SizeGiB),
				"mount_path":   v.MountPath,
				"bootable":     v.Bootable,
			})
		}
		out["volumes"] = vols
	}
	return NormalizeStructMap(out)
}

func findVPCContext(tctx *TenantContext, target string) *VPCContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.VPCs {
		v := &tctx.VPCs[i]
		if strings.EqualFold(v.ID, target) || strings.EqualFold(v.Name, target) {
			return v
		}
	}
	return nil
}

func findVolumeContext(tctx *TenantContext, target string) *VolumeContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Volumes {
		v := &tctx.Volumes[i]
		if strings.EqualFold(v.ID, target) || strings.EqualFold(v.Name, target) {
			return v
		}
	}
	return nil
}

func findWorkloadContext(tctx *TenantContext, target string) *WorkloadContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Workloads {
		w := &tctx.Workloads[i]
		if strings.EqualFold(w.ID, target) || strings.EqualFold(w.Name, target) {
			return w
		}
	}
	return nil
}

func findSubnetContext(tctx *TenantContext, target string) *SubnetContext {
	if tctx == nil {
		return nil
	}
	for i := range tctx.Subnets {
		s := &tctx.Subnets[i]
		if strings.EqualFold(s.ID, target) || strings.EqualFold(s.Name, target) {
			return s
		}
	}
	return nil
}

func parseAction(raw string) (arkv1.OperationAction, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "OPERATION_ACTION_CREATE", "CREATE":
		return arkv1.OperationAction_OPERATION_ACTION_CREATE, nil
	case "OPERATION_ACTION_UPDATE", "UPDATE":
		return arkv1.OperationAction_OPERATION_ACTION_UPDATE, nil
	case "OPERATION_ACTION_DELETE", "DELETE":
		return arkv1.OperationAction_OPERATION_ACTION_DELETE, nil
	default:
		return arkv1.OperationAction_OPERATION_ACTION_UNSPECIFIED, fmt.Errorf("unsupported action %q", raw)
	}
}

func parseAllowedKind(raw string) (arkv1.ResourceKind, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "RESOURCE_KIND_VIRTUAL_MACHINE", "VIRTUAL_MACHINE", "VM":
		return arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, nil
	case "RESOURCE_KIND_POD", "POD":
		return arkv1.ResourceKind_RESOURCE_KIND_POD, nil
	case "RESOURCE_KIND_VPC", "VPC":
		return arkv1.ResourceKind_RESOURCE_KIND_VPC, nil
	case "RESOURCE_KIND_SUBNET", "SUBNET":
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET, nil
	case "RESOURCE_KIND_FLOATING_IP", "FLOATING_IP", "FIP":
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP, nil
	case "RESOURCE_KIND_VOLUME", "VOLUME", "PVC":
		return arkv1.ResourceKind_RESOURCE_KIND_VOLUME, nil
	default:
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, fmt.Errorf("%w: %q", ErrBlockedResource, raw)
	}
}

func detectAction(lower string) arkv1.OperationAction {
	if containsAny(lower, "delete", "remove", "destroy", "삭제", "제거", "지워") {
		return arkv1.OperationAction_OPERATION_ACTION_DELETE
	}
	if containsAny(lower, "update", "resize", "modify", "scale", "rewire", "수정", "변경", "증설") {
		return arkv1.OperationAction_OPERATION_ACTION_UPDATE
	}
	return arkv1.OperationAction_OPERATION_ACTION_CREATE
}

func detectKind(lower string) arkv1.ResourceKind {
	switch {
	case containsAny(lower, "floating ip", "floating-ip", "fip", "유동 ip"):
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP
	case containsAny(lower, "subnet", "서브넷"):
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET
	case containsAny(lower, "vpc", "virtual network", "가상망"):
		return arkv1.ResourceKind_RESOURCE_KIND_VPC
	case containsAny(lower, "volume", "disk", "pvc", "볼륨", "디스크"):
		return arkv1.ResourceKind_RESOURCE_KIND_VOLUME
	case containsAny(lower, "pod", "container", "파드", "컨테이너"):
		return arkv1.ResourceKind_RESOURCE_KIND_POD
	default:
		return arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	}
}

func extractTargetName(clause string, kind arkv1.ResourceKind, idx int) string {
	if m := reNamed.FindStringSubmatch(clause); len(m) == 2 {
		return strings.ToLower(m[1])
	}
	if m := reTarget.FindStringSubmatch(clause); len(m) == 2 {
		tok := strings.ToLower(m[1])
		if !isStopToken(tok) && !isNumericSpecToken(tok) {
			return tok
		}
	}
	for _, match := range reKorTarget.FindAllString(strings.ToLower(clause), -1) {
		if !isStopToken(match) && !isNumericSpecToken(match) && !strings.Contains(match, ".") {
			return match
		}
	}
	prefix := "vm"
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		prefix = "pod"
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		prefix = "vpc"
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		prefix = "subnet"
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		prefix = "vol"
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		prefix = "fip"
	}
	return fmt.Sprintf("jev-%s-%02d", prefix, idx)
}

func splitClauses(prompt string) []string {
	parts := reSplitConj.Split(prompt, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return []string{prompt}
	}
	return out
}

func parseComputeSizing(clause string) (int64, int64, int64) {
	vcpu := int64(2)
	if m := reVCPU.FindStringSubmatch(clause); len(m) == 2 {
		if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 128 {
			vcpu = parsed
		}
	}
	memMiB := int64(2048)
	if m := reMemGiB.FindStringSubmatch(clause); len(m) == 2 {
		if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 512 {
			memMiB = parsed * 1024
		}
	}
	sizeGiB := int64(20)
	if m := reSizeGiB.FindStringSubmatch(clause); len(m) == 2 {
		if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed >= 10 && parsed <= 4096 {
			sizeGiB = parsed
		}
	}
	return vcpu, memMiB, sizeGiB
}

func resolveVPC(tctx *TenantContext, refs *batchRefs, vpcRef string) (string, error) {
	if vpcRef != "" {
		if refs != nil {
			for _, v := range refs.vpcs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		if tctx != nil {
			for _, v := range tctx.VPCs {
				if strings.EqualFold(v.ID, vpcRef) || strings.EqualFold(v.Name, vpcRef) {
					return v.ID, nil
				}
			}
		}
		return "", fmt.Errorf("%w: referenced vpc %q not found", ErrInvalidIntent, vpcRef)
	}
	if refs != nil && refs.lastVPC != "" {
		return refs.lastVPC, nil
	}
	if tctx != nil && len(tctx.VPCs) > 0 {
		return tctx.VPCs[0].ID, nil
	}
	return "vpc-main", nil
}

func resolveSubnet(tctx *TenantContext, refs *batchRefs, subnetRef string) (string, string, error) {
	if subnetRef != "" {
		if refs != nil {
			for _, s := range refs.subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		if tctx != nil {
			for _, s := range tctx.Subnets {
				if strings.EqualFold(s.ID, subnetRef) || strings.EqualFold(s.Name, subnetRef) {
					return s.ID, s.CIDRBlock, nil
				}
			}
		}
		return "", "", fmt.Errorf("%w: referenced subnet %q not found", ErrInvalidIntent, subnetRef)
	}
	if refs != nil && refs.lastSubnet != "" {
		return refs.lastSubnet, refs.lastSubCIDR, nil
	}
	if tctx != nil && len(tctx.Subnets) > 0 {
		return tctx.Subnets[0].ID, tctx.Subnets[0].CIDRBlock, nil
	}
	return "subnet-app", "10.20.1.0/24", nil
}

func defaultPoolName(tctx *TenantContext) string {
	if tctx != nil && len(tctx.StoragePools) > 0 {
		return tctx.StoragePools[0].Name
	}
	return "ceph-nvme-block"
}

func pickCIDR(clause, fallback string) string {
	if m := reCIDR.FindStringSubmatch(clause); len(m) == 2 {
		if p, err := netip.ParsePrefix(m[1]); err == nil {
			return p.String()
		}
	}
	return fallback
}

func pickClauseIP(clause string) string {
	stripped := reCIDR.ReplaceAllString(clause, "")
	if m := reIP.FindStringSubmatch(stripped); len(m) == 2 {
		if _, err := netip.ParseAddr(m[1]); err == nil {
			return m[1]
		}
	}
	return ""
}

func gatewayFromCIDR(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	gw := p.Masked().Addr().Next()
	if !gw.IsValid() || !p.Contains(gw) {
		return ""
	}
	return gw.String()
}

func allocateFreeIP(cidr string, used map[string]bool) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	gw := p.Masked().Addr().Next()
	if !gw.IsValid() || !p.Contains(gw) {
		return ""
	}
	cur := gw.Next()
	for i := 0; i < 250 && cur.IsValid() && p.Contains(cur); i++ {
		if p.Addr().Is4() && p.Bits() < 31 && !p.Contains(cur.Next()) {
			break
		}
		if !used[cur.String()] {
			return cur.String()
		}
		cur = cur.Next()
	}
	return ""
}

func parseVLAN(clause string, fallback uint32) int64 {
	if m := reVLAN.FindStringSubmatch(clause); len(m) == 2 {
		if parsed, err := strconv.ParseInt(m[1], 10, 64); err == nil && parsed > 0 && parsed <= 4094 {
			return parsed
		}
	}
	return int64(fallback)
}

func NormalizeStructMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch typed := v.(type) {
		case map[string]any:
			out[k] = NormalizeStructMap(typed)
		case []any:
			arr := make([]any, len(typed))
			for i, item := range typed {
				if m, ok := item.(map[string]any); ok {
					arr[i] = NormalizeStructMap(m)
				} else {
					arr[i] = item
				}
			}
			out[k] = arr
		case uint32:
			out[k] = int64(typed)
		case uint64:
			out[k] = int64(typed)
		default:
			out[k] = typed
		}
	}
	return out
}

func isStopToken(tok string) bool {
	switch tok {
	case "with", "in", "on", "for", "and", "then", "create", "deploy", "add", "update", "resize", "delete", "remove",
		"vm", "pod", "vpc", "subnet", "volume", "disk", "pvc", "floating", "ip", "fip", "named", "called", "name":
		return true
	default:
		return false
	}
}

func isNumericSpecToken(tok string) bool {
	if _, err := strconv.Atoi(tok); err == nil {
		return true
	}
	return strings.HasSuffix(tok, "vcpu") || strings.HasSuffix(tok, "gb") || strings.HasSuffix(tok, "gib") || strings.HasSuffix(tok, "mb")
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func scopePromptClausesForWorkload(prompt, target string, wl *WorkloadContext) string {
	clauses := splitClauses(prompt)
	if len(clauses) <= 1 {
		return prompt
	}
	var matchers []string
	for _, raw := range []string{target, wl.Name, wl.ID} {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			matchers = append(matchers, low)
		}
	}
	if len(matchers) == 0 {
		return prompt
	}
	var matched []string
	for _, c := range clauses {
		lc := strings.ToLower(c)
		for _, m := range matchers {
			if strings.Contains(lc, m) {
				matched = append(matched, c)
				break
			}
		}
	}
	if len(matched) == 0 {
		return prompt
	}
	return strings.Join(matched, " ")
}

func extractImplicitSubnetRef(clause string, tctx *TenantContext, refs *batchRefs) (string, string) {
	known := make(map[string]string)
	if refs != nil {
		for _, s := range refs.subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if tctx != nil {
		for _, s := range tctx.Subnets {
			if s.Name != "" {
				known[strings.ToLower(s.Name)] = s.ID
			}
			if s.ID != "" {
				known[strings.ToLower(s.ID)] = s.ID
			}
		}
	}
	if len(known) == 0 {
		return clause, ""
	}
	rePrep := regexp.MustCompile(`(?i)\b(?:to|into|in|on|under)\s+(?:the\s+)?([a-z0-9][a-z0-9_-]*)\b`)
	for _, m := range rePrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	reKOPrep := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?)(?:으로|로)(?:\s|$|[.,;])`)
	for _, m := range reKOPrep.FindAllStringSubmatch(clause, -1) {
		if len(m) == 2 {
			if id, ok := known[strings.ToLower(m[1])]; ok {
				cleaned := strings.TrimSpace(strings.Replace(clause, m[0], " ", 1))
				return cleaned, id
			}
		}
	}
	return clause, ""
}

func collectKnownNetworkRefs(tctx *TenantContext, extraSubnets []string) map[string]bool {
	known := make(map[string]bool)
	add := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low != "" {
			known[low] = true
		}
	}
	for _, extra := range extraSubnets {
		add(extra)
	}
	if tctx != nil {
		for _, s := range tctx.Subnets {
			add(s.ID)
			add(s.Name)
		}
		for _, v := range tctx.VPCs {
			add(v.ID)
			add(v.Name)
		}
	}
	return known
}

func precededByNICKeyword(s string, idx int) bool {
	prefix := strings.ToLower(strings.TrimRight(s[:idx], " \t"))
	return strings.HasSuffix(prefix, "nic") || strings.HasSuffix(prefix, "interface")
}

func stripDestinationSubnetPhrases(clause string, tctx *TenantContext, extraSubnets []string) string {
	cur := clause
	for {
		next, vpcRef, subnetRef := extractExplicitRefs(cur)
		if vpcRef == "" && subnetRef == "" {
			break
		}
		cur = next
	}
	cur = reSubnetKV.ReplaceAllString(cur, " ")
	known := collectKnownNetworkRefs(tctx, extraSubnets)
	if len(known) > 0 {
		for {
			changed := false
			locs := reDestEN.FindAllStringSubmatchIndex(cur, -1)
			for i := len(locs) - 1; i >= 0; i-- {
				m := locs[i]
				if len(m) >= 4 && !precededByNICKeyword(cur, m[0]) {
					ref := strings.ToLower(strings.TrimSpace(cur[m[2]:m[3]]))
					if known[ref] {
						cur = cur[:m[0]] + " " + cur[m[1]:]
						changed = true
					}
				}
			}
			if !changed {
				break
			}
		}
		koLocs := reDestKO.FindAllStringSubmatchIndex(cur, -1)
		for i := len(koLocs) - 1; i >= 0; i-- {
			m := koLocs[i]
			if len(m) >= 4 && !precededByNICKeyword(cur, m[0]) {
				ref := strings.ToLower(strings.TrimSpace(cur[m[2]:m[3]]))
				if known[ref] {
					endIdx := m[1]
					tail := ""
					if endIdx > 0 {
						last := cur[endIdx-1]
						if last == ' ' || last == '\t' || last == '.' || last == ',' || last == ';' {
							tail = cur[endIdx-1 : endIdx]
						}
					}
					cur = cur[:m[0]] + " " + tail + cur[endIdx:]
				}
			}
		}
	}
	return strings.TrimSpace(cur)
}

func extractExplicitPromptNICs(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) ([]string, map[string]string, string, error) {
	if wl == nil || len(wl.NICs) == 0 {
		return nil, nil, "", fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", target)
	}
	knownNICs := make(map[string]string, len(wl.NICs))
	var onlyNIC string
	for _, n := range wl.NICs {
		trimmed := strings.TrimSpace(n.NICName)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if _, exists := knownNICs[low]; !exists {
			knownNICs[low] = trimmed
			onlyNIC = trimmed
		}
	}
	if len(knownNICs) == 0 {
		return nil, nil, "", fmt.Errorf("cannot rewire subnet for %q: existing nics missing from tenant_context", wl.Name)
	}

	scoped := scopePromptClausesForWorkload(clause, target, wl)
	scoped = stripDestinationSubnetPhrases(scoped, tctx, extraSubnets)
	targetLow := strings.ToLower(strings.TrimSpace(target))
	wlNameLow := strings.ToLower(strings.TrimSpace(wl.Name))
	wlIDLow := strings.ToLower(strings.TrimSpace(wl.ID))
	seenReq := make(map[string]bool)
	var requested []string
	addRequested := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" || seenReq[low] {
			return
		}
		seenReq[low] = true
		requested = append(requested, low)
	}

	for _, m := range reNICKeyword.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 && !isStopToken(strings.ToLower(m[1])) {
			addRequested(m[1])
		}
	}
	for _, m := range reNICName.FindAllStringSubmatch(scoped, -1) {
		if len(m) == 2 {
			low := strings.ToLower(m[1])
			if low != targetLow && low != wlNameLow && low != wlIDLow {
				addRequested(low)
			}
		}
	}
	tokens := strings.FieldsFunc(strings.ToLower(scoped), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-')
	})
	for _, tok := range tokens {
		if tok == targetLow || tok == wlNameLow || tok == wlIDLow {
			continue
		}
		if _, ok := knownNICs[tok]; ok {
			addRequested(tok)
		}
	}

	canonicalRequested := make([]string, 0, len(requested))
	for _, req := range requested {
		canonical, ok := knownNICs[req]
		if !ok {
			return nil, knownNICs, onlyNIC, fmt.Errorf("update nic %q not found on existing workload %q", req, wl.Name)
		}
		canonicalRequested = append(canonicalRequested, canonical)
	}
	return canonicalRequested, knownNICs, onlyNIC, nil
}

func resolveUpdateNICName(clause, target string, wl *WorkloadContext, tctx *TenantContext, extraSubnets ...string) (string, error) {
	explicit, knownNICs, onlyNIC, err := extractExplicitPromptNICs(clause, target, wl, tctx, extraSubnets...)
	if err != nil {
		return "", err
	}
	if len(explicit) > 1 {
		return "", fmt.Errorf("ambiguous nic target for %q: %s", wl.Name, strings.Join(explicit, ", "))
	}
	if len(explicit) == 1 {
		return explicit[0], nil
	}
	if len(knownNICs) > 1 {
		return "", fmt.Errorf("ambiguous subnet rewire for multi-nic workload %q: specify an explicit nic_name", wl.Name)
	}
	return onlyNIC, nil
}
