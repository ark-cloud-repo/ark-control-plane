package jevbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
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

type WorkloadContext struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	SubnetID  string `json:"subnet_id,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
	Status    string `json:"status,omitempty"`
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
	OperationID string         `json:"operation_id"`
	Action      string         `json:"action"`
	Kind        string         `json:"kind"`
	TenantID    string         `json:"tenant_id"`
	TargetName  string         `json:"target_name"`
	Spec        map[string]any `json:"spec"`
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

func NewClient(endpoint string) *Client {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed != "" && !strings.HasSuffix(trimmed, "/mcp") {
		trimmed = strings.TrimRight(trimmed, "/") + "/mcp"
	}
	return &Client{
		endpoint:   trimmed,
		httpClient: &http.Client{Timeout: defaultTimeout},
	}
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
		var subID, ipAddr string
		if w.Spec != nil && len(w.Spec.Nics) > 0 {
			subID = w.Spec.Nics[0].SubnetId
			ipAddr = w.Spec.Nics[0].IpAddress
		}
		tctx.Workloads = append(tctx.Workloads, WorkloadContext{
			ID:        w.Id,
			Name:      w.Name,
			Kind:      w.Kind.String(),
			SubnetID:  subID,
			IPAddress: ipAddr,
			Status:    w.Status.String(),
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
			return res, nil
		}
		if errors.Is(err, ErrBlockedResource) || errors.Is(err, ErrTooManyOperations) {
			return nil, err
		}
		fallbackReason = err.Error()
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

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai-jev-mcp returned HTTP %d", httpResp.StatusCode)
	}

	var rpcResp mcpRPCResponse
	if err := json.NewDecoder(httpResp.Body).Decode(&rpcResp); err != nil {
		return nil, fmt.Errorf("decode ai-jev-mcp rpc: %w", err)
	}
	if rpcResp.Error != nil {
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
		return nil, errors.New(msg)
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
		return nil, errors.New("ai-jev-mcp produced zero operations")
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
			return nil, fmt.Errorf("operation[%d]: %w", i, err)
		}
		kind, err := parseAllowedKind(item.Kind)
		if err != nil {
			return nil, fmt.Errorf("operation[%d]: %w", i, err)
		}
		target := strings.ToLower(strings.TrimSpace(item.TargetName))
		if !reDNS1123.MatchString(target) {
			return nil, fmt.Errorf("operation[%d]: invalid target_name %q", i, item.TargetName)
		}
		opID := strings.TrimSpace(item.OperationID)
		if opID == "" {
			opID = fmt.Sprintf("jev-op-%02d", i+1)
		}
		specMap := item.Spec
		if specMap == nil {
			specMap = map[string]any{}
		}
		if _, hasID := specMap["id"]; !hasID {
			specMap["id"] = target
		}
		specStruct, err := structpb.NewStruct(NormalizeStructMap(specMap))
		if err != nil {
			return nil, fmt.Errorf("operation[%d] spec: %w", i, err)
		}
		ops = append(ops, &arkv1.TransactionOperation{
			OperationId: opID,
			Action:      action,
			Kind:        kind,
			TenantId:    tenant,
			TargetName:  target,
			Spec:        specStruct,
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
	}

	batchVPC := ""
	batchSubnet := ""
	batchSubnetCIDR := ""
	ops := make([]*arkv1.TransactionOperation, 0, len(clauses))

	for idx, clause := range clauses {
		op, err := compileClause(idx+1, clause, tenant, tctx, &batchVPC, &batchSubnet, &batchSubnetCIDR, usedIPs)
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
		targetSpec = op.Spec.AsMap()
	}
	currentSpec := currentResourceSpec(store, op.TenantId, op.Kind, op.TargetName)
	return gitengine.ComputeSpecDeltas(currentSpec, targetSpec)
}

func currentResourceSpec(store *cache.Store, tenant string, kind arkv1.ResourceKind, name string) map[string]any {
	if store == nil {
		return nil
	}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		w, ok := store.GetWorkload(tenant, name)
		if !ok || w.Spec == nil {
			return nil
		}
		nics := make([]any, 0, len(w.Spec.Nics))
		for _, n := range w.Spec.Nics {
			nics = append(nics, map[string]any{
				"nic_name":    n.NicName,
				"subnet_id":   n.SubnetId,
				"ip_address":  n.IpAddress,
				"floating_ip": n.FloatingIp,
				"vlan_id":     n.VlanId,
			})
		}
		return map[string]any{
			"id":         w.Name,
			"vcpu":       w.Spec.Vcpu,
			"memory_mib": w.Spec.MemoryMib,
			"image_ref":  w.Spec.ImageRef,
			"node_name":  w.NodeName,
			"nics":       nics,
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		v, ok := store.GetVpc(tenant, name)
		if !ok {
			return nil
		}
		return map[string]any{
			"id":          v.Name,
			"cidr_block":  v.CidrBlock,
			"router_name": v.RouterName,
			"vni":         v.Vni,
			"mtu":         v.Mtu,
		}
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		s, ok := store.GetSubnet(tenant, name)
		if !ok {
			return nil
		}
		return map[string]any{
			"id":           s.Name,
			"vpc_id":       s.VpcId,
			"cidr_block":   s.CidrBlock,
			"gateway_ip":   s.GatewayIp,
			"vlan_id":      s.VlanId,
			"nat_outgoing": s.NatOutgoing,
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		v, ok := store.GetVolume(tenant, name)
		if !ok {
			return nil
		}
		return map[string]any{
			"id":        v.Name,
			"pool_name": v.PoolName,
			"size_gib":  v.SizeGib,
		}
	default:
		return nil
	}
}

func compileClause(
	idx int,
	clause string,
	tenant string,
	tctx *TenantContext,
	batchVPC *string,
	batchSubnet *string,
	batchSubnetCIDR *string,
	usedIPs map[string]bool,
) (*arkv1.TransactionOperation, error) {
	lower := strings.ToLower(clause)
	action := detectAction(lower)
	kind := detectKind(lower)
	target := extractTargetName(clause, kind, idx)

	spec := map[string]any{"id": target}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		cidr := pickCIDR(clause, "10.60.0.0/16")
		*batchVPC = target
		spec["cidr_block"] = cidr
		spec["router_name"] = "ovn-cluster-router"
		spec["mtu"] = int64(1400)
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		cidr := pickCIDR(clause, "10.60.1.0/24")
		gw := gatewayFromCIDR(cidr)
		vpcID := pickVPC(tctx, *batchVPC)
		*batchSubnet = target
		*batchSubnetCIDR = cidr
		if gw != "" {
			usedIPs[gw] = true
		}
		spec["vpc_id"] = vpcID
		spec["cidr_block"] = cidr
		spec["gateway_ip"] = gw
		spec["vlan_id"] = parseVLAN(clause, 100+uint32(idx))
		spec["nat_outgoing"] = true
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		vcpu, memMiB, sizeGiB := parseComputeSizing(clause)
		subID, subCIDR := pickSubnet(tctx, *batchSubnet, *batchSubnetCIDR)
		ipAddr := pickClauseIP(clause)
		if ipAddr == "" {
			if subID == *batchSubnet && subCIDR != "" {
				ipAddr = allocateFreeIP(subCIDR, usedIPs)
			} else if tctx != nil {
				for _, s := range tctx.Subnets {
					if s.ID == subID && s.NextFreeIP != "" && !usedIPs[s.NextFreeIP] {
						ipAddr = s.NextFreeIP
						break
					}
				}
				if ipAddr == "" {
					ipAddr = allocateFreeIP(subCIDR, usedIPs)
				}
			}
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
		spec["node_name"] = "ark-node-01"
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
		_, _, sizeGiB := parseComputeSizing(clause)
		spec["size_gib"] = sizeGiB
		spec["pool_name"] = defaultPoolName(tctx)
		spec["access_mode"] = "ReadWriteOnce"
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		spec["nic_name"] = "eth0"
		spec["workload_id"] = target
		if ip := pickClauseIP(clause); ip != "" {
			spec["floating_ip"] = ip
		} else {
			spec["floating_ip"] = "203.0.113.50"
		}
	}

	specStruct, err := structpb.NewStruct(spec)
	if err != nil {
		return nil, err
	}
	return &arkv1.TransactionOperation{
		OperationId: fmt.Sprintf("jev-op-%02d", idx),
		Action:      action,
		Kind:        kind,
		TenantId:    tenant,
		TargetName:  target,
		Spec:        specStruct,
	}, nil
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
	case containsAny(lower, "subnet", "서브넷"):
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET
	case containsAny(lower, "vpc", "virtual network", "가상망"):
		return arkv1.ResourceKind_RESOURCE_KIND_VPC
	case containsAny(lower, "floating ip", "floating-ip", "fip", "유동 ip"):
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP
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

func pickVPC(tctx *TenantContext, batchVPC string) string {
	if batchVPC != "" {
		return batchVPC
	}
	if tctx != nil && len(tctx.VPCs) > 0 {
		return tctx.VPCs[0].ID
	}
	return "vpc-main"
}

func pickSubnet(tctx *TenantContext, batchSubnet, batchCIDR string) (string, string) {
	if batchSubnet != "" {
		return batchSubnet, batchCIDR
	}
	if tctx != nil && len(tctx.Subnets) > 0 {
		return tctx.Subnets[0].ID, tctx.Subnets[0].CIDRBlock
	}
	return "subnet-app", "10.20.1.0/24"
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
