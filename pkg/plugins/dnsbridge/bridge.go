package dnsbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	PluginID             = "ext-dns-dhcp"
	AuthSecretKey        = "EXT_DNS_DHCP_AUTH_TOKEN"
	DefaultZone          = "prod.ark.internal"
	DefaultTTLSeconds    = uint32(3600)
	DefaultDebounceDelay = 500 * time.Millisecond
)

var (
	ErrPluginNotActive = errors.New("EXT_DNS_DHCP_PLUGIN_NOT_ACTIVE")
	reNonDNSLabel      = regexp.MustCompile(`[^a-z0-9-]+`)
)

type WireLeaseRecord struct {
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	SubnetCIDR string `json:"subnetCidr"`
	Gateway    string `json:"gateway,omitempty"`
	SubnetID   int    `json:"subnetId,omitempty"`
	TTL        uint32 `json:"ttl,omitempty"`
}

type WireSyncRequest struct {
	Zone       string            `json:"zone"`
	Serial     uint32            `json:"serial,omitempty"`
	DefaultTTL uint32            `json:"defaultTtl,omitempty"`
	Leases     []WireLeaseRecord `json:"leases"`
}

type WireTargetStatus struct {
	Target     string `json:"target"`
	Configured bool   `json:"configured,omitempty"`
	Synced     bool   `json:"synced"`
	Code       int    `json:"code,omitempty"`
	Message    string `json:"message,omitempty"`
}

type WireSyncStatus struct {
	Zone         string             `json:"zone"`
	LeaseCount   int                `json:"leaseCount"`
	LastSerial   uint32             `json:"lastSerial"`
	Targets      []WireTargetStatus `json:"targets"`
	LastSyncedAt *time.Time         `json:"lastSyncedAt,omitempty"`
	LastError    string             `json:"lastError,omitempty"`
}

type WireSyncReport struct {
	Zone         string             `json:"zone"`
	Serial       uint32             `json:"serial,omitempty"`
	LeaseCount   int                `json:"leaseCount"`
	KeaConfig    json.RawMessage    `json:"keaConfig"`
	CoreDNSZone  string             `json:"coreDnsZone"`
	PowerDNSBody json.RawMessage    `json:"powerDnsBody"`
	Targets      []WireTargetStatus `json:"targets"`
}

type Bridge struct {
	store      *cache.Store
	pluginMgr  *plugins.Manager
	httpClient *http.Client
	debounce   time.Duration
	mu         sync.Mutex
	timers     map[string]*time.Timer
	bgCtx      context.Context
}

type BridgeOptions struct {
	Store     *cache.Store
	PluginMgr *plugins.Manager
	Debounce  time.Duration
	Context   context.Context
}

func NewBridge(opts BridgeOptions) *Bridge {
	deb := opts.Debounce
	if deb <= 0 {
		deb = DefaultDebounceDelay
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	return &Bridge{
		store:     opts.Store,
		pluginMgr: opts.PluginMgr,
		debounce:  deb,
		bgCtx:     ctx,
		timers:    make(map[string]*time.Timer),
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func sanitizeHostname(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	cleaned := reNonDNSLabel.ReplaceAllString(lower, "-")
	cleaned = strings.Trim(cleaned, "-")
	if len(cleaned) > 63 {
		cleaned = strings.TrimRight(cleaned[:63], "-")
	}
	return cleaned
}

func BuildTenantLeaseSnapshot(
	store *cache.Store,
	tenantID, subnetFilter, zoneOverride, defaultDomain string,
	defaultTTL uint32,
) (string, []*arkv1.DnsDhcpLeaseEntry, []WireLeaseRecord) {
	zone := strings.TrimSpace(zoneOverride)
	if zone == "" {
		zone = strings.TrimSpace(defaultDomain)
	}
	if zone == "" {
		zone = DefaultZone
	}
	if defaultTTL == 0 {
		defaultTTL = DefaultTTLSeconds
	}
	if store == nil {
		return zone, nil, nil
	}

	normTenant := ""
	if trimmed := strings.TrimSpace(tenantID); trimmed != "" {
		normTenant = adapters.NormalizeTenant(trimmed)
	}
	subnets := store.ListSubnets(normTenant, "")
	sort.Slice(subnets, func(i, j int) bool {
		return subnets[i].GetId() < subnets[j].GetId()
	})
	subnetByID := make(map[string]*arkv1.Subnet, len(subnets))
	subnetNumByID := make(map[string]int, len(subnets))
	for i, s := range subnets {
		if s == nil {
			continue
		}
		subnetByID[s.Id] = s
		if s.VlanId > 0 {
			subnetNumByID[s.Id] = int(s.VlanId)
		} else {
			subnetNumByID[s.Id] = i + 1
		}
	}

	workloads := store.ListWorkloads(normTenant, arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "")
	sort.Slice(workloads, func(i, j int) bool {
		return workloads[i].GetId() < workloads[j].GetId()
	})

	type leasePair struct {
		proto *arkv1.DnsDhcpLeaseEntry
		wire  WireLeaseRecord
	}
	var pairs []leasePair
	seenIP := make(map[string]bool)
	for _, w := range workloads {
		if w == nil || w.Spec == nil {
			continue
		}
		multiNIC := len(w.Spec.Nics) > 1
		for idx, nic := range w.Spec.Nics {
			if nic == nil {
				continue
			}
			if subnetFilter != "" && nic.SubnetId != subnetFilter {
				continue
			}
			ipStr := strings.TrimSpace(nic.IpAddress)
			macStr := strings.TrimSpace(nic.MacAddress)
			if ipStr == "" || macStr == "" || seenIP[ipStr] {
				continue
			}
			addr, err := netip.ParseAddr(ipStr)
			if err != nil || !addr.Is4() {
				continue
			}
			sub := subnetByID[nic.SubnetId]
			cidr := ""
			gw := ""
			subNum := 0
			if sub != nil {
				cidr = strings.TrimSpace(sub.CidrBlock)
				gw = strings.TrimSpace(sub.GatewayIp)
				subNum = subnetNumByID[sub.Id]
			}
			if cidr == "" {
				continue
			}
			if subNum <= 0 {
				subNum = idx + 1
			}
			base := w.Name
			if base == "" {
				base = w.Id
			}
			host := sanitizeHostname(base)
			if multiNIC && strings.TrimSpace(nic.NicName) != "" {
				host = sanitizeHostname(base + "-" + nic.NicName)
			}
			if host == "" {
				continue
			}
			seenIP[ipStr] = true
			pairs = append(pairs, leasePair{
				proto: &arkv1.DnsDhcpLeaseEntry{
					Hostname:   host,
					IpAddress:  ipStr,
					MacAddress: strings.ToLower(macStr),
					SubnetId:   nic.SubnetId,
					SubnetCidr: cidr,
					GatewayIp:  gw,
					TtlSeconds: defaultTTL,
					WorkloadId: w.Id,
				},
				wire: WireLeaseRecord{
					Hostname:   host,
					IP:         ipStr,
					MAC:        strings.ToLower(macStr),
					SubnetCIDR: cidr,
					Gateway:    gw,
					SubnetID:   subNum,
					TTL:        defaultTTL,
				},
			})
		}
	}

	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].wire.SubnetID != pairs[j].wire.SubnetID {
			return pairs[i].wire.SubnetID < pairs[j].wire.SubnetID
		}
		if pairs[i].wire.IP != pairs[j].wire.IP {
			return pairs[i].wire.IP < pairs[j].wire.IP
		}
		return pairs[i].wire.Hostname < pairs[j].wire.Hostname
	})

	protoOut := make([]*arkv1.DnsDhcpLeaseEntry, len(pairs))
	wireOut := make([]WireLeaseRecord, len(pairs))
	for i, p := range pairs {
		protoOut[i] = p.proto
		wireOut[i] = p.wire
	}
	return zone, protoOut, wireOut
}

func (b *Bridge) defaultDomainAndTTL() (string, uint32) {
	domain := DefaultZone
	ttl := DefaultTTLSeconds
	if b.store != nil {
		if p, ok := b.store.GetPlugin(PluginID); ok && p != nil && strings.TrimSpace(p.ConfigJson) != "" {
			var cfg map[string]any
			if err := json.Unmarshal([]byte(p.ConfigJson), &cfg); err == nil {
				if d, ok := cfg["domain"].(string); ok && strings.TrimSpace(d) != "" {
					domain = strings.TrimSpace(d)
				} else if d, ok := cfg["corednsZone"].(string); ok && strings.TrimSpace(d) != "" {
					domain = strings.TrimSpace(d)
				}
				if rawTTL, ok := cfg["leaseSeconds"].(float64); ok && rawTTL > 0 {
					ttl = uint32(rawTTL)
				}
			}
		}
	}
	return domain, ttl
}

func (b *Bridge) endpoint(ctx context.Context) (string, string, error) {
	if b.pluginMgr == nil {
		return "", "", ErrPluginNotActive
	}
	ep, tok, active := b.pluginMgr.ActivePluginEndpoint(ctx, PluginID, plugins.DefaultExtDnsDhcpEndpoint, AuthSecretKey)
	if !active {
		return "", "", ErrPluginNotActive
	}
	return strings.TrimRight(ep, "/"), tok, nil
}

func (b *Bridge) GetStatus(ctx context.Context) (*arkv1.GetDnsDhcpStatusResponse, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	var st WireSyncStatus
	if err := b.doJSON(ctx, http.MethodGet, ep+"/status", tok, nil, &st); err != nil {
		return nil, err
	}
	resp := &arkv1.GetDnsDhcpStatusResponse{
		Zone:       st.Zone,
		LeaseCount: uint32(st.LeaseCount),
		LastSerial: st.LastSerial,
		Targets:    convertTargets(st.Targets),
		LastError:  st.LastError,
	}
	if st.LastSyncedAt != nil && !st.LastSyncedAt.IsZero() {
		resp.LastSyncedAt = timestamppb.New(*st.LastSyncedAt)
	}
	return resp, nil
}

func (b *Bridge) Preview(ctx context.Context, req *arkv1.PreviewDnsDhcpSyncRequest) (*arkv1.PreviewDnsDhcpSyncResponse, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	defDomain, defTTL := b.defaultDomainAndTTL()
	zone, protoLeases, wireLeases := BuildTenantLeaseSnapshot(b.store, req.GetTenantId(), req.GetSubnetId(), req.GetZoneOverride(), defDomain, defTTL)
	var report WireSyncReport
	if err := b.doJSON(ctx, http.MethodPost, ep+"/preview", tok, WireSyncRequest{
		Zone:       zone,
		DefaultTTL: defTTL,
		Leases:     wireLeases,
	}, &report); err != nil {
		return nil, err
	}
	return &arkv1.PreviewDnsDhcpSyncResponse{
		Zone:               report.Zone,
		Serial:             report.Serial,
		Leases:             protoLeases,
		KeaConfigJson:      string(report.KeaConfig),
		CorednsZone:        report.CoreDNSZone,
		PowerdnsRrsetsJson: string(report.PowerDNSBody),
	}, nil
}

func (b *Bridge) Sync(ctx context.Context, req *arkv1.TriggerDnsDhcpSyncRequest) (*arkv1.TriggerDnsDhcpSyncResponse, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	defDomain, defTTL := b.defaultDomainAndTTL()
	zone, _, wireLeases := BuildTenantLeaseSnapshot(b.store, req.GetTenantId(), req.GetSubnetId(), req.GetZoneOverride(), defDomain, defTTL)
	var report WireSyncReport
	if err := b.doJSON(ctx, http.MethodPost, ep+"/sync", tok, WireSyncRequest{
		Zone:       zone,
		DefaultTTL: defTTL,
		Leases:     wireLeases,
	}, &report); err != nil {
		return nil, err
	}
	return &arkv1.TriggerDnsDhcpSyncResponse{
		Zone:       report.Zone,
		Serial:     report.Serial,
		LeaseCount: uint32(report.LeaseCount),
		Targets:    convertTargets(report.Targets),
		SyncedAt:   timestamppb.Now(),
	}, nil
}

func (b *Bridge) TriggerAutoSyncDebounced(tenantID string) {
	if b == nil || b.pluginMgr == nil || !b.pluginMgr.IsPluginActive(PluginID) {
		return
	}
	key := adapters.NormalizeTenant(tenantID)
	if key == "" {
		key = "default"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing, ok := b.timers[key]; ok {
		existing.Stop()
	}
	b.timers[key] = time.AfterFunc(b.debounce, func() {
		ctx, cancel := context.WithTimeout(b.bgCtx, 15*time.Second)
		defer cancel()
		if _, err := b.Sync(ctx, &arkv1.TriggerDnsDhcpSyncRequest{TenantId: key}); err != nil && !errors.Is(err, ErrPluginNotActive) {
			log.Printf("ext-dns-dhcp auto-sync tenant=%s failed: %v", key, err)
		}
	})
}

func (b *Bridge) doJSON(ctx context.Context, method, targetURL, token string, body any, dst any) error {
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
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("ext-dns-dhcp request failed: %w", err)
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
		return fmt.Errorf("ext-dns-dhcp error (%d): %s", resp.StatusCode, msg)
	}
	if dst != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, dst); err != nil {
			return fmt.Errorf("decode ext-dns-dhcp response: %w", err)
		}
	}
	return nil
}

func convertTargets(in []WireTargetStatus) []*arkv1.DnsDhcpTargetStatus {
	out := make([]*arkv1.DnsDhcpTargetStatus, 0, len(in))
	for _, t := range in {
		out = append(out, &arkv1.DnsDhcpTargetStatus{
			Target:     t.Target,
			Configured: t.Configured,
			Synced:     t.Synced,
			StatusCode: uint32(t.Code),
			Message:    t.Message,
		})
	}
	return out
}
