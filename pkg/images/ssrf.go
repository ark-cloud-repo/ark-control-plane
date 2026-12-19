package images

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const MaxRedirectHops = 5

type IPClass string

const (
	IPClassBlocked    IPClass = "MetadataOrClusterInternal"
	IPClassPrivateLAN IPClass = "PrivateLAN"
	IPClassPublic     IPClass = "PublicHTTPS"
)

var (
	ErrSSRFBlockedTarget     = errors.New("SSRF_BLOCKED_TARGET")
	ErrSSRFTooManyRedirects  = errors.New("SSRF_TOO_MANY_REDIRECTS")
	ErrInvalidImageURL       = errors.New("INVALID_IMAGE_URL")
	ErrPrivateLANDisallowed  = errors.New("SSRF_PRIVATE_LAN_DISABLED")
	ErrHTTPDowngradeRejected = errors.New("SSRF_HTTP_NOT_ALLOWED")
)

type SSRFPolicy struct {
	AllowPrivateLAN       bool
	AllowHTTP             bool
	AllowedCIDRs          []*net.IPNet
	RequireClusterNodeIPs bool
	ClusterNodeIPsSynced  func() bool
	ClusterNodeIPs        func() []net.IP
	LookupIPAddr          func(context.Context, string) ([]net.IPAddr, error)
	DialContext           func(context.Context, string, string) (net.Conn, error)
}

var (
	tier0Prefixes = mustParsePrefixes(
		"169.254.0.0/16",
		"fe80::/10",
		"127.0.0.0/8",
		"::1/128",
		"0.0.0.0/8",
		"224.0.0.0/4",
		"ff00::/8",
		"10.244.0.0/16",
		"10.96.0.0/12",
		"100.64.0.0/16",
		"::/128",
	)
	tier1Prefixes = mustParsePrefixes(
		"192.168.0.0/16",
		"172.16.0.0/12",
		"10.0.0.0/8",
		"fc00::/7",
	)
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		out = append(out, netip.MustParsePrefix(item))
	}
	return out
}

func SanitizeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func ParseAllowedCIDRs(csv string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(csv, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		_, cidr, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

func isForbiddenHostName(host string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return true
	}
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if strings.HasSuffix(lower, ".cluster.local") || strings.HasSuffix(lower, ".svc") {
		return true
	}
	return false
}

func ValidateURLSyntaxAndScheme(rawURL string, policy SSRFPolicy) (*url.URL, string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: source_url is required", ErrInvalidImageURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("%w: malformed source_url", ErrInvalidImageURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !policy.AllowHTTP {
			return nil, "", fmt.Errorf("%w: http:// URLs require --image-import-allow-http=true", ErrHTTPDowngradeRejected)
		}
	default:
		return nil, "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidImageURL, u.Scheme)
	}
	host := u.Hostname()
	if isForbiddenHostName(host) {
		return nil, "", fmt.Errorf("%w: host %q is cluster-internal or loopback", ErrSSRFBlockedTarget, host)
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return u, port, nil
}

func isAllowedPrivatePort(port string) bool {
	switch port {
	case "80", "443", "8000", "8080", "8443":
		return true
	default:
		return false
	}
}

func ClassifyIP(ip net.IP, clusterNodeIPs []net.IP) IPClass {
	if ip == nil {
		return IPClassBlocked
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return IPClassBlocked
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return IPClassBlocked
	}
	for _, nodeIP := range clusterNodeIPs {
		if nodeIP == nil {
			continue
		}
		if nv4 := nodeIP.To4(); nv4 != nil {
			nodeIP = nv4
		}
		if nAddr, ok := netip.AddrFromSlice(nodeIP); ok && nAddr.Unmap() == addr {
			return IPClassBlocked
		}
	}
	for _, pfx := range tier0Prefixes {
		if pfx.Contains(addr) {
			return IPClassBlocked
		}
	}
	for _, pfx := range tier1Prefixes {
		if pfx.Contains(addr) {
			return IPClassPrivateLAN
		}
	}
	if !addr.IsGlobalUnicast() {
		return IPClassBlocked
	}
	return IPClassPublic
}

func isCIDRAllowed(ip net.IP, cidrs []*net.IPNet) bool {
	for _, c := range cidrs {
		if c != nil && c.Contains(ip) {
			return true
		}
	}
	return false
}

func validateTargetIPAndPort(ip net.IP, port string, policy SSRFPolicy) (IPClass, error) {
	var nodeIPs []net.IP
	if policy.ClusterNodeIPs != nil {
		nodeIPs = policy.ClusterNodeIPs()
	}
	if policy.RequireClusterNodeIPs {
		if policy.ClusterNodeIPsSynced == nil || !policy.ClusterNodeIPsSynced() || len(nodeIPs) == 0 {
			return IPClassBlocked, fmt.Errorf("%w: cluster node IP list is not synced", ErrSSRFBlockedTarget)
		}
	}
	cls := ClassifyIP(ip, nodeIPs)
	switch cls {
	case IPClassBlocked:
		return cls, fmt.Errorf("%w: target IP %s is in Tier 0 blocked range", ErrSSRFBlockedTarget, ip.String())
	case IPClassPrivateLAN:
		if !policy.AllowPrivateLAN && !isCIDRAllowed(ip, policy.AllowedCIDRs) {
			return cls, fmt.Errorf("%w: private LAN target %s requires homelab LAN import enabled", ErrPrivateLANDisallowed, ip.String())
		}
		if !isAllowedPrivatePort(port) {
			return IPClassBlocked, fmt.Errorf("%w: port %s is not allowed for private LAN image import", ErrSSRFBlockedTarget, port)
		}
		return cls, nil
	default:
		if pNum, err := strconv.Atoi(port); err != nil || pNum <= 0 || pNum > 65535 {
			return IPClassBlocked, fmt.Errorf("%w: invalid target port %q", ErrSSRFBlockedTarget, port)
		}
		return cls, nil
	}
}

type verifiedIPCandidate struct {
	ip    net.IP
	class IPClass
}

func validateAndOrderIPAddrs(addrs []net.IPAddr, port string, policy SSRFPolicy) ([]verifiedIPCandidate, IPClass, error) {
	var v4Candidates []verifiedIPCandidate
	var v6Candidates []verifiedIPCandidate
	seen := make(map[string]struct{}, len(addrs))
	for _, item := range addrs {
		cls, vErr := validateTargetIPAndPort(item.IP, port, policy)
		if vErr != nil {
			return nil, cls, vErr
		}
		key := item.IP.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		cand := verifiedIPCandidate{ip: item.IP, class: cls}
		if item.IP.To4() != nil {
			v4Candidates = append(v4Candidates, cand)
		} else {
			v6Candidates = append(v6Candidates, cand)
		}
	}
	candidates := append(v4Candidates, v6Candidates...)
	if len(candidates) == 0 {
		return nil, IPClassBlocked, fmt.Errorf("%w: DNS lookup returned zero usable addresses", ErrSSRFBlockedTarget)
	}
	return candidates, candidates[0].class, nil
}

func ResolveAndSelectPinnedIP(ctx context.Context, rawURL string, policy SSRFPolicy) (net.IP, string, IPClass, error) {
	u, port, err := ValidateURLSyntaxAndScheme(rawURL, policy)
	if err != nil {
		return nil, "", IPClassBlocked, err
	}
	host := u.Hostname()
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		cls, vErr := validateTargetIPAndPort(parsedIP, port, policy)
		if vErr != nil {
			return nil, "", cls, vErr
		}
		return parsedIP, port, cls, nil
	}
	lookup := policy.LookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, "", IPClassBlocked, fmt.Errorf("%w: DNS resolution failed for %s", ErrSSRFBlockedTarget, host)
	}
	candidates, firstClass, err := validateAndOrderIPAddrs(addrs, port, policy)
	if err != nil {
		return nil, "", firstClass, err
	}
	return candidates[0].ip, port, firstClass, nil
}

func NewPinnedHTTPClient(policy SSRFPolicy, timeout time.Duration, onHop func(IPClass)) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid dial address %q", ErrSSRFBlockedTarget, addr)
			}
			if isForbiddenHostName(host) {
				return nil, fmt.Errorf("%w: host %q is forbidden", ErrSSRFBlockedTarget, host)
			}
			var candidates []verifiedIPCandidate
			if parsedIP := net.ParseIP(host); parsedIP != nil {
				cls, vErr := validateTargetIPAndPort(parsedIP, port, policy)
				if vErr != nil {
					if onHop != nil {
						onHop(cls)
					}
					return nil, vErr
				}
				candidates = []verifiedIPCandidate{{ip: parsedIP, class: cls}}
			} else {
				lookup := policy.LookupIPAddr
				if lookup == nil {
					lookup = net.DefaultResolver.LookupIPAddr
				}
				addrs, lErr := lookup(ctx, host)
				if lErr != nil || len(addrs) == 0 {
					return nil, fmt.Errorf("%w: DNS lookup failed for %s", ErrSSRFBlockedTarget, host)
				}
				var firstClass IPClass
				var vErr error
				candidates, firstClass, vErr = validateAndOrderIPAddrs(addrs, port, policy)
				if vErr != nil {
					if onHop != nil {
						onHop(firstClass)
					}
					return nil, vErr
				}
			}
			if onHop != nil {
				onHop(candidates[0].class)
			}
			// SAFETY: Dial the verified IP literal directly so DNS rebinding cannot occur between check and connect.
			var lastErr error
			for _, cand := range candidates {
				targetAddr := net.JoinHostPort(cand.ip.String(), port)
				var conn net.Conn
				var dErr error
				if policy.DialContext != nil {
					conn, dErr = policy.DialContext(ctx, network, targetAddr)
				} else {
					conn, dErr = dialer.DialContext(ctx, network, targetAddr)
				}
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
			return nil, lastErr
		},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirectHops {
				return fmt.Errorf("%w: exceeded %d HTTP redirects", ErrSSRFTooManyRedirects, MaxRedirectHops)
			}
			u, port, err := ValidateURLSyntaxAndScheme(req.URL.String(), policy)
			if err != nil {
				return err
			}
			if parsedIP := net.ParseIP(u.Hostname()); parsedIP != nil {
				if cls, vErr := validateTargetIPAndPort(parsedIP, port, policy); vErr != nil {
					if onHop != nil {
						onHop(cls)
					}
					return vErr
				}
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") && !policy.AllowHTTP {
					return fmt.Errorf("%w: https->http redirect blocked", ErrHTTPDowngradeRejected)
				}
				if !strings.EqualFold(prev.Host, req.URL.Host) || !strings.EqualFold(prev.Scheme, req.URL.Scheme) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
				}
			}
			return nil
		},
	}
}
