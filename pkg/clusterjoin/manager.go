package clusterjoin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

const (
	DefaultTokenTTL       = 15 * time.Minute
	MaxTokenTTL           = time.Hour
	TalosInstallerImage   = "factory.talos.dev/installer/6138299986fa7b8ca368b0463fb1bbf0625ab9a7e24ec29bb4c13c54b95b2bce:v1.9.5"
	DefaultJoinEndpoint   = "https://ark-control-plane.ark-system.svc:6443"
	DefaultPublicJoinBase = "https://ark-control-plane.ark-system.svc:8443"
)

var (
	ErrInvalidToken   = errors.New("invalid or already used join token")
	ErrTokenExpired   = errors.New("join token expired")
	ErrInvalidRequest = errors.New("invalid join request")
	hostnamePattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	diskPathPattern   = regexp.MustCompile(`^/dev/[a-zA-Z0-9/_-]+$`)
)

type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			if item := strings.TrimSpace(v); item != "" {
				out = append(out, item)
			}
		}
		*s = out
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	parts := strings.Split(single, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if item := strings.TrimSpace(p); item != "" {
			out = append(out, item)
		}
	}
	*s = out
	return nil
}

type JoinExchangeRequest struct {
	Token    string     `json:"token"`
	Hostname string     `json:"hostname"`
	Role     string     `json:"role,omitempty"`
	IpCidr   string     `json:"ip_cidr,omitempty"`
	Gateway  string     `json:"gateway,omitempty"`
	Dns      StringList `json:"dns,omitempty"`
	Disk     string     `json:"disk,omitempty"`
}

type JoinExchangeResponse struct {
	MachineConfigYAML string `json:"machine_config_yaml"`
	Role              string `json:"role"`
	ClusterEndpoint   string `json:"cluster_endpoint"`
	CAFingerprint     string `json:"ca_fingerprint,omitempty"`
}

type tokenEntry struct {
	role      arkv1.NodeJoinRole
	hint      string
	expiresAt time.Time
}

type Manager struct {
	mu              sync.Mutex
	tokens          map[string]tokenEntry
	clusterEndpoint string
	publicJoinURL   string
	caFingerprint   string
	nowFn           func() time.Time
}

func NewManager(clusterEndpoint, publicJoinURL, caFingerprint string) *Manager {
	ep := strings.TrimRight(strings.TrimSpace(clusterEndpoint), "/")
	if ep == "" {
		ep = DefaultJoinEndpoint
	}
	pub := strings.TrimRight(strings.TrimSpace(publicJoinURL), "/")
	if pub == "" {
		pub = DefaultPublicJoinBase
	}
	return &Manager{
		tokens:          make(map[string]tokenEntry),
		clusterEndpoint: ep,
		publicJoinURL:   pub,
		caFingerprint:   strings.TrimSpace(caFingerprint),
		nowFn:           func() time.Time { return time.Now().UTC() },
	}
}

func (m *Manager) SetEndpoints(clusterEndpoint, publicJoinURL string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ep := strings.TrimRight(strings.TrimSpace(clusterEndpoint), "/"); ep != "" {
		m.clusterEndpoint = ep
	}
	if pub := strings.TrimRight(strings.TrimSpace(publicJoinURL), "/"); pub != "" {
		m.publicJoinURL = pub
	}
}

func (m *Manager) CreateToken(role arkv1.NodeJoinRole, hint string, ttl time.Duration) (*arkv1.CreateJoinTokenResponse, error) {
	if role == arkv1.NodeJoinRole_NODE_JOIN_ROLE_UNSPECIFIED {
		role = arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY
	}
	if role != arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE &&
		role != arkv1.NodeJoinRole_NODE_JOIN_ROLE_MASTER_ONLY &&
		role != arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY {
		return nil, fmt.Errorf("%w: unsupported node join role %v", ErrInvalidRequest, role)
	}
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	if ttl > MaxTokenTTL {
		ttl = MaxTokenTTL
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate join token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	digest := hashToken(token)
	now := m.nowFn()
	expiresAt := now.Add(ttl)

	m.mu.Lock()
	m.pruneExpiredLocked(now)
	m.tokens[digest] = tokenEntry{
		role:      role,
		hint:      strings.TrimSpace(hint),
		expiresAt: expiresAt,
	}
	pubURL := m.publicJoinURL
	ep := m.clusterEndpoint
	m.mu.Unlock()

	return &arkv1.CreateJoinTokenResponse{
		Token:            token,
		JoinUrl:          pubURL + "/api/v1/cluster/join?token=" + token,
		ClusterEndpoint:  ep,
		Role:             role,
		ExpiresAtRfc3339: expiresAt.Format(time.RFC3339),
		CaFingerprint:    m.caFingerprint,
	}, nil
}

func (m *Manager) ExchangeToken(req JoinExchangeRequest) (*JoinExchangeResponse, error) {
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return nil, ErrInvalidToken
	}
	if err := validateExchangeFields(&req); err != nil {
		return nil, err
	}

	digest := hashToken(token)
	now := m.nowFn()

	m.mu.Lock()
	m.pruneExpiredLocked(now)
	entry, ok := m.tokens[digest]
	if !ok {
		m.mu.Unlock()
		return nil, ErrInvalidToken
	}
	if now.After(entry.expiresAt) {
		delete(m.tokens, digest)
		m.mu.Unlock()
		return nil, ErrTokenExpired
	}
	if req.Role != "" {
		parsedRole, err := parseRole(req.Role)
		if err != nil {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
		if parsedRole != entry.role {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: requested role %s does not match token role %s", ErrInvalidRequest, roleLabel(parsedRole), roleLabel(entry.role))
		}
	}
	delete(m.tokens, digest)
	ep := m.clusterEndpoint
	m.mu.Unlock()

	cfgYAML, err := buildTalosMachineConfig(entry.role, req, ep)
	if err != nil {
		return nil, err
	}

	return &JoinExchangeResponse{
		MachineConfigYAML: cfgYAML,
		Role:              roleLabel(entry.role),
		ClusterEndpoint:   ep,
		CAFingerprint:     m.caFingerprint,
	}, nil
}

func (m *Manager) pruneExpiredLocked(now time.Time) {
	for k, v := range m.tokens {
		if now.After(v.expiresAt) {
			delete(m.tokens, k)
		}
	}
}

func validateExchangeFields(req *JoinExchangeRequest) error {
	req.Hostname = strings.TrimSpace(req.Hostname)
	req.IpCidr = strings.TrimSpace(req.IpCidr)
	req.Gateway = strings.TrimSpace(req.Gateway)
	req.Disk = strings.TrimSpace(req.Disk)
	req.Role = strings.TrimSpace(req.Role)

	if !hostnamePattern.MatchString(req.Hostname) {
		return fmt.Errorf("%w: invalid hostname", ErrInvalidRequest)
	}
	if req.IpCidr != "" {
		if _, _, err := net.ParseCIDR(req.IpCidr); err != nil {
			return fmt.Errorf("%w: invalid ip_cidr: %v", ErrInvalidRequest, err)
		}
	}
	if req.Gateway != "" {
		if ip := net.ParseIP(req.Gateway); ip == nil {
			return fmt.Errorf("%w: invalid gateway ip", ErrInvalidRequest)
		}
	}
	for _, d := range req.Dns {
		if ip := net.ParseIP(strings.TrimSpace(d)); ip == nil {
			return fmt.Errorf("%w: invalid dns server ip %q", ErrInvalidRequest, d)
		}
	}
	if req.Disk != "" && !diskPathPattern.MatchString(req.Disk) {
		return fmt.Errorf("%w: invalid disk path", ErrInvalidRequest)
	}
	return nil
}

func parseRole(raw string) (arkv1.NodeJoinRole, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ALL_IN_ONE", "NODE_JOIN_ROLE_ALL_IN_ONE", "ALL-IN-ONE":
		return arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE, nil
	case "MASTER_ONLY", "NODE_JOIN_ROLE_MASTER_ONLY", "MASTER", "CONTROLPLANE":
		return arkv1.NodeJoinRole_NODE_JOIN_ROLE_MASTER_ONLY, nil
	case "WORKER_ONLY", "NODE_JOIN_ROLE_WORKER_ONLY", "WORKER":
		return arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY, nil
	default:
		return arkv1.NodeJoinRole_NODE_JOIN_ROLE_UNSPECIFIED, fmt.Errorf("unknown role %q", raw)
	}
}

func roleLabel(role arkv1.NodeJoinRole) string {
	switch role {
	case arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE:
		return "ALL_IN_ONE"
	case arkv1.NodeJoinRole_NODE_JOIN_ROLE_MASTER_ONLY:
		return "MASTER_ONLY"
	default:
		return "WORKER_ONLY"
	}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type talosMachineConfig struct {
	Version string       `yaml:"version"`
	Debug   bool         `yaml:"debug"`
	Persist bool         `yaml:"persist"`
	Machine talosMachine `yaml:"machine"`
	Cluster talosCluster `yaml:"cluster"`
}

type talosMachine struct {
	Type       string            `yaml:"type"`
	NodeLabels map[string]string `yaml:"nodeLabels,omitempty"`
	Install    talosInstall      `yaml:"install"`
	Network    talosNetwork      `yaml:"network"`
	Kubelet    talosKubelet      `yaml:"kubelet"`
}

type talosInstall struct {
	Disk         string             `yaml:"disk,omitempty"`
	DiskSelector *talosDiskSelector `yaml:"diskSelector,omitempty"`
	Image        string             `yaml:"image"`
	Wipe         bool               `yaml:"wipe"`
}

type talosDiskSelector struct {
	Size string `yaml:"size"`
}

type talosNetwork struct {
	Hostname    string              `yaml:"hostname"`
	Interfaces  []talosNetInterface `yaml:"interfaces"`
	Nameservers []string            `yaml:"nameservers,omitempty"`
}

type talosNetInterface struct {
	DeviceSelector talosDeviceSelector `yaml:"deviceSelector"`
	DHCP           bool                `yaml:"dhcp,omitempty"`
	Addresses      []string            `yaml:"addresses,omitempty"`
	Routes         []talosRoute        `yaml:"routes,omitempty"`
}

type talosDeviceSelector struct {
	Physical bool `yaml:"physical"`
}

type talosRoute struct {
	Network string `yaml:"network"`
	Gateway string `yaml:"gateway"`
}

type talosKubelet struct {
	ExtraMounts []talosExtraMount `yaml:"extraMounts"`
}

type talosExtraMount struct {
	Destination string   `yaml:"destination"`
	Type        string   `yaml:"type"`
	Source      string   `yaml:"source"`
	Options     []string `yaml:"options"`
}

type talosCluster struct {
	ControlPlane                   talosControlPlane   `yaml:"controlPlane"`
	Network                        talosClusterNetwork `yaml:"network"`
	AllowSchedulingOnControlPlanes *bool               `yaml:"allowSchedulingOnControlPlanes,omitempty"`
}

type talosControlPlane struct {
	Endpoint string `yaml:"endpoint"`
}

type talosClusterNetwork struct {
	CNI talosCNI `yaml:"cni"`
}

type talosCNI struct {
	Name string `yaml:"name"`
}

func buildTalosMachineConfig(role arkv1.NodeJoinRole, req JoinExchangeRequest, clusterEndpoint string) (string, error) {
	machineType := "worker"
	var allowScheduling *bool
	var labels map[string]string

	switch role {
	case arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE:
		machineType = "controlplane"
		v := true
		allowScheduling = &v
		labels = map[string]string{
			"ark.cloud/role-controller":      "true",
			"ark.cloud/role-network-gw":      "true",
			"ark.cloud/role-compute":         "true",
			"ark.cloud/role-storage":         "true",
			"node-role.kubernetes.io/worker": "",
			"kube-ovn/role":                  "master",
		}
	case arkv1.NodeJoinRole_NODE_JOIN_ROLE_MASTER_ONLY:
		machineType = "controlplane"
		v := false
		allowScheduling = &v
		labels = map[string]string{
			"ark.cloud/role-controller": "true",
			"ark.cloud/role-network-gw": "true",
			"kube-ovn/role":             "master",
		}
	default:
		machineType = "worker"
		labels = map[string]string{
			"ark.cloud/role-compute":         "true",
			"ark.cloud/role-storage":         "true",
			"node-role.kubernetes.io/worker": "",
		}
	}

	install := talosInstall{
		Image: TalosInstallerImage,
		Wipe:  false,
	}
	if req.Disk != "" {
		install.Disk = req.Disk
	} else {
		install.DiskSelector = &talosDiskSelector{Size: ">= 20GB"}
	}

	iface := talosNetInterface{
		DeviceSelector: talosDeviceSelector{Physical: true},
	}
	if req.IpCidr != "" {
		iface.Addresses = []string{req.IpCidr}
		if req.Gateway != "" {
			iface.Routes = []talosRoute{{
				Network: "0.0.0.0/0",
				Gateway: req.Gateway,
			}}
		}
	} else {
		iface.DHCP = true
	}

	cfg := talosMachineConfig{
		Version: "v1alpha1",
		Debug:   false,
		Persist: true,
		Machine: talosMachine{
			Type:       machineType,
			NodeLabels: labels,
			Install:    install,
			Network: talosNetwork{
				Hostname:    req.Hostname,
				Interfaces:  []talosNetInterface{iface},
				Nameservers: []string(req.Dns),
			},
			Kubelet: talosKubelet{
				ExtraMounts: []talosExtraMount{
					{Destination: "/etc/openvswitch", Type: "bind", Source: "/var/lib/openvswitch/etc", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/var/run/openvswitch", Type: "bind", Source: "/var/run/openvswitch", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/var/log/openvswitch", Type: "bind", Source: "/var/log/openvswitch", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/var/run/ovn", Type: "bind", Source: "/var/run/ovn", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/etc/origin/openvswitch", Type: "bind", Source: "/var/lib/openvswitch/etc", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/etc/origin/ovn", Type: "bind", Source: "/var/lib/openvswitch/ovn", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/opt/ovs-config", Type: "bind", Source: "/var/lib/ovs-config", Options: []string{"bind", "rshared", "rw"}},
					{Destination: "/etc/cni/net.d", Type: "bind", Source: "/etc/cni/net.d", Options: []string{"bind", "rshared", "rw"}},
				},
			},
		},
		Cluster: talosCluster{
			ControlPlane: talosControlPlane{Endpoint: clusterEndpoint},
			Network: talosClusterNetwork{
				CNI: talosCNI{Name: "none"},
			},
			AllowSchedulingOnControlPlanes: allowScheduling,
		},
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("marshal talos machineconfig: %w", err)
	}
	return string(out), nil
}
