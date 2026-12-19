package storageadmin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/http2"
	"google.golang.org/protobuf/encoding/protowire"
	"gopkg.in/yaml.v3"
)

const (
	DefaultTalosConfigPath     = "/var/run/secrets/talos.dev/config"
	DefaultTalosAPIDPort       = "50000"
	defaultTalosRequestTimeout = 15 * time.Second
	talosCOSIGetMethod         = "/cosi.resource.State/Get"
	talosApplyConfigMethod     = "/machine.MachineService/ApplyConfiguration"
	talosApplyModeNoReboot     = 2
	maxTalosGRPCMessageBytes   = 16 * 1024 * 1024
)

var ErrTalosConfigConflict = errors.New("talos machine config conflict")

var talosByteSizeMultipliers = map[string]uint64{
	"":    1,
	"b":   1,
	"k":   1000,
	"kb":  1000,
	"ki":  1 << 10,
	"kib": 1 << 10,
	"m":   1000 * 1000,
	"mb":  1000 * 1000,
	"mi":  1 << 20,
	"mib": 1 << 20,
	"g":   1000 * 1000 * 1000,
	"gb":  1000 * 1000 * 1000,
	"gi":  1 << 30,
	"gib": 1 << 30,
	"t":   1000 * 1000 * 1000 * 1000,
	"tb":  1000 * 1000 * 1000 * 1000,
	"ti":  1 << 40,
	"tib": 1 << 40,
	"p":   1000 * 1000 * 1000 * 1000 * 1000,
	"pb":  1000 * 1000 * 1000 * 1000 * 1000,
	"pi":  1 << 50,
	"pib": 1 << 50,
	"e":   1000 * 1000 * 1000 * 1000 * 1000 * 1000,
	"eb":  1000 * 1000 * 1000 * 1000 * 1000 * 1000,
	"ei":  1 << 60,
	"eib": 1 << 60,
}

func parseTalosByteSize(s string) (uint64, error) {
	lastDigit := len(s)
	hasComma := false
	for i, r := range s {
		if !(unicode.IsDigit(r) || r == '.' || r == ',') {
			lastDigit = i
			break
		}
		if r == ',' {
			hasComma = true
		}
	}
	num := s[:lastDigit]
	if hasComma {
		num = strings.ReplaceAll(num, ",", "")
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	unit := strings.ToLower(strings.TrimSpace(s[lastDigit:]))
	mult, ok := talosByteSizeMultipliers[unit]
	if !ok {
		return 0, fmt.Errorf("unhandled size name: %v", unit)
	}
	f *= float64(mult)
	if math.IsInf(f, 0) || f >= math.MaxUint64 {
		return 0, fmt.Errorf("too large: %v", s)
	}
	return uint64(f), nil
}

func parseOptionalTalosByteSize(prov map[string]any, key string) (bool, uint64, error) {
	raw, exists := prov[key]
	if !exists || raw == nil {
		return false, 0, nil
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return false, 0, nil
		}
		parsed, err := parseTalosByteSize(v)
		if err != nil {
			return false, 0, err
		}
		return true, parsed, nil
	case int:
		if v < 0 {
			return false, 0, fmt.Errorf("negative %s: %d", key, v)
		}
		return true, uint64(v), nil
	case int64:
		if v < 0 {
			return false, 0, fmt.Errorf("negative %s: %d", key, v)
		}
		return true, uint64(v), nil
	case uint:
		return true, uint64(v), nil
	case uint64:
		return true, v, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= math.MaxUint64 {
			return false, 0, fmt.Errorf("invalid %s: %v", key, v)
		}
		return true, uint64(v), nil
	default:
		return false, 0, fmt.Errorf("unsupported %s type %T", key, raw)
	}
}

func validateExistingUserVolumeProvisioningSize(existing map[string]any, name string) error {
	prov, ok := existing["provisioning"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: UserVolumeConfig %s missing provisioning block", ErrTalosConfigConflict, name)
	}
	hasMin, minVal, err := parseOptionalTalosByteSize(prov, "minSize")
	if err != nil {
		return fmt.Errorf("%w: UserVolumeConfig %s invalid minSize: %v", ErrTalosConfigConflict, name, err)
	}
	hasMax, maxVal, err := parseOptionalTalosByteSize(prov, "maxSize")
	if err != nil {
		return fmt.Errorf("%w: UserVolumeConfig %s invalid maxSize: %v", ErrTalosConfigConflict, name, err)
	}
	if hasMin && minVal == 0 {
		return fmt.Errorf("%w: UserVolumeConfig %s minSize must be positive", ErrTalosConfigConflict, name)
	}
	if hasMax && maxVal == 0 {
		return fmt.Errorf("%w: UserVolumeConfig %s maxSize must be positive", ErrTalosConfigConflict, name)
	}
	if !hasMin && !hasMax {
		return fmt.Errorf("%w: UserVolumeConfig %s requires minSize or maxSize", ErrTalosConfigConflict, name)
	}
	if hasMin && hasMax && minVal > maxVal {
		return fmt.Errorf("%w: UserVolumeConfig %s minSize exceeds maxSize", ErrTalosConfigConflict, name)
	}
	return nil
}

type InClusterTalosClientOptions struct {
	ConfigPath     string
	NodeAddress    func(nodeName string) string
	RequestTimeout time.Duration
}

type InClusterTalosClient struct {
	configPath  string
	nodeAddress func(nodeName string) string
	timeout     time.Duration
}

type talosConfigFile struct {
	Context  string                        `yaml:"context"`
	Contexts map[string]*talosConfigCtxDoc `yaml:"contexts"`
}

type talosConfigCtxDoc struct {
	DeprecatedTarget string   `yaml:"target"`
	Endpoints        []string `yaml:"endpoints"`
	Nodes            []string `yaml:"nodes"`
	CA               string   `yaml:"ca"`
	Crt              string   `yaml:"crt"`
	Key              string   `yaml:"key"`
}

type loadedTalosConfig struct {
	endpoints []string
	tlsConfig *tls.Config
}

type grpcAppError struct {
	status  string
	message string
}

func (e *grpcAppError) Error() string {
	if e.message != "" {
		return fmt.Sprintf("talos gRPC error (status=%s): %s", e.status, e.message)
	}
	return fmt.Sprintf("talos gRPC error (status=%s)", e.status)
}

func NewInClusterTalosClient(opts InClusterTalosClientOptions) *InClusterTalosClient {
	timeout := opts.RequestTimeout
	if timeout <= 0 {
		timeout = defaultTalosRequestTimeout
	}
	return &InClusterTalosClient{
		configPath:  strings.TrimSpace(opts.ConfigPath),
		nodeAddress: opts.NodeAddress,
		timeout:     timeout,
	}
}

func (c *InClusterTalosClient) resolveConfigPath() string {
	if c != nil && c.configPath != "" {
		return c.configPath
	}
	return DefaultTalosConfigPath
}

func (c *InClusterTalosClient) loadConfig() (*loadedTalosConfig, error) {
	if c == nil {
		return nil, errors.New("talos client is nil")
	}
	raw, err := os.ReadFile(c.resolveConfigPath())
	if err != nil {
		return nil, err
	}
	var cfg talosConfigFile
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse talosconfig: %w", err)
	}
	ctxName := strings.TrimSpace(cfg.Context)
	if ctxName == "" {
		return nil, errors.New("talosconfig missing active context")
	}
	active := cfg.Contexts[ctxName]
	if active == nil {
		return nil, fmt.Errorf("talosconfig context %q not found", ctxName)
	}
	rawEndpoints := append([]string(nil), active.Endpoints...)
	if len(rawEndpoints) == 0 && strings.TrimSpace(active.DeprecatedTarget) != "" {
		rawEndpoints = append(rawEndpoints, active.DeprecatedTarget)
	}
	endpoints := make([]string, 0, len(rawEndpoints))
	for _, ep := range rawEndpoints {
		norm, normErr := normalizeTalosEndpoint(ep)
		if normErr != nil {
			return nil, normErr
		}
		endpoints = append(endpoints, norm)
	}
	if len(endpoints) == 0 {
		return nil, errors.New("talosconfig has no endpoints")
	}
	caPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(active.CA))
	if err != nil || len(caPEM) == 0 {
		return nil, errors.New("talosconfig has invalid CA certificate")
	}
	crtPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(active.Crt))
	if err != nil || len(crtPEM) == 0 {
		return nil, errors.New("talosconfig has invalid client certificate")
	}
	keyPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(active.Key))
	if err != nil || len(keyPEM) == 0 {
		return nil, errors.New("talosconfig has invalid client key")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("talosconfig CA PEM could not be parsed")
	}
	clientCert, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("talosconfig client keypair: %w", err)
	}
	return &loadedTalosConfig{
		endpoints: endpoints,
		tlsConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      pool,
			Certificates: []tls.Certificate{clientCert},
		},
	}, nil
}

func normalizeTalosEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("talos endpoint is empty")
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("invalid talos endpoint %q", raw)
		}
		trimmed = parsed.Host
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("invalid talos endpoint %q", raw)
		}
		return net.JoinHostPort(host, port), nil
	}
	host := strings.Trim(trimmed, "[]")
	if host == "" {
		return "", fmt.Errorf("invalid talos endpoint %q", raw)
	}
	return net.JoinHostPort(host, DefaultTalosAPIDPort), nil
}

func (c *InClusterTalosClient) Configured() bool {
	_, err := c.loadConfig()
	return err == nil
}

func (c *InClusterTalosClient) ApplyConfigurationNoReboot(ctx context.Context, nodeName, patchYAML string) error {
	trimmedNode := strings.TrimSpace(nodeName)
	if trimmedNode == "" {
		return errors.New("target node name is required")
	}
	if strings.TrimSpace(patchYAML) == "" {
		return errors.New("talos patch YAML is required")
	}
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	targetNode := trimmedNode
	if c.nodeAddress != nil {
		if addr := strings.TrimSpace(c.nodeAddress(trimmedNode)); addr != "" {
			targetNode = addr
		}
	}
	h2Transport := &http2.Transport{TLSClientConfig: cfg.tlsConfig}
	defer h2Transport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: h2Transport,
		Timeout:   c.timeout,
	}

	getReq := encodeCOSIGetRequest("config", "MachineConfigs.config.talos.dev", "v1alpha1")
	getResp, err := invokeTalosGRPCWithFailover(ctx, httpClient, cfg.endpoints, talosCOSIGetMethod, targetNode, getReq)
	if err != nil {
		return err
	}
	currentYAML, err := decodeMachineConfigYAMLFromCOSIGet(getResp)
	if err != nil {
		return err
	}
	mergedYAML, err := MergeTalosMachineConfigPatch(currentYAML, []byte(patchYAML))
	if err != nil {
		return err
	}
	applyReq := encodeApplyConfigurationRequest(mergedYAML, talosApplyModeNoReboot)
	applyResp, err := invokeTalosGRPCWithFailover(ctx, httpClient, cfg.endpoints, talosApplyConfigMethod, targetNode, applyReq)
	if err != nil {
		return err
	}
	return decodeApplyConfigurationResponse(applyResp)
}

func invokeTalosGRPCWithFailover(
	ctx context.Context,
	httpClient *http.Client,
	endpoints []string,
	fullMethod string,
	targetNode string,
	payload []byte,
) ([]byte, error) {
	var lastErr error
	for _, ep := range endpoints {
		respBytes, err := invokeTalosGRPC(ctx, httpClient, ep, fullMethod, targetNode, payload)
		if err == nil {
			return respBytes, nil
		}
		var appErr *grpcAppError
		if errors.As(err, &appErr) {
			return nil, err
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func invokeTalosGRPC(
	ctx context.Context,
	httpClient *http.Client,
	endpoint string,
	fullMethod string,
	targetNode string,
	payload []byte,
) ([]byte, error) {
	framed := make([]byte, 5+len(payload))
	framed[0] = 0
	binary.BigEndian.PutUint32(framed[1:5], uint32(len(payload)))
	copy(framed[5:], payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+endpoint+fullMethod, bytes.NewReader(framed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("node", targetNode)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxTalosGRPCMessageBytes+6))
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("talos HTTP status %d for %s", resp.StatusCode, fullMethod)
	}
	grpcStatus := strings.TrimSpace(resp.Trailer.Get("Grpc-Status"))
	grpcMsg := resp.Trailer.Get("Grpc-Message")
	if grpcStatus == "" {
		grpcStatus = strings.TrimSpace(resp.Header.Get("Grpc-Status"))
		grpcMsg = resp.Header.Get("Grpc-Message")
	}
	if grpcStatus == "" {
		return nil, &grpcAppError{status: "missing", message: "missing grpc-status trailer"}
	}
	if unescaped, uErr := url.PathUnescape(grpcMsg); uErr == nil {
		grpcMsg = unescaped
	}
	if grpcStatus != "0" {
		return nil, &grpcAppError{status: grpcStatus, message: grpcMsg}
	}
	if len(body) < 5 {
		return nil, &grpcAppError{status: "invalid_frame", message: "truncated gRPC response frame"}
	}
	if body[0] != 0 {
		return nil, &grpcAppError{status: "compressed_unsupported", message: "compressed gRPC response frame is unsupported"}
	}
	msgLen := int(binary.BigEndian.Uint32(body[1:5]))
	if msgLen < 0 || len(body)-5 != msgLen {
		return nil, &grpcAppError{status: "invalid_frame", message: "gRPC frame length mismatch"}
	}
	return body[5:], nil
}

func encodeCOSIGetRequest(namespace, resourceType, id string) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, namespace)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, resourceType)
	b = protowire.AppendTag(b, 3, protowire.BytesType)
	b = protowire.AppendString(b, id)
	return b
}

func decodeMachineConfigYAMLFromCOSIGet(data []byte) ([]byte, error) {
	var resourceBytes []byte
	if err := walkProtoFields(data, func(num protowire.Number, typ protowire.Type, raw []byte) error {
		if num == 1 && typ == protowire.BytesType {
			resourceBytes = raw
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var specBytes []byte
	if err := walkProtoFields(resourceBytes, func(num protowire.Number, typ protowire.Type, raw []byte) error {
		if num == 2 && typ == protowire.BytesType {
			specBytes = raw
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var protoSpecBytes, yamlSpecBytes []byte
	if err := walkProtoFields(specBytes, func(num protowire.Number, typ protowire.Type, raw []byte) error {
		if typ != protowire.BytesType {
			return nil
		}
		if num == 1 {
			protoSpecBytes = raw
		} else if num == 2 {
			yamlSpecBytes = raw
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var out []byte
	if len(protoSpecBytes) > 0 {
		if err := walkProtoFields(protoSpecBytes, func(num protowire.Number, typ protowire.Type, raw []byte) error {
			if num == 1 && typ == protowire.BytesType {
				out = raw
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(out)) == 0 && len(bytes.TrimSpace(yamlSpecBytes)) > 0 {
		out = yamlSpecBytes
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, errors.New("talos MachineConfig response contained empty YAML")
	}
	return out, nil
}

func encodeApplyConfigurationRequest(data []byte, mode uint64) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendBytes(b, data)
	b = protowire.AppendTag(b, 4, protowire.VarintType)
	b = protowire.AppendVarint(b, mode)
	return b
}

func decodeApplyConfigurationResponse(data []byte) error {
	var messages [][]byte
	if err := walkProtoFields(data, func(num protowire.Number, typ protowire.Type, raw []byte) error {
		if num == 1 && typ == protowire.BytesType {
			messages = append(messages, raw)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(messages) == 0 {
		return &grpcAppError{status: "empty_response", message: "ApplyConfiguration returned zero messages"}
	}
	for _, msg := range messages {
		var metaBytes []byte
		if err := walkProtoFields(msg, func(num protowire.Number, typ protowire.Type, raw []byte) error {
			if num == 1 && typ == protowire.BytesType {
				metaBytes = raw
			}
			return nil
		}); err != nil {
			return err
		}
		if len(metaBytes) == 0 {
			continue
		}
		var errText string
		var statusBytes []byte
		if err := walkProtoFields(metaBytes, func(num protowire.Number, typ protowire.Type, raw []byte) error {
			if typ != protowire.BytesType {
				return nil
			}
			if num == 2 {
				errText = string(raw)
			} else if num == 3 {
				statusBytes = raw
			}
			return nil
		}); err != nil {
			return err
		}
		if strings.TrimSpace(errText) != "" {
			return &grpcAppError{status: "apply_error", message: strings.TrimSpace(errText)}
		}
		if len(statusBytes) > 0 {
			var code uint64
			var statusMsg string
			b := statusBytes
			for len(b) > 0 {
				num, typ, n := protowire.ConsumeTag(b)
				if n < 0 {
					return protowire.ParseError(n)
				}
				b = b[n:]
				switch {
				case num == 1 && typ == protowire.VarintType:
					v, vn := protowire.ConsumeVarint(b)
					if vn < 0 {
						return protowire.ParseError(vn)
					}
					code = v
					b = b[vn:]
				case num == 2 && typ == protowire.BytesType:
					v, vn := protowire.ConsumeBytes(b)
					if vn < 0 {
						return protowire.ParseError(vn)
					}
					statusMsg = string(v)
					b = b[vn:]
				default:
					vn := protowire.ConsumeFieldValue(num, typ, b)
					if vn < 0 {
						return protowire.ParseError(vn)
					}
					b = b[vn:]
				}
			}
			if code != 0 {
				return &grpcAppError{status: strconv.FormatUint(code, 10), message: strings.TrimSpace(statusMsg)}
			}
		}
	}
	return nil
}

func walkProtoFields(data []byte, fn func(protowire.Number, protowire.Type, []byte) error) error {
	b := data
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		if typ == protowire.BytesType {
			raw, vn := protowire.ConsumeBytes(b)
			if vn < 0 {
				return protowire.ParseError(vn)
			}
			b = b[vn:]
			if err := fn(num, typ, raw); err != nil {
				return err
			}
			continue
		}
		vn := protowire.ConsumeFieldValue(num, typ, b)
		if vn < 0 {
			return protowire.ParseError(vn)
		}
		b = b[vn:]
	}
	return nil
}

func MergeTalosMachineConfigPatch(baseYAML, patchYAML []byte) ([]byte, error) {
	baseDocs, err := decodeYAMLDocuments(baseYAML)
	if err != nil {
		return nil, fmt.Errorf("decode base machine config: %w", err)
	}
	patchDocs, err := decodeYAMLDocuments(patchYAML)
	if err != nil {
		return nil, fmt.Errorf("decode patch YAML: %w", err)
	}
	if len(patchDocs) == 0 {
		return nil, errors.New("patch YAML contains no documents")
	}
	primaryBaseIdx := -1
	for i, doc := range baseDocs {
		if isPrimaryMachineConfigDoc(doc) {
			primaryBaseIdx = i
			break
		}
	}
	if primaryBaseIdx < 0 {
		return nil, errors.New("base machine config contains no primary document")
	}
	for _, pdoc := range patchDocs {
		if isPrimaryMachineConfigPatch(pdoc) {
			merged, mErr := mergeTalosMap(baseDocs[primaryBaseIdx], pdoc, "")
			if mErr != nil {
				return nil, mErr
			}
			baseDocs[primaryBaseIdx] = merged
			continue
		}
		nextDocs, uErr := upsertExtraTalosDoc(baseDocs, pdoc)
		if uErr != nil {
			return nil, uErr
		}
		baseDocs = nextDocs
	}
	return encodeYAMLDocuments(baseDocs)
}

func decodeYAMLDocuments(raw []byte) ([]map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(doc) == 0 {
			continue
		}
		docs = append(docs, doc)
	}
	return docs, nil
}

func encodeYAMLDocuments(docs []map[string]any) ([]byte, error) {
	var out bytes.Buffer
	for i, doc := range docs {
		if i > 0 {
			out.WriteString("---\n")
		}
		chunk, err := yaml.Marshal(doc)
		if err != nil {
			return nil, err
		}
		out.Write(chunk)
	}
	return out.Bytes(), nil
}

func isPrimaryMachineConfigDoc(doc map[string]any) bool {
	if kind, _ := doc["kind"].(string); strings.TrimSpace(kind) != "" {
		return false
	}
	_, hasMachine := doc["machine"]
	_, hasCluster := doc["cluster"]
	_, hasVersion := doc["version"]
	return hasMachine || hasCluster || hasVersion
}

func isPrimaryMachineConfigPatch(doc map[string]any) bool {
	if kind, _ := doc["kind"].(string); strings.TrimSpace(kind) != "" {
		return false
	}
	_, hasMachine := doc["machine"]
	return hasMachine
}

func upsertExtraTalosDoc(docs []map[string]any, incoming map[string]any) ([]map[string]any, error) {
	apiVer, _ := incoming["apiVersion"].(string)
	kind, _ := incoming["kind"].(string)
	name, _ := incoming["name"].(string)
	trimmedAPI := strings.TrimSpace(apiVer)
	trimmedKind := strings.TrimSpace(kind)
	trimmedName := strings.TrimSpace(name)
	if trimmedKind != "" && trimmedName != "" {
		for _, existing := range docs {
			eAPI, _ := existing["apiVersion"].(string)
			eKind, _ := existing["kind"].(string)
			eName, _ := existing["name"].(string)
			if !strings.EqualFold(strings.TrimSpace(eKind), trimmedKind) || strings.TrimSpace(eName) != trimmedName {
				continue
			}
			if strings.TrimSpace(eAPI) != trimmedAPI {
				return nil, fmt.Errorf("%w: document %s/%s apiVersion mismatch (%q vs %q)", ErrTalosConfigConflict, trimmedKind, trimmedName, eAPI, apiVer)
			}
			if strings.EqualFold(trimmedKind, "UserVolumeConfig") {
				eSel := strings.TrimSpace(nestedMapString(existing, "provisioning", "diskSelector", "match"))
				pSel := strings.TrimSpace(nestedMapString(incoming, "provisioning", "diskSelector", "match"))
				if eSel == "" || pSel == "" || eSel != pSel {
					return nil, fmt.Errorf("%w: UserVolumeConfig %s diskSelector.match mismatch", ErrTalosConfigConflict, trimmedName)
				}
				eFS := strings.TrimSpace(nestedMapString(existing, "filesystem", "type"))
				pFS := strings.TrimSpace(nestedMapString(incoming, "filesystem", "type"))
				if eFS == "" || pFS == "" || eFS != pFS {
					return nil, fmt.Errorf("%w: UserVolumeConfig %s filesystem.type mismatch (%q vs %q)", ErrTalosConfigConflict, trimmedName, eFS, pFS)
				}
				if err := validateExistingUserVolumeProvisioningSize(existing, trimmedName); err != nil {
					return nil, err
				}
			}
			if err := verifyDocCompatible(existing, incoming, trimmedKind+"/"+trimmedName); err != nil {
				return nil, err
			}
			return docs, nil
		}
	}
	return append(docs, incoming), nil
}

func nestedMapString(doc map[string]any, keys ...string) string {
	var cur any = doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	s, _ := cur.(string)
	return s
}

func verifyDocCompatible(existing, incoming map[string]any, prefix string) error {
	for k, iv := range incoming {
		ev, exists := existing[k]
		if !exists {
			continue
		}
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		eMap, eIsMap := ev.(map[string]any)
		iMap, iIsMap := iv.(map[string]any)
		if eIsMap && iIsMap {
			if err := verifyDocCompatible(eMap, iMap, fullKey); err != nil {
				return err
			}
			continue
		}
		if strings.HasSuffix(fullKey, ".provisioning.diskSelector.match") || strings.HasSuffix(fullKey, ".filesystem.type") {
			eStr, eOK := ev.(string)
			iStr, iOK := iv.(string)
			if eOK && iOK && strings.TrimSpace(eStr) == strings.TrimSpace(iStr) {
				continue
			}
		}
		if strings.HasPrefix(strings.ToLower(fullKey), "uservolumeconfig/") &&
			(strings.HasSuffix(fullKey, ".provisioning.minSize") || strings.HasSuffix(fullKey, ".provisioning.maxSize")) {
			continue
		}
		if !reflect.DeepEqual(ev, iv) {
			return fmt.Errorf("%w: field %s conflicts with existing value", ErrTalosConfigConflict, fullKey)
		}
	}
	return nil
}

func mergeTalosMap(base, patch map[string]any, prefix string) (map[string]any, error) {
	out := make(map[string]any, len(base)+len(patch))
	for k, v := range base {
		out[k] = v
	}
	for k, pv := range patch {
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		bv, exists := out[k]
		if !exists {
			out[k] = pv
			continue
		}
		bMap, bIsMap := bv.(map[string]any)
		pMap, pIsMap := pv.(map[string]any)
		if bIsMap && pIsMap {
			merged, err := mergeTalosMap(bMap, pMap, fullKey)
			if err != nil {
				return nil, err
			}
			out[k] = merged
			continue
		}
		bSlice, bIsSlice := bv.([]any)
		pSlice, pIsSlice := pv.([]any)
		if bIsSlice && pIsSlice {
			switch fullKey {
			case "machine.kernel.modules":
				merged, err := mergeKernelModules(bSlice, pSlice)
				if err != nil {
					return nil, err
				}
				out[k] = merged
			case "machine.kubelet.extraMounts":
				merged, err := mergeExtraMounts(bSlice, pSlice)
				if err != nil {
					return nil, err
				}
				out[k] = merged
			default:
				out[k] = mergeUniqueSlice(bSlice, pSlice)
			}
			continue
		}
		if !reflect.DeepEqual(bv, pv) {
			return nil, fmt.Errorf("%w: field %s conflicts with existing value", ErrTalosConfigConflict, fullKey)
		}
	}
	return out, nil
}

func mergeKernelModules(base, patch []any) ([]any, error) {
	out := append([]any(nil), base...)
	for _, item := range patch {
		pm, ok := item.(map[string]any)
		if !ok {
			if !sliceContainsEqual(out, item) {
				out = append(out, item)
			}
			continue
		}
		pName, _ := pm["name"].(string)
		trimmedName := strings.TrimSpace(pName)
		matched := false
		if trimmedName != "" {
			for _, existing := range out {
				em, eOK := existing.(map[string]any)
				if !eOK {
					continue
				}
				eName, _ := em["name"].(string)
				if strings.TrimSpace(eName) != trimmedName {
					continue
				}
				if err := verifyDocCompatible(em, pm, "machine.kernel.modules["+trimmedName+"]"); err != nil {
					return nil, err
				}
				matched = true
			}
		}
		if !matched && !sliceContainsEqual(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}

func normalizeCleanPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	return path.Clean(trimmed)
}

func toStringSlice(raw any) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	switch v := raw.(type) {
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func extraMountOptionsCompatible(existingRaw, patchRaw any, dest string) error {
	patchOpts, ok := toStringSlice(patchRaw)
	if !ok {
		return fmt.Errorf("%w: extraMount %s has invalid patch options", ErrTalosConfigConflict, dest)
	}
	existingOpts, ok := toStringSlice(existingRaw)
	if !ok {
		return fmt.Errorf("%w: extraMount %s has invalid existing options", ErrTalosConfigConflict, dest)
	}
	have := make(map[string]bool, len(existingOpts))
	for _, opt := range existingOpts {
		trimmed := strings.TrimSpace(opt)
		if trimmed != "" {
			have[trimmed] = true
		}
	}
	for _, req := range patchOpts {
		r := strings.TrimSpace(req)
		if r == "" {
			continue
		}
		if !have[r] {
			return fmt.Errorf("%w: extraMount %s missing required option %q", ErrTalosConfigConflict, dest, r)
		}
		if r == "rw" && have["ro"] {
			return fmt.Errorf("%w: extraMount %s has contradictory rw/ro options", ErrTalosConfigConflict, dest)
		}
		if r == "ro" && have["rw"] {
			return fmt.Errorf("%w: extraMount %s has contradictory ro/rw options", ErrTalosConfigConflict, dest)
		}
		if r == "rshared" && (have["private"] || have["rprivate"] || have["slave"] || have["rslave"]) {
			return fmt.Errorf("%w: extraMount %s propagation conflicts with rshared", ErrTalosConfigConflict, dest)
		}
	}
	return nil
}

func mergeExtraMounts(base, patch []any) ([]any, error) {
	out := append([]any(nil), base...)
	for _, item := range patch {
		pm, ok := item.(map[string]any)
		if !ok {
			if !sliceContainsEqual(out, item) {
				out = append(out, item)
			}
			continue
		}
		pDest := normalizeCleanPath(nestedMapString(pm, "destination"))
		matched := false
		if pDest != "" {
			for _, existing := range out {
				em, eOK := existing.(map[string]any)
				if !eOK {
					continue
				}
				eDest := normalizeCleanPath(nestedMapString(em, "destination"))
				if eDest != pDest {
					continue
				}
				eSrc := normalizeCleanPath(nestedMapString(em, "source"))
				pSrc := normalizeCleanPath(nestedMapString(pm, "source"))
				if eSrc != pSrc {
					return nil, fmt.Errorf("%w: extraMount %s source mismatch (%q vs %q)", ErrTalosConfigConflict, pDest, eSrc, pSrc)
				}
				eType := strings.TrimSpace(nestedMapString(em, "type"))
				pType := strings.TrimSpace(nestedMapString(pm, "type"))
				if eType != pType {
					return nil, fmt.Errorf("%w: extraMount %s type mismatch (%q vs %q)", ErrTalosConfigConflict, pDest, eType, pType)
				}
				if pOpts, hasOpts := pm["options"]; hasOpts {
					if err := extraMountOptionsCompatible(em["options"], pOpts, pDest); err != nil {
						return nil, err
					}
				}
				for k, pv := range pm {
					if k == "destination" || k == "source" || k == "type" || k == "options" {
						continue
					}
					if ev, exists := em[k]; exists && !reflect.DeepEqual(ev, pv) {
						return nil, fmt.Errorf("%w: extraMount %s field %s conflicts with existing value", ErrTalosConfigConflict, pDest, k)
					}
				}
				matched = true
			}
		}
		if !matched && !sliceContainsEqual(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}

func mergeUniqueSlice(base, patch []any) []any {
	out := append([]any(nil), base...)
	for _, item := range patch {
		if !sliceContainsEqual(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func sliceContainsEqual(items []any, target any) bool {
	for _, item := range items {
		if reflect.DeepEqual(item, target) {
			return true
		}
	}
	return false
}
