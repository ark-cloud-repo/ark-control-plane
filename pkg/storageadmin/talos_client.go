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
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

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
			baseDocs[primaryBaseIdx] = mergeTalosMap(baseDocs[primaryBaseIdx], pdoc, "")
			continue
		}
		baseDocs = upsertExtraTalosDoc(baseDocs, pdoc)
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

func upsertExtraTalosDoc(docs []map[string]any, incoming map[string]any) []map[string]any {
	apiVer, _ := incoming["apiVersion"].(string)
	kind, _ := incoming["kind"].(string)
	name, _ := incoming["name"].(string)
	if strings.TrimSpace(kind) != "" && strings.TrimSpace(name) != "" {
		for i, existing := range docs {
			eAPI, _ := existing["apiVersion"].(string)
			eKind, _ := existing["kind"].(string)
			eName, _ := existing["name"].(string)
			if eAPI == apiVer && eKind == kind && eName == name {
				docs[i] = incoming
				return docs
			}
		}
	}
	return append(docs, incoming)
}

func mergeTalosMap(base, patch map[string]any, prefix string) map[string]any {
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
			out[k] = mergeTalosMap(bMap, pMap, fullKey)
			continue
		}
		bSlice, bIsSlice := bv.([]any)
		pSlice, pIsSlice := pv.([]any)
		if bIsSlice && pIsSlice {
			switch fullKey {
			case "machine.kernel.modules":
				out[k] = mergeMapSliceByKey(bSlice, pSlice, "name")
			case "machine.kubelet.extraMounts":
				out[k] = mergeMapSliceByKey(bSlice, pSlice, "destination")
			default:
				out[k] = mergeUniqueSlice(bSlice, pSlice)
			}
			continue
		}
		out[k] = pv
	}
	return out
}

func mergeMapSliceByKey(base, patch []any, key string) []any {
	out := append([]any(nil), base...)
	for _, item := range patch {
		pm, ok := item.(map[string]any)
		if !ok {
			if !sliceContainsEqual(out, item) {
				out = append(out, item)
			}
			continue
		}
		pk, _ := pm[key].(string)
		replaced := false
		if pk != "" {
			for i, existing := range out {
				em, eOK := existing.(map[string]any)
				if !eOK {
					continue
				}
				if ek, _ := em[key].(string); ek == pk {
					out[i] = pm
					replaced = true
					break
				}
			}
		}
		if !replaced && !sliceContainsEqual(out, item) {
			out = append(out, item)
		}
	}
	return out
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
