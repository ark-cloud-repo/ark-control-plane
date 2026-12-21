package faasbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	PluginID      = "faas-kata"
	AuthSecretKey = "FAAS_KATA_AUTH_TOKEN"
)

var (
	ErrPluginNotActive  = errors.New("FAAS_KATA_PLUGIN_NOT_ACTIVE")
	ErrFunctionNotFound = errors.New("FAAS_FUNCTION_NOT_FOUND")
	ErrFunctionBusy     = errors.New("FUNCTION_BUSY")
	ErrKataUnavailable  = errors.New("KATA_RUNTIME_OR_KVM_UNAVAILABLE")
	ErrConcurrencyLimit = errors.New("FAAS_CONCURRENCY_LIMIT_REACHED")
	ErrInvalidArgument  = errors.New("FAAS_INVALID_ARGUMENT")
)

type WireFunctionSpec struct {
	Name           string            `json:"name"`
	Image          string            `json:"image,omitempty"`
	RuntimeClass   string            `json:"runtimeClass,omitempty"`
	IdleTTLSeconds int64             `json:"idleTtlSeconds,omitempty"`
	MaxConcurrency int               `json:"maxConcurrency,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
}

type WireFunctionStatus struct {
	Name                   string    `json:"name"`
	Image                  string    `json:"image,omitempty"`
	RuntimeClass           string    `json:"runtimeClass"`
	ResolvedRuntimeHandler string    `json:"resolvedRuntimeHandler,omitempty"`
	Phase                  string    `json:"phase"`
	Replicas               int       `json:"replicas"`
	DesiredReplicas        int       `json:"desiredReplicas"`
	ActiveRequests         int       `json:"activeRequests"`
	MaxConcurrency         int       `json:"maxConcurrency"`
	IdleTTLSeconds         int64     `json:"idleTtlSeconds"`
	ColdStarts             int64     `json:"coldStarts"`
	CoalescedWaits         int64     `json:"coalescedWaits"`
	StatusDetail           string    `json:"statusDetail,omitempty"`
	LastUsed               time.Time `json:"lastUsed,omitempty"`
	CreatedAt              time.Time `json:"createdAt,omitempty"`
	Endpoint               string    `json:"endpoint,omitempty"`
}

type Bridge struct {
	pluginMgr  *plugins.Manager
	httpClient *http.Client
	mu         sync.RWMutex
	cache      map[string]*arkv1.FaasFunction
	subs       map[uint64]chan *arkv1.WatchFaasFunctionsResponse
	nextSubID  uint64
}

func NewBridge(pluginMgr *plugins.Manager) *Bridge {
	return &Bridge{
		pluginMgr: pluginMgr,
		cache:     make(map[string]*arkv1.FaasFunction),
		subs:      make(map[uint64]chan *arkv1.WatchFaasFunctionsResponse),
		httpClient: &http.Client{
			Timeout: 95 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (b *Bridge) endpoint(ctx context.Context) (string, string, error) {
	if b == nil || b.pluginMgr == nil {
		return "", "", ErrPluginNotActive
	}
	ep, tok, active := b.pluginMgr.ActivePluginEndpoint(ctx, PluginID, plugins.DefaultFaasKataEndpoint, AuthSecretKey)
	if !active {
		return "", "", ErrPluginNotActive
	}
	return strings.TrimRight(ep, "/"), tok, nil
}

func (b *Bridge) ListFunctions(ctx context.Context) ([]*arkv1.FaasFunction, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return b.cachedFunctions(), err
	}
	var payload struct {
		Functions []WireFunctionStatus `json:"functions"`
	}
	if err := b.doJSON(ctx, http.MethodGet, ep+"/functions", tok, nil, &payload); err != nil {
		return nil, err
	}
	out := make([]*arkv1.FaasFunction, 0, len(payload.Functions))
	b.mu.Lock()
	seen := make(map[string]bool, len(payload.Functions))
	for _, st := range payload.Functions {
		fn := wireToProto(st)
		out = append(out, fn)
		b.cache[fn.Name] = proto.Clone(fn).(*arkv1.FaasFunction)
		seen[fn.Name] = true
	}
	for name := range b.cache {
		if !seen[name] {
			delete(b.cache, name)
		}
	}
	b.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (b *Bridge) GetFunction(ctx context.Context, name string) (*arkv1.FaasFunction, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	var st WireFunctionStatus
	if err := b.doJSON(ctx, http.MethodGet, ep+"/functions/"+strings.TrimSpace(name), tok, nil, &st); err != nil {
		return nil, err
	}
	fn := wireToProto(st)
	b.publishUpsert(fn)
	return fn, nil
}

func (b *Bridge) CreateFunction(ctx context.Context, req *arkv1.CreateFaasFunctionRequest) (*arkv1.FaasFunction, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	wireReq := WireFunctionSpec{
		Name:           strings.TrimSpace(req.GetName()),
		Image:          strings.TrimSpace(req.GetImage()),
		RuntimeClass:   strings.TrimSpace(req.GetRuntimeClassName()),
		IdleTTLSeconds: int64(req.GetIdleTtlSeconds()),
		MaxConcurrency: int(req.GetMaxConcurrency()),
		Env:            envSliceToMap(req.GetEnv()),
	}
	var st WireFunctionStatus
	if err := b.doJSON(ctx, http.MethodPost, ep+"/functions", tok, wireReq, &st); err != nil {
		return nil, err
	}
	fn := wireToProto(st)
	fn.Env = append([]*arkv1.FaasEnvVar(nil), req.GetEnv()...)
	b.publishUpsert(fn)
	return fn, nil
}

func (b *Bridge) UpdateFunction(ctx context.Context, req *arkv1.UpdateFaasFunctionRequest) (*arkv1.FaasFunction, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.GetName())
	wireReq := WireFunctionSpec{
		Name:           name,
		Image:          strings.TrimSpace(req.GetImage()),
		RuntimeClass:   strings.TrimSpace(req.GetRuntimeClassName()),
		IdleTTLSeconds: int64(req.GetIdleTtlSeconds()),
		MaxConcurrency: int(req.GetMaxConcurrency()),
		Env:            envSliceToMap(req.GetEnv()),
	}
	var st WireFunctionStatus
	if err := b.doJSON(ctx, http.MethodPut, ep+"/functions/"+name, tok, wireReq, &st); err != nil {
		return nil, err
	}
	fn := wireToProto(st)
	fn.Env = append([]*arkv1.FaasEnvVar(nil), req.GetEnv()...)
	b.publishUpsert(fn)
	return fn, nil
}

func (b *Bridge) DeleteFunction(ctx context.Context, name string) error {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(name)
	if err := b.doJSON(ctx, http.MethodDelete, ep+"/functions/"+trimmed, tok, nil, nil); err != nil {
		return err
	}
	b.publishDelete(trimmed)
	return nil
}

func (b *Bridge) InvokeFunction(ctx context.Context, req *arkv1.InvokeFaasFunctionRequest) (*arkv1.InvokeFaasFunctionResponse, error) {
	ep, tok, err := b.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	callCtx := ctx
	var cancel context.CancelFunc
	if req.GetTimeoutMs() > 0 {
		callCtx, cancel = context.WithTimeout(ctx, time.Duration(req.GetTimeoutMs())*time.Millisecond)
		defer cancel()
	}
	name := strings.TrimSpace(req.GetName())
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, ep+"/invoke/"+name, bytes.NewReader(req.GetPayload()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	ct := strings.TrimSpace(req.GetContentType())
	if ct == "" {
		ct = "application/json"
	}
	httpReq.Header.Set("Content-Type", ct)
	start := time.Now()
	resp, err := b.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("faas-kata invoke failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusTooManyRequests {
		return nil, mapStatusError(resp.StatusCode, body)
	}
	coldStarted, _ := strconv.ParseBool(resp.Header.Get("X-Ark-Cold-Started"))
	durationMs := uint32(time.Since(start).Milliseconds())
	if rawDur, err := strconv.ParseUint(resp.Header.Get("X-Ark-Duration-Ms"), 10, 32); err == nil {
		durationMs = uint32(rawDur)
	}
	if st, sErr := b.GetFunction(ctx, name); sErr == nil {
		b.publishUpsert(st)
	}
	return &arkv1.InvokeFaasFunctionResponse{
		StatusCode:  uint32(resp.StatusCode),
		Body:        body,
		ContentType: resp.Header.Get("Content-Type"),
		DurationMs:  durationMs,
		ColdStarted: coldStarted,
	}, nil
}

func (b *Bridge) Subscribe(ctx context.Context) (<-chan *arkv1.WatchFaasFunctionsResponse, []*arkv1.FaasFunction) {
	b.mu.Lock()
	b.nextSubID++
	subID := b.nextSubID
	ch := make(chan *arkv1.WatchFaasFunctionsResponse, 64)
	b.subs[subID] = ch
	snapshot := make([]*arkv1.FaasFunction, 0, len(b.cache))
	for _, fn := range b.cache {
		snapshot = append(snapshot, proto.Clone(fn).(*arkv1.FaasFunction))
	}
	b.mu.Unlock()
	sort.Slice(snapshot, func(i, j int) bool { return snapshot[i].Name < snapshot[j].Name })
	go func() {
		<-ctx.Done()
		b.mu.Lock()
		delete(b.subs, subID)
		close(ch)
		b.mu.Unlock()
	}()
	return ch, snapshot
}

func (b *Bridge) OnArkFunctionUpsert(fn *arkv1.FaasFunction) {
	if b == nil || fn == nil || strings.TrimSpace(fn.Name) == "" {
		return
	}
	b.publishUpsert(fn)
}

func (b *Bridge) OnArkFunctionDelete(name string) {
	if b == nil || strings.TrimSpace(name) == "" {
		return
	}
	b.publishDelete(strings.TrimSpace(name))
}

func (b *Bridge) ReconcileArkFunctions(fns []*arkv1.FaasFunction) {
	if b == nil {
		return
	}
	seen := make(map[string]bool, len(fns))
	for _, fn := range fns {
		if fn == nil || strings.TrimSpace(fn.Name) == "" {
			continue
		}
		name := strings.TrimSpace(fn.Name)
		seen[name] = true
		b.publishUpsert(fn)
	}
	b.mu.RLock()
	var stale []string
	for name := range b.cache {
		if !seen[name] {
			stale = append(stale, name)
		}
	}
	b.mu.RUnlock()
	for _, name := range stale {
		b.publishDelete(name)
	}
}

func (b *Bridge) cachedFunctions() []*arkv1.FaasFunction {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]*arkv1.FaasFunction, 0, len(b.cache))
	for _, fn := range b.cache {
		out = append(out, proto.Clone(fn).(*arkv1.FaasFunction))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (b *Bridge) publishUpsert(fn *arkv1.FaasFunction) {
	cp := proto.Clone(fn).(*arkv1.FaasFunction)
	b.mu.Lock()
	b.cache[cp.Name] = cp
	ev := &arkv1.WatchFaasFunctionsResponse{
		EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT,
		Function:  proto.Clone(cp).(*arkv1.FaasFunction),
	}
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
}

func (b *Bridge) publishDelete(name string) {
	b.mu.Lock()
	delete(b.cache, name)
	ev := &arkv1.WatchFaasFunctionsResponse{
		EventType:   arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE,
		DeletedName: name,
	}
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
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
		return fmt.Errorf("faas-kata request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapStatusError(resp.StatusCode, rawResp)
	}
	if dst != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, dst); err != nil {
			return fmt.Errorf("decode faas-kata response: %w", err)
		}
	}
	return nil
}

func mapStatusError(statusCode int, body []byte) error {
	var errBody struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &errBody)
	msg := strings.TrimSpace(errBody.Error)
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", statusCode)
	}
	switch statusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrFunctionNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("%w: %s", ErrFunctionBusy, msg)
	case http.StatusPreconditionFailed:
		return fmt.Errorf("%w: %s", ErrKataUnavailable, msg)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: %s", ErrConcurrencyLimit, msg)
	case http.StatusBadRequest:
		return fmt.Errorf("%w: %s", ErrInvalidArgument, msg)
	default:
		return fmt.Errorf("faas-kata error (%d): %s", statusCode, msg)
	}
}

func envSliceToMap(items []*arkv1.FaasEnvVar) map[string]string {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		if item == nil || strings.TrimSpace(item.Name) == "" {
			continue
		}
		out[strings.TrimSpace(item.Name)] = item.Value
	}
	return out
}

func wireToProto(st WireFunctionStatus) *arkv1.FaasFunction {
	phase := arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_SCALED_TO_ZERO
	switch strings.ToUpper(strings.TrimSpace(st.Phase)) {
	case "COLD_STARTING":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_COLD_STARTING
	case "READY":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_READY
	case "SCALING_DOWN":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_SCALING_DOWN
	case "DEGRADED":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_DEGRADED
	case "SCALED_TO_ZERO":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_SCALED_TO_ZERO
	}
	fn := &arkv1.FaasFunction{
		Name:                   st.Name,
		Image:                  st.Image,
		RuntimeClassName:       st.RuntimeClass,
		ResolvedRuntimeHandler: st.ResolvedRuntimeHandler,
		IdleTtlSeconds:         uint32(maxInt64(0, st.IdleTTLSeconds)),
		MaxConcurrency:         uint32(maxInt(0, st.MaxConcurrency)),
		MinReplicas:            0,
		MaxReplicas:            1,
		Phase:                  phase,
		ReadyReplicas:          uint32(maxInt(0, st.Replicas)),
		DesiredReplicas:        uint32(maxInt(0, st.DesiredReplicas)),
		ActiveRequests:         uint32(maxInt(0, st.ActiveRequests)),
		ColdStarts:             uint64(maxInt64(0, st.ColdStarts)),
		CoalescedWaits:         uint64(maxInt64(0, st.CoalescedWaits)),
		Endpoint:               st.Endpoint,
		StatusDetail:           st.StatusDetail,
	}
	if !st.LastUsed.IsZero() {
		fn.LastUsedAt = timestamppb.New(st.LastUsed)
	}
	if !st.CreatedAt.IsZero() {
		fn.CreatedAt = timestamppb.New(st.CreatedAt)
	}
	return fn
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
