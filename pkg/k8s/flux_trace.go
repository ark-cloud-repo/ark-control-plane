package k8s

import (
	"context"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
)

type fluxTraceCallerKey struct{}

var fluxTraceCallers = []string{"c1", "c2"}

func WithFluxTraceCaller(ctx context.Context, callerID string) context.Context {
	return context.WithValue(ctx, fluxTraceCallerKey{}, callerID)
}

func fluxTraceCallerFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(fluxTraceCallerKey{}).(string)
	if v == "c1" || v == "c2" {
		return v
	}
	return ""
}

type fluxTraceSession struct {
	rec          *trace.Recorder
	rawH1        string
	rawH2        string
	staticTokens []string
	webhookMode  string
	hasPrimary   bool
	k8sPath      string
	cachedPath   string
	cacheGen     int
	everCachedH2 bool
	phase        map[string]string
	commitKind   map[string]string
	priOutcome   map[string]string
	secAttempted map[string]bool
	secOutcome   map[string]string
	obsGen       map[string]int
	startK8sPath map[string]string
	usedPath     map[string]string
	usedGen      map[string]int
	patchCount   map[string]int
	getCount     map[string]int
	postCount    map[string]int
	post404Count map[string]int
	refreshCount map[string]int
	lastPriErr   map[string]string
	lastSecErr   map[string]string
	warning      map[string]string
	warnToken    map[string]string
	result       map[string]string
	errToken     map[string]string
}

func newFluxTraceSession(rec *trace.Recorder, webhookMode string, hasPrimary bool, rawH1, rawH2 string, staticTokens []string) *fluxTraceSession {
	s := &fluxTraceSession{
		rec:          rec,
		rawH1:        strings.TrimSpace(rawH1),
		rawH2:        strings.TrimSpace(rawH2),
		staticTokens: append([]string(nil), staticTokens...),
		webhookMode:  webhookMode,
		hasPrimary:   hasPrimary,
		k8sPath:      "h1",
		cachedPath:   "empty",
		cacheGen:     0,
		everCachedH2: false,
		phase:        make(map[string]string, 2),
		commitKind:   make(map[string]string, 2),
		priOutcome:   make(map[string]string, 2),
		secAttempted: make(map[string]bool, 2),
		secOutcome:   make(map[string]string, 2),
		obsGen:       make(map[string]int, 2),
		startK8sPath: make(map[string]string, 2),
		usedPath:     make(map[string]string, 2),
		usedGen:      make(map[string]int, 2),
		patchCount:   make(map[string]int, 2),
		getCount:     make(map[string]int, 2),
		postCount:    make(map[string]int, 2),
		post404Count: make(map[string]int, 2),
		refreshCount: make(map[string]int, 2),
		lastPriErr:   make(map[string]string, 2),
		lastSecErr:   make(map[string]string, 2),
		warning:      make(map[string]string, 2),
		warnToken:    make(map[string]string, 2),
		result:       make(map[string]string, 2),
		errToken:     make(map[string]string, 2),
	}
	for _, c := range fluxTraceCallers {
		s.phase[c] = "Idle"
		s.commitKind[c] = "none"
		s.priOutcome[c] = "None"
		s.secAttempted[c] = false
		s.secOutcome[c] = "None"
		s.obsGen[c] = 0
		s.startK8sPath[c] = "none"
		s.usedPath[c] = "none"
		s.usedGen[c] = 0
		s.patchCount[c] = 0
		s.getCount[c] = 0
		s.postCount[c] = 0
		s.post404Count[c] = 0
		s.refreshCount[c] = 0
		s.lastPriErr[c] = "none"
		s.lastSecErr[c] = "none"
		s.warning[c] = "none"
		s.warnToken[c] = "none"
		s.result[c] = "none"
		s.errToken[c] = "none"
	}
	return s
}

func (n *FluxNotifier) AttachFluxTraceRecorder(rec *trace.Recorder, rawH1, rawH2 string, extraSecrets ...string) error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if rec == nil {
		n.traceSess = nil
		return nil
	}
	mode := "dynamic"
	if n.webhookURL != "" {
		mode = "static"
	}
	hasPrimary := n.dynClient != nil
	tokens := []string{"/hook/"}
	if n.webhookURL != "" {
		tokens = append(tokens, n.webhookURL)
	}
	if n.webhookBaseURL != "" {
		tokens = append(tokens, n.webhookBaseURL)
	}
	for _, tok := range extraSecrets {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			tokens = append(tokens, trimmed)
		}
	}
	n.traceSess = newFluxTraceSession(rec, mode, hasPrimary, rawH1, rawH2, tokens)
	return rec.Record(trace.Observation{State: n.traceSess.snapshotLocked()})
}

func (n *FluxNotifier) RecordTraceReceiverRotation() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil || s.webhookMode != "dynamic" || s.k8sPath != "h1" {
		return
	}
	s.k8sPath = "h2"
	s.emitLocked("RotateReceiver", nil)
}

func cloneFluxStrMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneFluxIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneFluxBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *fluxTraceSession) canonPathLocked(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "empty"
	}
	if s.rawH1 == "" {
		s.rawH1 = trimmed
		return "h1"
	}
	if trimmed == s.rawH1 {
		return "h1"
	}
	if s.rawH2 == "" {
		s.rawH2 = trimmed
	}
	return "h2"
}

func (s *fluxTraceSession) detectLeakLocked(text string) string {
	if text == "" {
		return ""
	}
	if s.rawH1 != "" && strings.Contains(text, s.rawH1) {
		return "raw_url_h1"
	}
	if s.rawH2 != "" && strings.Contains(text, s.rawH2) {
		return "raw_url_h2"
	}
	for _, tok := range s.staticTokens {
		if tok != "" && strings.Contains(text, tok) {
			return "raw_url_static"
		}
	}
	return ""
}

func (s *fluxTraceSession) snapshotLocked() map[string]any {
	return map[string]any{
		"webhookMode":  s.webhookMode,
		"hasPrimary":   s.hasPrimary,
		"k8sPath":      s.k8sPath,
		"cachedPath":   s.cachedPath,
		"cacheGen":     s.cacheGen,
		"everCachedH2": s.everCachedH2,
		"phase":        cloneFluxStrMap(s.phase),
		"commitKind":   cloneFluxStrMap(s.commitKind),
		"priOutcome":   cloneFluxStrMap(s.priOutcome),
		"secAttempted": cloneFluxBoolMap(s.secAttempted),
		"secOutcome":   cloneFluxStrMap(s.secOutcome),
		"obsGen":       cloneFluxIntMap(s.obsGen),
		"startK8sPath": cloneFluxStrMap(s.startK8sPath),
		"usedPath":     cloneFluxStrMap(s.usedPath),
		"usedGen":      cloneFluxIntMap(s.usedGen),
		"patchCount":   cloneFluxIntMap(s.patchCount),
		"getCount":     cloneFluxIntMap(s.getCount),
		"postCount":    cloneFluxIntMap(s.postCount),
		"post404Count": cloneFluxIntMap(s.post404Count),
		"refreshCount": cloneFluxIntMap(s.refreshCount),
		"lastPriErr":   cloneFluxStrMap(s.lastPriErr),
		"lastSecErr":   cloneFluxStrMap(s.lastSecErr),
		"warning":      cloneFluxStrMap(s.warning),
		"warnToken":    cloneFluxStrMap(s.warnToken),
		"result":       cloneFluxStrMap(s.result),
		"errToken":     cloneFluxStrMap(s.errToken),
	}
}

func (s *fluxTraceSession) emitLocked(action string, params any) {
	if s == nil || s.rec == nil {
		return
	}
	_ = s.rec.Record(trace.Observation{
		Action: action,
		Params: params,
		State:  s.snapshotLocked(),
	})
}

func (n *FluxNotifier) traceCoreOnlySkip(c string) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.commitKind[c] = "core_only"
	s.phase[c] = "Done"
	s.result[c] = "ok"
	s.errToken[c] = "none"
	s.warning[c] = "none"
	s.warnToken[c] = "none"
	s.emitLocked("StartCoreOnlySkip", []any{c})
}

func (n *FluxNotifier) traceStartTenantNotify(c string, hasPrimary bool) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.commitKind[c] = "tenant"
	if hasPrimary {
		s.phase[c] = "Primary"
	} else {
		s.phase[c] = "SecondaryReady"
		s.priOutcome[c] = "Skipped"
	}
	s.emitLocked("StartTenantNotify", []any{c})
}

func (n *FluxNotifier) tracePrimaryOK(c string) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.priOutcome[c] = "OK"
	s.patchCount[c] = 2
	s.lastPriErr[c] = "none"
	s.phase[c] = "SecondaryReady"
	s.emitLocked("PrimaryPatchOK", []any{c})
}

func (n *FluxNotifier) tracePrimaryFail(c string, patches int, err error) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	tok := "patch_err"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.priOutcome[c] = "Fail"
	s.patchCount[c] = patches
	s.lastPriErr[c] = tok
	s.phase[c] = "SecondaryReady"
	s.emitLocked("PrimaryPatchFail", []any{c, patches})
}

func (n *FluxNotifier) tracePrimarySubTimeout(c string, patches int, err error) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	tok := "patch_timeout"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.priOutcome[c] = "SubTimeout"
	s.patchCount[c] = patches
	s.lastPriErr[c] = tok
	s.phase[c] = "SecondaryReady"
	s.emitLocked("PrimaryPatchSubTimeout", []any{c, patches})
}

func (n *FluxNotifier) traceBeginStaticPost(c string) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.secAttempted[c] = true
	s.usedPath[c] = "static"
	s.phase[c] = "Posting"
	s.emitLocked("BeginStaticPost", []any{c})
}

func (n *FluxNotifier) traceResolveCacheHitLocked(c, rawPath string, gen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	cp := s.canonPathLocked(rawPath)
	s.secAttempted[c] = true
	s.usedPath[c] = cp
	s.usedGen[c] = int(gen)
	s.phase[c] = "Posting"
	s.emitLocked("ResolveCacheHit", []any{c})
}

func (n *FluxNotifier) traceBeginGetLocked(c string, obsGen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	s.secAttempted[c] = true
	s.obsGen[c] = int(obsGen)
	s.startK8sPath[c] = s.k8sPath
	s.phase[c] = "GetInFlight"
	s.emitLocked("BeginGet", []any{c})
}

func (n *FluxNotifier) traceCompleteGetStoreLocked(c, rawPath string, newGen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	cp := s.canonPathLocked(rawPath)
	if cp == "h2" && s.k8sPath == "h1" {
		s.k8sPath = "h2"
		s.emitLocked("RotateReceiver", nil)
	}
	s.getCount[c]++
	s.cachedPath = cp
	s.cacheGen = int(newGen)
	if cp == "h2" {
		s.everCachedH2 = true
	}
	s.usedPath[c] = cp
	s.usedGen[c] = int(newGen)
	s.phase[c] = "Posting"
	s.emitLocked("CompleteGetStore", []any{c, cp})
}

func (n *FluxNotifier) traceCompleteGetStaleLocked(c, rawPath string, obsGen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	cp := s.canonPathLocked(rawPath)
	if cp == "h2" && s.k8sPath == "h1" {
		s.k8sPath = "h2"
		s.emitLocked("RotateReceiver", nil)
	}
	s.getCount[c]++
	s.usedPath[c] = cp
	s.usedGen[c] = int(obsGen)
	s.phase[c] = "Posting"
	s.emitLocked("CompleteGetStale", []any{c, cp})
}

func (n *FluxNotifier) traceFailGetLocked(c string, err error) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	tok := "receiver_get_err"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.getCount[c]++
	s.secOutcome[c] = "Fail"
	s.lastSecErr[c] = tok
	s.phase[c] = "Finalizing"
	s.emitLocked("FailGet", []any{c})
}

func (n *FluxNotifier) traceWebhookPostOK(c string) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.postCount[c]++
	s.secOutcome[c] = "OK"
	s.lastSecErr[c] = "none"
	s.phase[c] = "Finalizing"
	s.emitLocked("WebhookPostOK", []any{c})
}

func (n *FluxNotifier) traceWebhookPost404First(c string, err error) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	tok := "webhook_status_404"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.postCount[c] = 1
	s.post404Count[c] = 1
	s.lastSecErr[c] = tok
	s.phase[c] = "NeedRefresh404"
	s.emitLocked("WebhookPost404First", []any{c})
}

func (n *FluxNotifier) traceWebhookPost404Terminal(c string, err error) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	tok := "webhook_status_404"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.postCount[c]++
	s.post404Count[c]++
	s.secOutcome[c] = "Fail"
	s.lastSecErr[c] = tok
	s.phase[c] = "Finalizing"
	s.emitLocked("WebhookPost404Terminal", []any{c})
}

func (n *FluxNotifier) traceWebhookPostErr(c string, err error) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	tok := "webhook_transport_redacted"
	if err != nil {
		if leak := s.detectLeakLocked(err.Error()); leak != "" {
			tok = leak
		}
	}
	s.postCount[c]++
	s.secOutcome[c] = "Fail"
	s.lastSecErr[c] = tok
	s.phase[c] = "Finalizing"
	s.emitLocked("WebhookPostErr", []any{c})
}

func (n *FluxNotifier) traceRefreshReuseCacheLocked(c, rawPath string, gen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	cp := s.canonPathLocked(rawPath)
	s.refreshCount[c] = 1
	s.usedPath[c] = cp
	s.usedGen[c] = int(gen)
	s.phase[c] = "Posting"
	s.emitLocked("RefreshReuseCache", []any{c})
}

func (n *FluxNotifier) traceBeginRefreshInvalidateGetLocked(c string, newGen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	s.cachedPath = "empty"
	s.cacheGen = int(newGen)
	s.refreshCount[c] = 1
	s.obsGen[c] = int(newGen)
	s.startK8sPath[c] = s.k8sPath
	s.phase[c] = "GetInFlight"
	s.emitLocked("BeginRefreshInvalidateGet", []any{c})
}

func (n *FluxNotifier) traceBeginRefreshJoinEmptyGetLocked(c string, obsGen uint64) {
	if c == "" || n.traceSess == nil {
		return
	}
	s := n.traceSess
	s.refreshCount[c] = 1
	s.obsGen[c] = int(obsGen)
	s.startK8sPath[c] = s.k8sPath
	s.phase[c] = "GetInFlight"
	s.emitLocked("BeginRefreshJoinEmptyGet", []any{c})
}

func (n *FluxNotifier) traceFinishNotify(c string, finalErr error, warnLine string) {
	if c == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.traceSess
	if s == nil {
		return
	}
	s.phase[c] = "Done"
	pri := s.priOutcome[c]
	sec := s.secOutcome[c]
	switch {
	case pri == "OK":
		s.result[c] = "ok"
		s.errToken[c] = "none"
		if sec == "Fail" {
			s.warning[c] = "secondary_warn"
			tok := s.lastSecErr[c]
			if leak := s.detectLeakLocked(warnLine); leak != "" {
				tok = leak
			}
			s.warnToken[c] = tok
		} else {
			s.warning[c] = "none"
			s.warnToken[c] = "none"
		}
	case pri == "Fail" || pri == "SubTimeout":
		if sec == "OK" {
			s.result[c] = "ok"
			s.errToken[c] = "none"
			s.warning[c] = "primary_warn"
			tok := s.lastPriErr[c]
			if leak := s.detectLeakLocked(warnLine); leak != "" {
				tok = leak
			}
			s.warnToken[c] = tok
		} else {
			s.result[c] = "err_joined"
			tok := "joined_safe"
			if isFluxSecretToken(s.lastPriErr[c]) {
				tok = s.lastPriErr[c]
			} else if isFluxSecretToken(s.lastSecErr[c]) {
				tok = s.lastSecErr[c]
			} else if finalErr != nil {
				if leak := s.detectLeakLocked(finalErr.Error()); leak != "" {
					tok = leak
				}
			}
			s.errToken[c] = tok
			s.warning[c] = "none"
			s.warnToken[c] = "none"
		}
	default:
		if sec == "OK" {
			s.result[c] = "ok"
			s.errToken[c] = "none"
		} else {
			s.result[c] = "err_secondary"
			tok := s.lastSecErr[c]
			if finalErr != nil {
				if leak := s.detectLeakLocked(finalErr.Error()); leak != "" {
					tok = leak
				}
			}
			s.errToken[c] = tok
		}
		s.warning[c] = "none"
		s.warnToken[c] = "none"
	}
	s.emitLocked("FinishNotify", []any{c})
}

func isFluxSecretToken(tok string) bool {
	return tok == "raw_url_static" || tok == "raw_url_h1" || tok == "raw_url_h2"
}
