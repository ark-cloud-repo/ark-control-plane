package k8s

import (
	"sort"
	"strings"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type PluginRuntimeObserver interface {
	OnPluginHelmReleaseUpdate(pluginID string, seq uint64, state string, ready bool, detail string)
	OnPluginPodUpdate(pluginID string, seq uint64, readyPods, desiredPods uint32)
	OnPluginSecretKeysUpdate(pluginID string, seq uint64, presentKeys []string, nonce string)
	OnFluxPluginsKustomizationReady()
}

type FaasRuntimeObserver interface {
	OnArkFunctionUpsert(fn *arkv1.FaasFunction)
	OnArkFunctionDelete(name string)
	ReconcileArkFunctions(fns []*arkv1.FaasFunction)
}

func (s *ClusterSyncer) SetPluginRuntimeObserver(obs PluginRuntimeObserver) {
	s.mu.Lock()
	s.pluginRuntimeObs = obs
	s.mu.Unlock()
}

func (s *ClusterSyncer) getPluginRuntimeObserver() PluginRuntimeObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pluginRuntimeObs
}

func (s *ClusterSyncer) SetFaasRuntimeObserver(obs FaasRuntimeObserver) {
	s.mu.Lock()
	s.faasRuntimeObs = obs
	s.mu.Unlock()
}

func (s *ClusterSyncer) getFaasRuntimeObserver() FaasRuntimeObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.faasRuntimeObs
}

func (s *ClusterSyncer) recordPluginHelmReleaseUpsert(u *unstructured.Unstructured) {
	obs := s.getPluginRuntimeObserver()
	if obs == nil || u == nil {
		return
	}
	pluginID := strings.TrimSpace(u.GetName())
	if labels := u.GetLabels(); labels != nil && strings.TrimSpace(labels["ark.cloud/plugin-id"]) != "" {
		pluginID = strings.TrimSpace(labels["ark.cloud/plugin-id"])
	}
	hr := parseHelmReleaseRuntimeState(u)
	state := "Installing"
	ready := false
	detail := hr.message
	switch {
	case hr.deleting:
		state = "Uninstalling"
		if detail == "" {
			detail = "Uninstalling HelmRelease"
		}
	case hr.suspended:
		state = "SuspendedOrphan"
		if detail == "" {
			detail = "HelmRelease suspended"
		}
	case hr.ready && (hr.generation == 0 || hr.observedGeneration == hr.generation):
		state = "Ready"
		ready = true
		if detail == "" {
			detail = "HelmRelease ready"
		}
	case hr.readyKnown && !hr.ready:
		reason := strings.ToLower(hr.reason)
		if strings.Contains(reason, "fail") || strings.Contains(reason, "error") || strings.Contains(reason, "stale") {
			state = "Degraded"
		} else {
			state = "Installing"
		}
	}
	s.mu.Lock()
	if s.pluginHelmSeqByID == nil {
		s.pluginHelmSeqByID = make(map[string]uint64)
	}
	s.pluginHelmSeqByID[pluginID]++
	seq := s.pluginHelmSeqByID[pluginID]
	s.mu.Unlock()
	obs.OnPluginHelmReleaseUpdate(pluginID, seq, state, ready, detail)
}

func (s *ClusterSyncer) recordPluginHelmReleaseDelete(u *unstructured.Unstructured) {
	obs := s.getPluginRuntimeObserver()
	if obs == nil || u == nil {
		return
	}
	pluginID := strings.TrimSpace(u.GetName())
	if labels := u.GetLabels(); labels != nil && strings.TrimSpace(labels["ark.cloud/plugin-id"]) != "" {
		pluginID = strings.TrimSpace(labels["ark.cloud/plugin-id"])
	}
	s.mu.Lock()
	if s.pluginHelmSeqByID == nil {
		s.pluginHelmSeqByID = make(map[string]uint64)
	}
	s.pluginHelmSeqByID[pluginID]++
	seq := s.pluginHelmSeqByID[pluginID]
	s.mu.Unlock()
	obs.OnPluginHelmReleaseUpdate(pluginID, seq, "Absent", false, "HelmRelease removed")
}

func pluginIDFromPod(u *unstructured.Unstructured) string {
	if u == nil || u.GetNamespace() != "ark-plugins" {
		return ""
	}
	labels := u.GetLabels()
	if labels == nil {
		return ""
	}
	for _, k := range []string{"ark.cloud/plugin-id", "app.kubernetes.io/instance", "app.kubernetes.io/name"} {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
	}
	return ""
}

func (s *ClusterSyncer) recordPluginPodUpsert(u *unstructured.Unstructured) {
	if u != nil && u.GetDeletionTimestamp() != nil {
		s.recordPluginPodDelete(u)
		return
	}
	pluginID := pluginIDFromPod(u)
	if pluginID == "" {
		return
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	ready := phase == "Running" && isPodConditionReady(u)
	s.mu.Lock()
	if s.pluginPodsByID == nil {
		s.pluginPodsByID = make(map[string]map[string]bool)
	}
	if s.pluginPodsByID[pluginID] == nil {
		s.pluginPodsByID[pluginID] = make(map[string]bool)
	}
	s.pluginPodsByID[pluginID][u.GetName()] = ready
	readyCount, desiredCount := countPluginPodsLocked(s.pluginPodsByID[pluginID])
	if s.pluginPodSeqByID == nil {
		s.pluginPodSeqByID = make(map[string]uint64)
	}
	s.pluginPodSeqByID[pluginID]++
	seq := s.pluginPodSeqByID[pluginID]
	s.mu.Unlock()
	if obs := s.getPluginRuntimeObserver(); obs != nil {
		obs.OnPluginPodUpdate(pluginID, seq, readyCount, desiredCount)
	}
}

func (s *ClusterSyncer) recordPluginPodDelete(u *unstructured.Unstructured) {
	pluginID := pluginIDFromPod(u)
	if pluginID == "" {
		return
	}
	s.mu.Lock()
	if s.pluginPodsByID != nil && s.pluginPodsByID[pluginID] != nil {
		delete(s.pluginPodsByID[pluginID], u.GetName())
	}
	readyCount, desiredCount := countPluginPodsLocked(s.pluginPodsByID[pluginID])
	if s.pluginPodSeqByID == nil {
		s.pluginPodSeqByID = make(map[string]uint64)
	}
	s.pluginPodSeqByID[pluginID]++
	seq := s.pluginPodSeqByID[pluginID]
	s.mu.Unlock()
	if obs := s.getPluginRuntimeObserver(); obs != nil {
		obs.OnPluginPodUpdate(pluginID, seq, readyCount, desiredCount)
	}
}

func countPluginPodsLocked(pods map[string]bool) (ready, desired uint32) {
	for _, isReady := range pods {
		desired++
		if isReady {
			ready++
		}
	}
	return ready, desired
}

func (s *ClusterSyncer) onPluginSecretUpsert(u *unstructured.Unstructured) {
	obs := s.getPluginRuntimeObserver()
	if obs == nil || u == nil || u.GetNamespace() != "ark-plugins" {
		return
	}
	pluginID := ""
	if labels := u.GetLabels(); labels != nil {
		pluginID = strings.TrimSpace(labels["ark.cloud/plugin-id"])
	}
	if pluginID == "" {
		return
	}
	var keys []string
	if dataMap, ok, _ := unstructured.NestedMap(u.Object, "data"); ok {
		for k, raw := range dataMap {
			if str, isStr := raw.(string); isStr && len(str) > 0 {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	nonce := ""
	if anns := u.GetAnnotations(); anns != nil {
		nonce = strings.TrimSpace(anns["ark.cloud/secret-revision"])
	}
	s.mu.Lock()
	if s.pluginSecretSeqByID == nil {
		s.pluginSecretSeqByID = make(map[string]uint64)
	}
	s.pluginSecretSeqByID[pluginID]++
	seq := s.pluginSecretSeqByID[pluginID]
	s.mu.Unlock()
	obs.OnPluginSecretKeysUpdate(pluginID, seq, keys, nonce)
}

func (s *ClusterSyncer) onPluginSecretDelete(u *unstructured.Unstructured) {
	obs := s.getPluginRuntimeObserver()
	if obs == nil || u == nil || u.GetNamespace() != "ark-plugins" {
		return
	}
	pluginID := ""
	if labels := u.GetLabels(); labels != nil {
		pluginID = strings.TrimSpace(labels["ark.cloud/plugin-id"])
	}
	if pluginID == "" {
		return
	}
	s.mu.Lock()
	if s.pluginSecretSeqByID == nil {
		s.pluginSecretSeqByID = make(map[string]uint64)
	}
	s.pluginSecretSeqByID[pluginID]++
	seq := s.pluginSecretSeqByID[pluginID]
	s.mu.Unlock()
	obs.OnPluginSecretKeysUpdate(pluginID, seq, nil, "")
}

func arkFunctionFromUnstructured(u *unstructured.Unstructured) *arkv1.FaasFunction {
	if u == nil {
		return nil
	}
	image, _, _ := unstructured.NestedString(u.Object, "spec", "image")
	rc, _, _ := unstructured.NestedString(u.Object, "spec", "runtimeClassName")
	idleTTL := nestedInt64(u.Object, "spec", "idleTTLSeconds")
	maxConc := nestedInt64(u.Object, "spec", "maxConcurrency")
	phaseStr, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	readyReps := nestedInt64(u.Object, "status", "readyReplicas")
	desiredReps := nestedInt64(u.Object, "status", "desiredReplicas")
	detail, _, _ := unstructured.NestedString(u.Object, "status", "message")
	handler := "kata"
	if rc != "" && rc != "kata" && rc != "kata-clh" && rc != "kata-qemu" {
		handler = rc
	}
	phase := arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_SCALED_TO_ZERO
	switch strings.ToUpper(strings.TrimSpace(phaseStr)) {
	case "COLD_STARTING", "STARTING":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_COLD_STARTING
	case "READY", "RUNNING":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_READY
	case "SCALING_DOWN", "STOPPING":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_SCALING_DOWN
	case "DEGRADED", "FAILED":
		phase = arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_DEGRADED
	}
	return &arkv1.FaasFunction{
		Name:                   u.GetName(),
		Image:                  image,
		RuntimeClassName:       rc,
		ResolvedRuntimeHandler: handler,
		IdleTtlSeconds:         uint32(idleTTL),
		MaxConcurrency:         uint32(maxConc),
		MinReplicas:            0,
		MaxReplicas:            1,
		Phase:                  phase,
		ReadyReplicas:          uint32(readyReps),
		DesiredReplicas:        uint32(desiredReps),
		StatusDetail:           detail,
		CreatedAt:              timestamppb.New(u.GetCreationTimestamp().Time),
	}
}

func (s *ClusterSyncer) onArkFunctionUpsert(u *unstructured.Unstructured) {
	obs := s.getFaasRuntimeObserver()
	if obs == nil || u == nil {
		return
	}
	obs.OnArkFunctionUpsert(arkFunctionFromUnstructured(u))
}

func (s *ClusterSyncer) ReconcilePluginRuntime() {
	s.mu.Lock()
	secretStore := s.pluginSecretStore
	podStore := s.podStore
	helmStore := s.helmStore
	s.mu.Unlock()
	if secretStore != nil {
		for _, obj := range secretStore.List() {
			if u := toUnstructured(obj); u != nil && u.GetNamespace() == "ark-plugins" {
				s.onPluginSecretUpsert(u)
			}
		}
	}
	if podStore != nil {
		for _, obj := range podStore.List() {
			if u := toUnstructured(obj); u != nil && u.GetNamespace() == "ark-plugins" && u.GetDeletionTimestamp() == nil {
				s.recordPluginPodUpsert(u)
			}
		}
	}
	if helmStore != nil {
		for _, obj := range helmStore.List() {
			if u := toUnstructured(obj); u != nil && u.GetNamespace() == "ark-plugins" {
				s.recordPluginHelmReleaseUpsert(u)
			}
		}
	}
}

func (s *ClusterSyncer) onArkFunctionDelete(u *unstructured.Unstructured) {
	obs := s.getFaasRuntimeObserver()
	if obs == nil || u == nil {
		return
	}
	obs.OnArkFunctionDelete(u.GetName())
}
