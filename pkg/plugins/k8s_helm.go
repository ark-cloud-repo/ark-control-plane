package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

var (
	ErrPluginHelmNotArkManaged  = errors.New("PLUGIN_HELM_RELEASE_NOT_ARK_MANAGED")
	ErrPluginHelmStateAmbiguous = errors.New("PLUGIN_HELM_RELEASE_STATE_AMBIGUOUS")

	gvrHelmRelease   = schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	gvrGitRepository = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	gvrKustomization = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
)

const fluxPruneAnnotationJSONPointer = "/metadata/annotations/kustomize.toolkit.fluxcd.io~1prune"

type FluxPluginConvergence struct {
	Ready                bool
	GitRevisionSHA       string
	AppliedRevisionSHA   string
	AttemptedRevisionSHA string
}

type PluginClusterClient interface {
	PreflightPluginUninstall(ctx context.Context, entry *CatalogEntry) error
	ReadFluxPluginConvergence(ctx context.Context) (FluxPluginConvergence, error)
	CleanupOrphanedDisabledPluginHelmRelease(ctx context.Context, entry *CatalogEntry) error
}

type KubePluginClusterClient struct {
	dyn        dynamic.Interface
	fluxNS     string
	sourceName string
	ksName     string
}

func NewKubePluginClusterClient(dyn dynamic.Interface, fluxNS, sourceName, ksName string) *KubePluginClusterClient {
	if strings.TrimSpace(fluxNS) == "" {
		fluxNS = FluxSystemNamespace
	}
	if strings.TrimSpace(sourceName) == "" {
		sourceName = "ark-state-git"
	}
	if strings.TrimSpace(ksName) == "" {
		ksName = PluginsFluxKustomization
	}
	return &KubePluginClusterClient{
		dyn:        dyn,
		fluxNS:     strings.TrimSpace(fluxNS),
		sourceName: strings.TrimSpace(sourceName),
		ksName:     strings.TrimSpace(ksName),
	}
}

func (k *KubePluginClusterClient) PreflightPluginUninstall(ctx context.Context, entry *CatalogEntry) error {
	if k == nil || k.dyn == nil || entry == nil || entry.Manifest == nil {
		return nil
	}
	id := entry.Manifest.Id
	u, err := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("preflight get HelmRelease/%s/%s: %w", PluginsNamespace, id, err)
	}
	return k.verifyOwnedPluginHelmRelease(u, entry)
}

func (k *KubePluginClusterClient) ReadFluxPluginConvergence(ctx context.Context) (FluxPluginConvergence, error) {
	if k == nil || k.dyn == nil {
		return FluxPluginConvergence{}, nil
	}
	gitObj, err := k.dyn.Resource(gvrGitRepository).Namespace(k.fluxNS).Get(ctx, k.sourceName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return FluxPluginConvergence{}, nil
		}
		return FluxPluginConvergence{}, fmt.Errorf("get GitRepository/%s/%s: %w", k.fluxNS, k.sourceName, err)
	}
	if !isFluxObjectReadyAndSynced(gitObj) {
		return FluxPluginConvergence{}, nil
	}
	rawGitRev, _, err := unstructured.NestedString(gitObj.Object, "status", "artifact", "revision")
	if err != nil {
		return FluxPluginConvergence{}, nil
	}
	gitSHA, ok := parseFluxGitSHA(rawGitRev)
	if !ok {
		return FluxPluginConvergence{}, nil
	}

	ksObj, err := k.dyn.Resource(gvrKustomization).Namespace(k.fluxNS).Get(ctx, k.ksName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return FluxPluginConvergence{}, nil
		}
		return FluxPluginConvergence{}, fmt.Errorf("get Kustomization/%s/%s: %w", k.fluxNS, k.ksName, err)
	}
	if !isFluxObjectReadyAndSynced(ksObj) {
		return FluxPluginConvergence{}, nil
	}
	rawApplied, _, err := unstructured.NestedString(ksObj.Object, "status", "lastAppliedRevision")
	if err != nil {
		return FluxPluginConvergence{}, nil
	}
	appliedSHA, ok := parseFluxGitSHA(rawApplied)
	if !ok {
		return FluxPluginConvergence{}, nil
	}
	out := FluxPluginConvergence{
		Ready:              true,
		GitRevisionSHA:     gitSHA,
		AppliedRevisionSHA: appliedSHA,
	}
	if rawAttempted, _, aErr := unstructured.NestedString(ksObj.Object, "status", "lastAttemptedRevision"); aErr == nil && strings.TrimSpace(rawAttempted) != "" {
		if attemptedSHA, aOK := parseFluxGitSHA(rawAttempted); aOK {
			out.AttemptedRevisionSHA = attemptedSHA
		} else {
			return FluxPluginConvergence{}, nil
		}
	}
	return out, nil
}

func (k *KubePluginClusterClient) CleanupOrphanedDisabledPluginHelmRelease(ctx context.Context, entry *CatalogEntry) error {
	if k == nil || k.dyn == nil || entry == nil || entry.Manifest == nil {
		return nil
	}
	id := entry.Manifest.Id
	u, err := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Get(ctx, id, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return fmt.Errorf("get HelmRelease/%s/%s: %w", PluginsNamespace, id, err)
	}
	if u.GetDeletionTimestamp() != nil {
		return nil
	}
	if err := k.verifyOwnedPluginHelmRelease(u, entry); err != nil {
		return err
	}
	rv := strings.TrimSpace(u.GetResourceVersion())
	uid := u.GetUID()
	if rv == "" || uid == "" {
		return fmt.Errorf("HelmRelease/%s/%s missing uid or resourceVersion", PluginsNamespace, id)
	}
	suspended, _, err := unstructured.NestedBool(u.Object, "spec", "suspend")
	if err != nil {
		return fmt.Errorf("%w: invalid spec.suspend", ErrPluginHelmStateAmbiguous)
	}
	if !suspended {
		return k.deleteConditional(ctx, entry, uid, rv, false)
	}
	neverInstalled, ambiguous := classifyPluginSuspendedHelmRelease(u)
	if ambiguous {
		return fmt.Errorf("%w: HelmRelease/%s/%s suspended state ambiguous", ErrPluginHelmStateAmbiguous, PluginsNamespace, id)
	}
	if neverInstalled {
		return k.deleteConditional(ctx, entry, uid, rv, true)
	}
	ops := []map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": rv},
		{"op": "test", "path": "/metadata/uid", "value": string(uid)},
		{"op": "test", "path": "/spec/suspend", "value": true},
		{"op": "replace", "path": "/spec/suspend", "value": false},
	}
	if anns := u.GetAnnotations(); anns != nil {
		if prev, ok := anns[AnnotationFluxPrune]; ok && strings.EqualFold(strings.TrimSpace(prev), "disabled") {
			ops = append(ops,
				map[string]any{"op": "test", "path": fluxPruneAnnotationJSONPointer, "value": prev},
				map[string]any{"op": "remove", "path": fluxPruneAnnotationJSONPointer},
			)
		}
	}
	payload, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	patched, pErr := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Patch(ctx, id, types.JSONPatchType, payload, metav1.PatchOptions{})
	if pErr != nil {
		if apierrors.IsNotFound(pErr) || meta.IsNoMatchError(pErr) {
			return nil
		}
		return fmt.Errorf("unsuspend HelmRelease/%s/%s: %w", PluginsNamespace, id, pErr)
	}
	nextRV := ""
	if patched != nil {
		if patched.GetUID() != "" && patched.GetUID() != uid {
			return fmt.Errorf("HelmRelease/%s/%s UID changed during unsuspend", PluginsNamespace, id)
		}
		nextRV = strings.TrimSpace(patched.GetResourceVersion())
	}
	if nextRV == "" {
		fresh, gErr := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Get(ctx, id, metav1.GetOptions{})
		if gErr != nil {
			if apierrors.IsNotFound(gErr) || meta.IsNoMatchError(gErr) {
				return nil
			}
			return gErr
		}
		if fresh.GetUID() != uid {
			return fmt.Errorf("HelmRelease/%s/%s UID changed after unsuspend", PluginsNamespace, id)
		}
		if err := k.verifyOwnedPluginHelmRelease(fresh, entry); err != nil {
			return err
		}
		nextRV = strings.TrimSpace(fresh.GetResourceVersion())
	}
	return k.deleteConditional(ctx, entry, uid, nextRV, false)
}

func (k *KubePluginClusterClient) deleteConditional(
	ctx context.Context,
	entry *CatalogEntry,
	expectedUID types.UID,
	initialRV string,
	expectSuspended bool,
) error {
	id := entry.Manifest.Id
	curRV := initialRV
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			u, err := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Get(ctx, id, metav1.GetOptions{})
			if err != nil {
				if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
					return nil
				}
				return err
			}
			if u.GetDeletionTimestamp() != nil {
				return nil
			}
			if u.GetUID() != expectedUID {
				return fmt.Errorf("HelmRelease/%s/%s UID changed before delete", PluginsNamespace, id)
			}
			if err := k.verifyOwnedPluginHelmRelease(u, entry); err != nil {
				return err
			}
			curSusp, _, sErr := unstructured.NestedBool(u.Object, "spec", "suspend")
			if sErr != nil || curSusp != expectSuspended {
				return fmt.Errorf("%w: HelmRelease/%s/%s suspend changed before delete", ErrPluginHelmStateAmbiguous, PluginsNamespace, id)
			}
			curRV = strings.TrimSpace(u.GetResourceVersion())
		}
		uidCopy := expectedUID
		rvCopy := curRV
		delErr := k.dyn.Resource(gvrHelmRelease).Namespace(PluginsNamespace).Delete(ctx, id, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{
				UID:             &uidCopy,
				ResourceVersion: &rvCopy,
			},
		})
		if delErr == nil || apierrors.IsNotFound(delErr) || meta.IsNoMatchError(delErr) {
			return nil
		}
		if apierrors.IsConflict(delErr) {
			continue
		}
		return fmt.Errorf("delete HelmRelease/%s/%s: %w", PluginsNamespace, id, delErr)
	}
	return fmt.Errorf("delete HelmRelease/%s/%s exhausted conflict retries", PluginsNamespace, id)
}

func (k *KubePluginClusterClient) verifyOwnedPluginHelmRelease(u *unstructured.Unstructured, entry *CatalogEntry) error {
	id := entry.Manifest.Id
	labels := u.GetLabels()
	if labels[LabelManagedByArk] != "true" {
		return fmt.Errorf("%w: HelmRelease/%s/%s missing %s=true", ErrPluginHelmNotArkManaged, PluginsNamespace, id, LabelManagedByArk)
	}
	if labels["kustomize.toolkit.fluxcd.io/name"] != k.ksName || labels["kustomize.toolkit.fluxcd.io/namespace"] != k.fluxNS {
		return fmt.Errorf("%w: HelmRelease/%s/%s kustomization owner mismatch", ErrPluginHelmNotArkManaged, PluginsNamespace, id)
	}
	chartName, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "chart")
	if err != nil || chartName != entry.HelmChart.Name {
		return fmt.Errorf("%w: HelmRelease/%s/%s chart mismatch", ErrPluginHelmNotArkManaged, PluginsNamespace, id)
	}
	srcName, _, err := unstructured.NestedString(u.Object, "spec", "chart", "spec", "sourceRef", "name")
	if err != nil || srcName != HelmRepoName {
		return fmt.Errorf("%w: HelmRelease/%s/%s sourceRef mismatch", ErrPluginHelmNotArkManaged, PluginsNamespace, id)
	}
	return nil
}

func isFluxObjectReadyAndSynced(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	if susp, _, err := unstructured.NestedBool(u.Object, "spec", "suspend"); err == nil && susp {
		return false
	}
	gen, _, gErr := unstructured.NestedInt64(u.Object, "metadata", "generation")
	obsGen, _, oErr := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
	if gErr != nil || oErr != nil || gen <= 0 || obsGen != gen {
		return false
	}
	conds, ok, err := unstructured.NestedSlice(u.Object, "status", "conditions")
	if err != nil || !ok {
		return false
	}
	ready := false
	for _, item := range conds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cType, _ := m["type"].(string)
		cStatus, _ := m["status"].(string)
		switch cType {
		case "Ready":
			ready = strings.EqualFold(cStatus, "True")
		case "Reconciling", "Stalled":
			if strings.EqualFold(cStatus, "True") {
				return false
			}
		}
	}
	return ready
}

func parseFluxGitSHA(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	candidate := trimmed
	if idx := strings.LastIndex(trimmed, "@sha1:"); idx >= 0 {
		candidate = trimmed[idx+len("@sha1:"):]
	} else if strings.Contains(trimmed, "@") {
		return "", false
	}
	if len(candidate) != 40 {
		return "", false
	}
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", false
		}
	}
	return strings.ToLower(candidate), true
}

func classifyPluginSuspendedHelmRelease(u *unstructured.Unstructured) (neverInstalled bool, ambiguous bool) {
	history, hasHistory, err := unstructured.NestedSlice(u.Object, "status", "history")
	if err != nil {
		return false, true
	}
	if hasHistory && len(history) > 0 {
		return false, false
	}
	lastApplied, _, err := unstructured.NestedString(u.Object, "status", "lastAppliedRevision")
	if err != nil {
		return false, true
	}
	lastRelRev := flexibleInt64(u.Object, "status", "lastReleaseRevision")
	if strings.TrimSpace(lastApplied) == "" && lastRelRev == 0 {
		return true, false
	}
	return false, true
}

func flexibleInt64(obj map[string]any, fields ...string) int64 {
	val, found, err := unstructured.NestedFieldNoCopy(obj, fields...)
	if err != nil || !found || val == nil {
		return 0
	}
	switch v := val.(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Trunc(v) == v {
			return int64(v)
		}
	}
	return 0
}
