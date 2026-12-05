package gitengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-git/v5/plumbing"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	ErrStaleHeadRevision        = errors.New("head revision changed since simulation")
	ErrResourceRevisionConflict = errors.New("resource modified concurrently")
	ErrNoDiffWithHead           = errors.New("resource matches current HEAD revision")
	ErrResourceNotFound         = errors.New("resource not found at revision")
)

type SnapshotMeta struct {
	RevisionID     string
	HeadRevisionID string
	Title          string
	Actor          string
	CommittedAt    *timestamppb.Timestamp
	Resources      []*arkv1.ResourceStateEntry
}

func ParseResourceKind(raw string) (arkv1.ResourceKind, error) {
	norm := strings.TrimSpace(raw)
	switch strings.ToLower(norm) {
	case "virtual-machine", "virtualmachine", "vm", "resource_kind_virtual_machine":
		return arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, nil
	case "pod", "container", "resource_kind_pod":
		return arkv1.ResourceKind_RESOURCE_KIND_POD, nil
	case "vpc", "resource_kind_vpc":
		return arkv1.ResourceKind_RESOURCE_KIND_VPC, nil
	case "subnet", "resource_kind_subnet":
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET, nil
	case "floating-ip", "floatingip", "fip", "resource_kind_floating_ip":
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP, nil
	case "volume", "pvc", "resource_kind_volume":
		return arkv1.ResourceKind_RESOURCE_KIND_VOLUME, nil
	case "node-roles", "noderoles", "resource_kind_node_roles":
		return arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, nil
	case "plugin", "resource_kind_plugin":
		return arkv1.ResourceKind_RESOURCE_KIND_PLUGIN, nil
	default:
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, fmt.Errorf("unsupported resource kind %q", raw)
	}
}

func (e *Engine) GetRevisionSnapshotDetailed(tenant, revID string) (*SnapshotMeta, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	commit, err := e.resolveCommitLocked(revID)
	if err != nil {
		return nil, err
	}
	snapFiles, err := readTreeFiles(commit)
	if err != nil {
		return nil, err
	}

	headRef, err := e.repo.Head()
	if err != nil {
		return nil, err
	}
	headCommit, err := e.repo.CommitObject(headRef.Hash())
	if err != nil {
		return nil, err
	}
	headFiles, err := readTreeFiles(headCommit)
	if err != nil {
		return nil, err
	}

	title := strings.TrimSpace(strings.Split(commit.Message, "\n")[0])
	actor := commit.Author.Name
	if ev, ok := parseCommitActivity(commit); ok {
		if ev.Title != "" {
			title = ev.Title
		}
		if ev.Actor != "" {
			actor = ev.Actor
		}
	}

	paths := make([]string, 0, len(snapFiles))
	for p := range snapFiles {
		if strings.HasSuffix(p, "/manifest.yaml") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	entries := make([]*arkv1.ResourceStateEntry, 0, len(paths))
	for _, p := range paths {
		parts := strings.Split(p, "/")
		if len(parts) != 5 || parts[0] != "tenants" {
			continue
		}
		if tenant != "" && parts[1] != tenant {
			continue
		}
		snapDoc, parseErr := adapters.ParseManifest(snapFiles[p])
		if parseErr != nil {
			continue
		}
		id := snapDoc.Metadata.Annotations["ark.cloud/resource-id"]
		if id == "" {
			id = snapDoc.Metadata.Name
		}

		diffState := arkv1.SnapshotDiffState_SNAPSHOT_DIFF_STATE_UNCHANGED
		var deltas []*arkv1.FieldDelta
		headRaw, inHead := headFiles[p]
		if !inHead {
			diffState = arkv1.SnapshotDiffState_SNAPSHOT_DIFF_STATE_DELETED_SINCE
			deltas = append(deltas, &arkv1.FieldDelta{
				Field:       "state",
				BeforeValue: "present",
				AfterValue:  "deleted",
			})
		} else if !bytes.Equal(headRaw, snapFiles[p]) {
			diffState = arkv1.SnapshotDiffState_SNAPSHOT_DIFF_STATE_MODIFIED_SINCE
			if headDoc, err := adapters.ParseManifest(headRaw); err == nil {
				deltas = ComputeSpecDeltas(headDoc.Spec, snapDoc.Spec)
			}
		}

		entries = append(entries, &arkv1.ResourceStateEntry{
			Kind:         snapDoc.Kind,
			Id:           id,
			Name:         snapDoc.Metadata.Name,
			Relations:    adapters.ExtractRelations(snapDoc),
			Summary:      adapters.SummarizeDocument(snapDoc),
			DiffVsHead:   diffState,
			Attributes:   extractAttributes(snapDoc),
			DeltasVsHead: deltas,
		})
	}

	return &SnapshotMeta{
		RevisionID:     commit.Hash.String(),
		HeadRevisionID: headCommit.Hash.String(),
		Title:          title,
		Actor:          actor,
		CommittedAt:    timestamppb.New(commit.Author.When.UTC()),
		Resources:      entries,
	}, nil
}

func (e *Engine) ExtractResourceAtRevision(tenant, revID string, kind arkv1.ResourceKind, name string) ([]byte, *adapters.ManifestDocument, string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	commit, err := e.resolveCommitLocked(revID)
	if err != nil {
		return nil, nil, "", err
	}
	files, err := readTreeFiles(commit)
	if err != nil {
		return nil, nil, "", err
	}
	manifestPath, err := adapters.ManifestPath(tenant, kind, name)
	if err != nil {
		return nil, nil, "", err
	}
	raw, ok := files[manifestPath]
	if !ok {
		return nil, nil, "", ErrResourceNotFound
	}
	doc, err := adapters.ParseManifest(raw)
	if err != nil {
		return nil, nil, "", err
	}
	return raw, doc, commit.Hash.String(), nil
}

func (e *Engine) CommitSingleResourceForward(
	ctx context.Context,
	actor, sourceIP, tenant, expectedHeadRevID string,
	kind arkv1.ResourceKind,
	name string,
	content []byte,
	title string,
	timing *arkv1.ValidationTiming,
	actions []*arkv1.ActionItem,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	manifestPath, err := adapters.ManifestPath(tenant, kind, name)
	if err != nil {
		return nil, nil, err
	}

	if err := e.lease.Acquire(ctx); err != nil {
		return nil, nil, err
	}
	defer func() { _ = e.lease.Release(ctx) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	head, err := e.repo.Head()
	if err != nil {
		return nil, nil, ErrRevisionNotFound
	}
	if strings.TrimSpace(expectedHeadRevID) != "" && head.Hash().String() != expectedHeadRevID {
		return nil, nil, ErrStaleHeadRevision
	}
	headCommit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, nil, err
	}
	files, err := readTreeFiles(headCommit)
	if err != nil {
		return nil, nil, err
	}
	if curRaw, ok := files[manifestPath]; ok && bytes.Equal(curRaw, content) {
		return nil, nil, ErrNoDiffWithHead
	}

	copied := make([]byte, len(content))
	copy(copied, content)
	files[manifestPath] = copied

	treeHash, err := writeTreeFiles(e.repo, files)
	if err != nil {
		return nil, nil, err
	}

	return e.commitTreeLocked(
		actor,
		sourceIP,
		tenant,
		title,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		timing,
		actions,
		treeHash,
		[]plumbing.Hash{head.Hash()},
	)
}

func ComputeSpecDeltas(currentSpec, targetSpec map[string]any) []*arkv1.FieldDelta {
	keysMap := make(map[string]bool)
	for k := range currentSpec {
		keysMap[k] = true
	}
	for k := range targetSpec {
		keysMap[k] = true
	}
	keys := make([]string, 0, len(keysMap))
	for k := range keysMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var deltas []*arkv1.FieldDelta
	for _, k := range keys {
		before := formatSpecValue(currentSpec[k])
		after := formatSpecValue(targetSpec[k])
		if before != after {
			deltas = append(deltas, &arkv1.FieldDelta{
				Field:       k,
				BeforeValue: before,
				AfterValue:  after,
			})
		}
	}
	return deltas
}

func extractAttributes(doc *adapters.ManifestDocument) map[string]string {
	attrs := make(map[string]string)
	if doc == nil || doc.Spec == nil {
		return attrs
	}
	for _, key := range []string{"vcpu", "memory_mib", "image_ref", "cidr_block", "gateway_ip", "vlan_id", "vpc_id", "pool_name", "size_gib"} {
		if v, ok := doc.Spec[key]; ok && v != nil {
			attrs[key] = fmt.Sprint(v)
		}
	}
	if nics, ok := doc.Spec["nics"].([]any); ok && len(nics) > 0 {
		if m, ok := nics[0].(map[string]any); ok {
			if ip, ok := m["ip_address"].(string); ok && ip != "" {
				attrs["ip_address"] = ip
			}
			if sub, ok := m["subnet_id"].(string); ok && sub != "" {
				attrs["subnet_id"] = sub
			}
		}
	}
	return attrs
}

func formatSpecValue(v any) string {
	if v == nil {
		return "none"
	}
	return fmt.Sprint(v)
}
