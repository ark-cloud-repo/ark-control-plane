package cache

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestSyncFromGitTreeRebuildsNodeRoleSeqAndRoles(t *testing.T) {
	nodeYAML, err := adapters.BuildNodeRolesYAML("system", "ark-lab-01", map[string]any{
		"id":         "ark-lab-01",
		"roles":      []string{"CONTROLLER", "STORAGE", "COMPUTE"},
		"update_seq": 5,
	})
	if err != nil {
		t.Fatalf("BuildNodeRolesYAML: %v", err)
	}
	p, _ := adapters.ManifestPath("system", arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, "ark-lab-01")

	st := NewStore(true)
	st.UpsertNode(&arkv1.Node{
		Name:  "ark-lab-01",
		Ready: true,
		Roles: []arkv1.NodeRole{
			arkv1.NodeRole_NODE_ROLE_CONTROLLER,
			arkv1.NodeRole_NODE_ROLE_NETWORK_GW,
		},
	})
	if err := st.SyncFromGitTree(map[string][]byte{p: nodeYAML}, &arkv1.RevisionRef{Id: "rev-1"}); err != nil {
		t.Fatalf("SyncFromGitTree: %v", err)
	}
	if seq := st.GetNodeRoleUpdateSeq("ark-lab-01"); seq != 5 {
		t.Fatalf("expected rebuilt nodeRoleSeq=5, got %d", seq)
	}
	st.UpsertNodeFromInformer(&arkv1.Node{
		Name:  "ark-lab-01",
		Ready: true,
		Roles: []arkv1.NodeRole{
			arkv1.NodeRole_NODE_ROLE_CONTROLLER,
			arkv1.NodeRole_NODE_ROLE_NETWORK_GW,
		},
	}, 4000, 0)
	got, ok := st.GetNode("ark-lab-01")
	if !ok {
		t.Fatal("ark-lab-01 missing from store")
	}
	for _, r := range got.Roles {
		if r == arkv1.NodeRole_NODE_ROLE_NETWORK_GW {
			t.Fatalf("expected rebuilt committed roles without NETWORK_GW, got %v", got.Roles)
		}
	}
}
