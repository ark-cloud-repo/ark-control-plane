package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestFluxNotifierStoragePathRouting(t *testing.T) {
	cases := []struct {
		name        string
		paths       []string
		wantTargets []string
	}{
		{
			name:        "storage infra only",
			paths:       []string{"storage/infra/pools/nfs-nas.yaml"},
			wantTargets: []string{"gitrepositories/ark-state-git", "kustomizations/ark-storage-infra"},
		},
		{
			name:        "storage infra and clusters",
			paths:       []string{"storage/infra/claims/node-1--abcd.yaml", "storage/clusters/rook-ceph-cluster.yaml"},
			wantTargets: []string{"gitrepositories/ark-state-git", "kustomizations/ark-storage-infra", "kustomizations/ark-storage-clusters"},
		},
		{
			name:        "storage prefix root",
			paths:       []string{"storage/"},
			wantTargets: []string{"gitrepositories/ark-state-git", "kustomizations/ark-storage-infra", "kustomizations/ark-storage-clusters"},
		},
		{
			name:        "tenants only",
			paths:       []string{"tenants/prod-core/vm-a.yaml"},
			wantTargets: []string{"gitrepositories/ark-state-git", "kustomizations/ark-tenants"},
		},
		{
			name:        "core only skips all patches",
			paths:       []string{"core/system-release.yaml"},
			wantTargets: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var patched []string

			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
					if len(parts) >= 2 {
						mu.Lock()
						patched = append(patched, parts[len(parts)-2]+"/"+parts[len(parts)-1])
						mu.Unlock()
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer apiSrv.Close()

			dyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
			if err != nil {
				t.Fatalf("dynamic.NewForConfig: %v", err)
			}
			notifier := NewFluxNotifier("", "").
				WithKubernetesClient(dyn, DefaultFluxNamespace, "", "").
				WithFluxTargets(DefaultFluxSourceName, DefaultFluxKustomizationName)

			if err := notifier.Notify(context.Background(), "rev-1", "system", tc.paths); err != nil {
				t.Fatalf("Notify: %v", err)
			}

			mu.Lock()
			got := append([]string(nil), patched...)
			mu.Unlock()
			if !reflect.DeepEqual(got, tc.wantTargets) {
				t.Fatalf("patched targets = %v, want %v", got, tc.wantTargets)
			}
			for _, p := range got {
				if strings.Contains(p, "ark-static-infra") {
					t.Fatalf("must never patch ark-static-infra, got %v", got)
				}
			}
		})
	}
}
