package modules

import (
	"fmt"
	"testing"

	"github.com/akha-security/akca/engine/internal/httpclient"
)

func TestStructuralRouteTemplateNormalization(t *testing.T) {
	cases := []struct {
		method string
		url    string
		want   string
	}{
		{"get", "https://Example.Test/products/123", "GET https://example.test/products/{id}"},
		{"GET", "https://example.test/users/550e8400-e29b-41d4-a716-446655440000/profile", "GET https://example.test/users/{uuid}/profile"},
		{"GET", "https://example.test/orders/507f1f77bcf86cd799439011", "GET https://example.test/orders/{hex}"},
		{"GET", "https://example.test/reports/2026-12-21/export", "GET https://example.test/reports/{date}/export"},
		{"GET", "https://example.test/blog/winter-release-2026", "GET https://example.test/blog/{slug}"},
		{"GET", "https://example.test/items?b=2&a=1", "GET https://example.test/items?a&b"},
		{"GET", "https://example.test/items?a=9&b=8", "GET https://example.test/items?a&b"},
		{"GET", "https://example.test/static/app.js", "GET https://example.test/static/app.js"},
		{"GET", "https://example.test/api/v1-beta/users", "GET https://example.test/api/v1-beta/users"},
		{"GET", "https://example.test/oauth2_callback", "GET https://example.test/oauth2_callback"},
	}
	for _, tc := range cases {
		if got := StructuralRouteTemplate(tc.method, tc.url); got != tc.want {
			t.Fatalf("StructuralRouteTemplate(%q, %q) = %q, want %q", tc.method, tc.url, got, tc.want)
		}
	}
}

func TestClusterRouteTargetsCollapsesAndPreservesDistinct(t *testing.T) {
	var targets []ScanTarget
	for i := 1; i <= 20; i++ {
		st := ScanTarget{
			EndpointURL: fmt.Sprintf("https://example.test/products/%d", i),
			Method:      "GET",
			Parameter:   "q",
			Location:    "query",
			Priority:    i,
		}
		if i == 20 {
			st.ObservedComplete = true
			st.ObservedResponse = &httpclient.RequestResponse{}
		}
		targets = append(targets, st)
	}
	targets = append(targets,
		ScanTarget{EndpointURL: "https://example.test/products/1", Method: "POST", Parameter: "q", Location: "query"},
		ScanTarget{EndpointURL: "https://example.test/products/1", Method: "GET", Parameter: "sort", Location: "query"},
	)

	kept, collapsed := ClusterRouteTargets("xss", targets, 3)
	if collapsed != 17 {
		t.Fatalf("expected 17 collapsed targets, got %d (kept=%d)", collapsed, len(kept))
	}
	if len(kept) != 5 {
		t.Fatalf("expected 5 kept targets (3 clustered + 2 distinct), got %d", len(kept))
	}
	foundTop := false
	for _, k := range kept {
		if k.EndpointURL == "https://example.test/products/20" {
			foundTop = true
		}
	}
	if !foundTop {
		t.Fatal("expected highest-priority representative (/products/20) to be retained")
	}

	// Auth/ownership modules must never collapse distinct object instances.
	for _, mod := range []string{"idor", "tenant_isolation", "bfla", "broken_auth", "route_auth_bypass"} {
		authKept, authCollapsed := ClusterRouteTargets(mod, targets, 3)
		if authCollapsed != 0 || len(authKept) != len(targets) {
			t.Fatalf("module %s must not collapse targets: collapsed=%d kept=%d", mod, authCollapsed, len(authKept))
		}
	}
}
