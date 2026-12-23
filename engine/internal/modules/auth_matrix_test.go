package modules

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

type authMatrixMockClient struct {
	handler func(method, rawURL, identity string) (int, string)
	calls   []string
}

func (c *authMatrixMockClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	return c.respond(method, rawURL, body, headers, "ambient"), nil
}

func (c *authMatrixMockClient) DoWithAuthProfile(_ context.Context, method, rawURL string, body []byte, headers map[string]string, profile config.AuthProfile) (httpclient.RequestResponse, error) {
	return c.respond(method, rawURL, body, headers, profile.ID), nil
}

func (c *authMatrixMockClient) DoWithoutSession(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	return c.respond(method, rawURL, body, headers, "anonymous"), nil
}

func (c *authMatrixMockClient) respond(method, rawURL string, body []byte, headers map[string]string, identity string) httpclient.RequestResponse {
	c.calls = append(c.calls, identity+" "+method+" "+rawURL)
	status, respBody := c.handler(method, rawURL, identity)
	return httpclient.RequestResponse{
		Request: httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{
			StatusCode: status,
			Body:       respBody,
			Headers:    map[string]string{"Content-Type": "application/json"},
		},
	}
}

func TestAutoMultiRoleIDORWithoutDeclaredPolicy(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"example.test"}
	// Only AuthProfiles supplied — NO RoleProfiles and NO ObjectAuthorizationPolicies!
	cfg.AuthProfiles = []config.AuthProfile{
		{ID: "alice", Name: "Alice"},
		{ID: "bob", Name: "Bob"},
	}

	client := &authMatrixMockClient{
		handler: func(_, rawURL, identity string) (int, string) {
			if identity == "anonymous" {
				return http.StatusUnauthorized, `{"error":"unauthorized"}`
			}
			switch {
			case rawURL == "https://example.test/api/orders":
				if identity == "alice" {
					return http.StatusOK, `{"orders":[{"id":"ord-alice-77","owner":"alice@example.test","amount":420}]}`
				}
				return http.StatusOK, `{"orders":[{"id":"ord-bob-88","owner":"bob@example.test","amount":95}]}`
			case strings.HasSuffix(rawURL, "/api/orders/ord-alice-77"):
				// Vulnerable: Bob can read Alice's exclusive order!
				return http.StatusOK, `{"id":"ord-alice-77","email":"alice@example.test","amount":420,"invoice":"INV-77"}`
			case strings.HasSuffix(rawURL, "/api/orders/ord-bob-88"):
				if identity == "bob" {
					return http.StatusOK, `{"id":"ord-bob-88","email":"bob@example.test","amount":95}`
				}
				return http.StatusForbidden, `{"error":"forbidden"}`
			default:
				return http.StatusNotFound, `{"error":"not found"}`
			}
		},
	}

	targets := []ScanTarget{
		{EndpointURL: "https://example.test/api/orders", Method: http.MethodGet},
		{EndpointURL: "https://example.test/api/orders/{id}", Method: http.MethodGet, Parameter: "id", Location: "path"},
	}

	runner := NewRunner("auto-idor", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	matrix := runner.PrepareAuthMatrix(context.Background(), targets)
	if matrix == nil || !matrix.HasExclusiveIDs() {
		t.Fatalf("expected exclusive IDs harvested from /api/orders, got %+v", matrix)
	}
	if len(matrix.ExclusiveIDs["alice"]) == 0 || matrix.ExclusiveIDs["alice"][0].Value != "ord-alice-77" {
		t.Fatalf("expected Alice exclusive ID ord-alice-77, got %+v", matrix.ExclusiveIDs)
	}

	findings := runner.runIDOR(context.Background(), targets[1])
	if len(findings) != 1 {
		t.Fatalf("expected 1 policy-free IDOR finding, got %d; calls=%v", len(findings), client.calls)
	}
	if findings[0].Evidence.Signal != "foreign_object_access" ||
		findings[0].Evidence.Verification.ProofType != verification.ProofIdentityBoundary ||
		!findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatalf("unexpected auto-IDOR finding proof: %+v", findings[0].Evidence)
	}
}

func TestAutoMultiRoleSharedCatalogProducesNoFalsePositive(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"example.test"}
	cfg.AuthProfiles = []config.AuthProfile{
		{ID: "alice", Name: "Alice"},
		{ID: "bob", Name: "Bob"},
	}

	client := &authMatrixMockClient{
		handler: func(_, rawURL, _ string) (int, string) {
			if strings.HasSuffix(rawURL, "/api/catalog") {
				return http.StatusOK, `{"items":[{"id":"sku-shared-1","name":"Book"},{"id":"sku-shared-2","name":"Pen"}]}`
			}
			return http.StatusOK, `{"id":"sku-shared-1","name":"Book"}`
		},
	}

	targets := []ScanTarget{
		{EndpointURL: "https://example.test/api/catalog", Method: http.MethodGet},
		{EndpointURL: "https://example.test/api/catalog/{id}", Method: http.MethodGet, Parameter: "id", Location: "path"},
	}

	runner := NewRunner("shared-catalog", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	matrix := runner.PrepareAuthMatrix(context.Background(), targets)
	if matrix == nil || matrix.HasExclusiveIDs() {
		t.Fatalf("shared catalog must not yield exclusive IDs, got %+v", matrix.ExclusiveIDs)
	}
	findings := runner.runIDOR(context.Background(), targets[1])
	if len(findings) != 0 {
		t.Fatalf("shared catalog must not trigger IDOR finding, got %+v", findings)
	}
}

func TestAutoTenantIsolationWithoutDeclaredPolicy(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"example.test"}
	cfg.AuthProfiles = []config.AuthProfile{
		{ID: "acme-user", Name: "Acme User"},
		{ID: "beta-user", Name: "Beta User"},
	}

	client := &authMatrixMockClient{
		handler: func(_, rawURL, identity string) (int, string) {
			if identity == "anonymous" {
				return http.StatusUnauthorized, `{"error":"unauthorized"}`
			}
			switch {
			case rawURL == "https://example.test/api/me":
				if identity == "acme-user" {
					return http.StatusOK, `{"email":"u1@acme.test","tenant_id":"tenant-acme"}`
				}
				return http.StatusOK, `{"email":"u2@beta.test","tenant_id":"tenant-beta"}`
			case strings.Contains(rawURL, "tenant_id=tenant-acme"):
				// Cross-tenant leak!
				return http.StatusOK, `{"tenant_id":"tenant-acme","invoice":"INV-9001","email":"billing@acme.test","amount":5000}`
			case strings.Contains(rawURL, "tenant_id=tenant-beta"):
				if identity == "beta-user" {
					return http.StatusOK, `{"tenant_id":"tenant-beta","invoice":"INV-2002","email":"billing@beta.test","amount":120}`
				}
				return http.StatusForbidden, `{"error":"forbidden"}`
			default:
				return http.StatusNotFound, `{"error":"not found"}`
			}
		},
	}

	targets := []ScanTarget{
		{EndpointURL: "https://example.test/api/me", Method: http.MethodGet},
		{EndpointURL: "https://example.test/api/invoices", Method: http.MethodGet, Parameter: "tenant_id", Location: "query"},
	}

	runner := NewRunner("auto-tenant", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	matrix := runner.PrepareAuthMatrix(context.Background(), targets)
	if matrix == nil || !matrix.HasDistinctTenants() {
		t.Fatalf("expected distinct tenants inferred, got %+v", matrix)
	}

	findings := runner.runTenantIsolation(context.Background(), targets[1])
	if len(findings) != 1 {
		t.Fatalf("expected 1 policy-free tenant isolation finding, got %d; calls=%v", len(findings), client.calls)
	}
	if findings[0].Severity != "Critical" || findings[0].Evidence.Signal != "cross_tenant_access_confirmed" ||
		!findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatalf("unexpected auto tenant isolation finding: %+v", findings[0])
	}
}

func TestEmpiricalPrivilegeInferenceAndPolicyFreeBFLA(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"example.test"}
	// Deliberately opaque names — NO "admin" / "privileged" keywords!
	cfg.AuthProfiles = []config.AuthProfile{
		{ID: "acct-1", Name: "Account One"},
		{ID: "acct-2", Name: "Account Two"},
	}

	client := &authMatrixMockClient{
		handler: func(_, rawURL, identity string) (int, string) {
			if identity == "anonymous" {
				return http.StatusUnauthorized, `{"error":"unauthorized"}`
			}
			switch rawURL {
			case "https://example.test/api/system/settings":
				// Properly enforced: acct-1 allowed, acct-2 denied -> proves acct-1 > acct-2.
				if identity == "acct-1" {
					return http.StatusOK, `{"system_config":{"mfa":true},"email":"ops@example.test"}`
				}
				return http.StatusForbidden, `{"error":"forbidden"}`
			case "https://example.test/api/v1/reports/users":
				// Non-/admin route missing RBAC check: both roles receive multi-user admin collection!
				return http.StatusOK, `[{"id":"u1","email":"alice@example.test","role":"admin"},{"id":"u2","email":"bob@example.test","role":"member"}]`
			default:
				return http.StatusNotFound, `{"error":"not found"}`
			}
		},
	}

	targets := []ScanTarget{
		{EndpointURL: "https://example.test/api/system/settings", Method: http.MethodGet},
		{EndpointURL: "https://example.test/api/v1/reports/users", Method: http.MethodGet},
	}

	runner := NewRunner("auto-bfla", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	matrix := runner.PrepareAuthMatrix(context.Background(), targets)
	if matrix == nil || !matrix.HasPrivilegePairs() {
		t.Fatalf("expected empirical privilege pair acct-1 -> acct-2, got %+v", matrix)
	}
	if matrix.PrivilegePairs[0].High.Auth.ID != "acct-1" || matrix.PrivilegePairs[0].Low.Auth.ID != "acct-2" ||
		matrix.PrivilegePairs[0].Reason != "empirical_access_dominance" {
		t.Fatalf("unexpected inferred privilege pair: %+v", matrix.PrivilegePairs[0])
	}

	findings := runner.runBFLA(context.Background(), targets[1])
	if len(findings) != 1 {
		t.Fatalf("expected 1 empirically inferred BFLA finding, got %d; calls=%v", len(findings), client.calls)
	}
	if findings[0].Evidence.Signal != "privileged_read_access" ||
		findings[0].Evidence.Verification.ProofType != verification.ProofIdentityBoundary ||
		!findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatalf("unexpected BFLA finding proof: %+v", findings[0].Evidence)
	}
}
