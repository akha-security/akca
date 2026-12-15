package config

import "testing"

func TestRedactedForStoragePreservesAuthorizationBodies(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.AuthorizationPolicies = []AuthorizationPolicy{{ActionBody: `{"role":"admin"}`, CleanupBody: `{"role":"user"}`}}
	copied := cfg.RedactedForStorage()
	if copied.AuthorizationPolicies[0].ActionBody != `{"role":"admin"}` || copied.AuthorizationPolicies[0].CleanupBody != `{"role":"user"}` {
		t.Fatal("stored bodies were masked")
	}
	copied.AuthorizationPolicies[0].ActionBody = "mutated"
	if cfg.AuthorizationPolicies[0].ActionBody != `{"role":"admin"}` || cfg.AuthorizationPolicies[0].CleanupBody != `{"role":"user"}` {
		t.Fatal("copy mutated executable action or cleanup")
	}
}
