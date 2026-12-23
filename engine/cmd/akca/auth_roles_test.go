package main

import (
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
)

func TestApplyCLIAuthRoles_TwoUserIDOR(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}

	primaryHeaders := map[string]string{"Authorization": "Bearer token-a"}
	err := applyCLIAuthRoles(&cfg, "sid=alpha", primaryHeaders, "sid=beta", []string{"Authorization: Bearer token-b"}, "", nil)
	if err != nil {
		t.Fatalf("applyCLIAuthRoles failed: %v", err)
	}
	if len(cfg.AuthProfiles) != 2 || len(cfg.RoleProfiles) != 2 {
		t.Fatalf("expected 2 auth and 2 role profiles, got auth=%d role=%d", len(cfg.AuthProfiles), len(cfg.RoleProfiles))
	}
	if cfg.AuthProfiles[0].ID != "user_a" || cfg.AuthProfiles[0].Cookies["sid"] != "alpha" {
		t.Fatalf("unexpected user_a profile: %+v", cfg.AuthProfiles[0])
	}
	if cfg.AuthProfiles[1].ID != "user_b" || cfg.AuthProfiles[1].Cookies["sid"] != "beta" || cfg.AuthProfiles[1].Headers["Authorization"] != "Bearer token-b" {
		t.Fatalf("unexpected user_b profile: %+v", cfg.AuthProfiles[1])
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() failed: %v", err)
	}
}

func TestApplyCLIAuthRoles_AdminAndRegularUserBFLA(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}

	err := applyCLIAuthRoles(&cfg, "session=user1", nil, "", nil, "session=admin1", []string{"X-Role: admin"})
	if err != nil {
		t.Fatalf("applyCLIAuthRoles failed: %v", err)
	}
	if len(cfg.AuthProfiles) != 2 || len(cfg.RoleProfiles) != 2 {
		t.Fatalf("expected 2 auth and 2 role profiles, got auth=%d role=%d", len(cfg.AuthProfiles), len(cfg.RoleProfiles))
	}
	if cfg.AuthProfiles[0].ID != "user_a" || cfg.AuthProfiles[1].ID != "admin" {
		t.Fatalf("expected user_a and admin, got %q and %q", cfg.AuthProfiles[0].ID, cfg.AuthProfiles[1].ID)
	}
	if cfg.AuthProfiles[1].Headers["X-Role"] != "admin" {
		t.Fatalf("expected admin header preserved, got %+v", cfg.AuthProfiles[1].Headers)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() failed: %v", err)
	}
}

func TestApplyCLIAuthRoles_NoAlternateRolesIsNoOp(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}

	if err := applyCLIAuthRoles(&cfg, "sid=only", nil, "", nil, "", nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.AuthProfiles) != 0 || len(cfg.RoleProfiles) != 0 {
		t.Fatalf("expected no profiles when no alternate role flags provided")
	}
}

func TestApplyCLIAuthRoles_ConfigFallbackAndUnpairedError(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}
	cfg.SessionCookies = map[string]string{"session": "from-config"}
	if err := applyCLIAuthRoles(&cfg, "", nil, "session=beta", nil, "", nil); err != nil {
		t.Fatalf("expected config fallback to succeed: %v", err)
	}
	if len(cfg.AuthProfiles) != 2 || cfg.AuthProfiles[0].ID != "user_a" || cfg.AuthProfiles[0].Cookies["session"] != "from-config" {
		t.Fatalf("expected user_a from config fallback, got %+v", cfg.AuthProfiles)
	}

	emptyCfg := config.DefaultScanConfig()
	emptyCfg.Targets = []string{"https://app.example.test"}
	if err := applyCLIAuthRoles(&emptyCfg, "", nil, "session=only-b", nil, "", nil); err == nil {
		t.Fatal("expected error when alternate role flag has no primary credentials")
	}
}
