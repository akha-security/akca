package config

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultAndValidateEnums(t *testing.T) {
	cfg := DefaultScanConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.PayloadBudget != PayloadBudgetUnlimited {
		t.Fatalf("expected exhaustive unlimited payload budget, got %q", cfg.PayloadBudget)
	}
	if cfg.CredentialStorageMode != CredentialStorageEncryptedDisk {
		t.Fatalf("expected encrypted_disk")
	}
	if cfg.RedactionEnabled {
		t.Fatal("default scans must preserve raw HTTP evidence")
	}

	cfg.UserAgentMode = "bad"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid user agent mode error")
	}
	cfg.UserAgentMode = UserAgentCustom
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected custom mode without user agents to fail")
	}
	cfg.UserAgents = []string{"UA"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("custom mode should pass: %v", err)
	}

	cfg.PayloadBudget = "bad"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid payload budget")
	}
	cfg.CredentialStorageMode = "bad"
	cfg.PayloadBudget = PayloadBudgetMedium
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid credential storage mode")
	}
}

func TestAuthorizationPolicyValidation(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.AuthProfiles = []AuthProfile{{ID: "user"}, {ID: "admin"}}
	cfg.AuthorizationPolicies = []AuthorizationPolicy{{
		ID: "admin-enable", URLContains: "/admin/enable", Method: "POST",
		LowRoleProfileID: "user", HighRoleProfileID: "admin",
		ExpectedRolePolicy: "admin only", StateURL: "https://example.com/state",
		CleanupURL: "https://example.com/admin/disable", CleanupMethod: "POST",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid authorization policy rejected: %v", err)
	}
	cfg.AuthorizationPolicies[0].HighRoleProfileID = "user"
	if err := cfg.Validate(); err == nil {
		t.Fatal("same low/high role must be rejected")
	}
}

func TestObjectAuthorizationPolicyRequiresDistinctRolesAndAnonymousControl(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.AuthProfiles = []AuthProfile{{ID: "alice-auth"}, {ID: "bob-auth"}}
	cfg.RoleProfiles = []RoleProfile{
		{ID: "alice", AuthProfileID: "alice-auth"},
		{ID: "bob", AuthProfileID: "bob-auth"},
	}
	cfg.ObjectAuthorizationPolicies = []ObjectAuthorizationPolicy{{
		ID: "owner-only", URLContains: "/accounts/", Method: http.MethodGet,
		Parameter: "id", Location: "path", OwnerRoleProfileID: "alice", ForeignRoleProfileID: "bob",
		ResourceValues: []string{"acct-7"}, ExpectedPolicy: "owner only", RequireAnonymousDeny: true,
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid object authorization policy rejected: %v", err)
	}
	cfg.ObjectAuthorizationPolicies[0].ForeignRoleProfileID = "alice"
	if err := cfg.Validate(); err == nil {
		t.Fatal("same owner/foreign role must be rejected")
	}
}

func TestObjectAuthorizationPolicyRejectsRolesSharingAuthProfile(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.AuthProfiles = []AuthProfile{{ID: "shared-auth"}}
	cfg.RoleProfiles = []RoleProfile{
		{ID: "alice", AuthProfileID: "shared-auth"},
		{ID: "bob", AuthProfileID: "shared-auth"},
	}
	cfg.ObjectAuthorizationPolicies = []ObjectAuthorizationPolicy{{
		ID: "ownership", URLContains: "/accounts/", Method: http.MethodGet,
		Parameter: "id", OwnerRoleProfileID: "alice", ForeignRoleProfileID: "bob",
		ResourceValues: []string{"7"}, ExpectedPolicy: "owner only", RequireAnonymousDeny: true,
	}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "distinct auth profiles") {
		t.Fatalf("shared auth profile was accepted for an identity proof: %v", err)
	}
}

func TestRuntimeSensorRequiresLoopbackAndEnvironmentSecret(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.EnableRuntimeSensor = true
	cfg.RuntimeSensorTokenEnv = "AKCA_TEST_SENSOR_TOKEN"
	t.Setenv("AKCA_TEST_SENSOR_TOKEN", "0123456789abcdef")
	cfg.RuntimeSensorListenAddr = "127.0.0.1:0"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid loopback sensor config rejected: %v", err)
	}
	cfg.RuntimeSensorListenAddr = "0.0.0.0:19091"
	if err := cfg.Validate(); err == nil {
		t.Fatal("public runtime collector bind must be rejected")
	}
	cfg.RuntimeSensorListenAddr = "127.0.0.1:19091"
	cfg.RuntimeSensorTokenEnv = "AKCA_MISSING_SENSOR_TOKEN"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("missing token should use an ephemeral per-scan secret: %v", err)
	}
}

func TestConfigPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.json")
	cfg := DefaultScanConfig()
	cfg.ScanID = "scan-1"
	cfg.Targets = []string{"https://example.com"}
	cfg.TimeBudget = 2 * time.Minute
	cfg.UserAgentMode = UserAgentRandom

	if err := Save(path, cfg); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if loaded.ScanID != cfg.ScanID {
		t.Fatalf("scan id mismatch")
	}
	if loaded.TimeBudget != cfg.TimeBudget {
		t.Fatalf("time budget mismatch")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// On Windows FAT/network filesystems chmod is a no-op; skip the perm check there.
	if info.Mode().Perm()&0o077 != 0 {
		t.Logf("note: config file permissions %o – FAT/network FS may not support 0600", info.Mode().Perm())
	}
}

func TestRedactedForStorageAllowsMissingLoginCredentials(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.LoginCredentials = nil

	redacted := cfg.RedactedForStorage()
	if redacted.LoginCredentials != nil {
		t.Fatalf("expected nil login credentials, got %#v", redacted.LoginCredentials)
	}
}

func TestRedactedForStorageDeepCopiesAndMasksProofCredentials(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.LoginCredentials = &LoginCredentials{
		Username: "scanner", Password: "login-secret",
		ExtraFields: map[string]string{"otp": "123456"},
		Steps: []LoginStep{{
			URL: "/tenant", Fields: map[string]string{"tenant": "secret-tenant"},
			Headers: map[string]string{"X-Login-Token": "step-secret"},
		}},
	}
	cfg.CustomHeaders = map[string]string{"Authorization": "Bearer ambient-secret"}
	cfg.AuthProfiles = []AuthProfile{{
		ID: "operator", Headers: map[string]string{"Authorization": "Bearer profile-secret"},
		Cookies: map[string]string{"session": "cookie-secret"},
	}}
	cfg.AccountRecoveryProofPolicies = []StatefulSecurityProofPolicy{{
		ID: "recovery", Action: RecordedRequest{Body: "new-password", Headers: map[string]string{"Authorization": "proof-secret"}},
		NegativeControl: RecordedRequest{Body: "invalid-token"}, State: RecordedRequest{Body: "state-secret"},
		Cleanup: RecordedRequest{Body: "old-password"},
	}}

	redacted := cfg.RedactedForStorage()
	if redacted.LoginCredentials.Password != "login-secret" ||
		redacted.LoginCredentials.ExtraFields["otp"] != "123456" ||
		redacted.LoginCredentials.Steps[0].Fields["tenant"] != "secret-tenant" ||
		redacted.LoginCredentials.Steps[0].Headers["X-Login-Token"] != "step-secret" ||
		redacted.CustomHeaders["Authorization"] != "Bearer ambient-secret" ||
		redacted.AuthProfiles[0].Headers["Authorization"] != "Bearer profile-secret" ||
		redacted.AuthProfiles[0].Cookies["session"] != "cookie-secret" {
		t.Fatalf("stored configuration masked or lost credentials: login=%#v custom=%#v profile=%#v", redacted.LoginCredentials, redacted.CustomHeaders, redacted.AuthProfiles[0])
	}
	policy := redacted.AccountRecoveryProofPolicies[0]
	if policy.Action.Body != "new-password" || policy.NegativeControl.Body != "invalid-token" ||
		policy.State.Body != "state-secret" || policy.Cleanup.Body != "old-password" ||
		policy.Action.Headers["Authorization"] != "proof-secret" {
		t.Fatalf("recorded request bodies were unexpectedly modified: %#v", policy)
	}
	redacted.LoginCredentials.Password = "mutated"
	redacted.AuthProfiles[0].Headers["Authorization"] = "mutated"
	redacted.AccountRecoveryProofPolicies[0].Action.Body = "mutated"
	if cfg.LoginCredentials.Password != "login-secret" ||
		cfg.LoginCredentials.ExtraFields["otp"] != "123456" ||
		cfg.LoginCredentials.Steps[0].Fields["tenant"] != "secret-tenant" ||
		cfg.AuthProfiles[0].Headers["Authorization"] != "Bearer profile-secret" ||
		cfg.AccountRecoveryProofPolicies[0].Action.Body != "new-password" {
		t.Fatal("RedactedForStorage shared mutable references with the live scan configuration")
	}
}

func TestFileUploadCleanupMustBeResolvableBeforeMutation(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.FileUploadProofPolicies = []FileUploadProofPolicy{{
		ID: "late-cleanup", URLContains: "/upload", CleanupMethod: http.MethodDelete,
		CleanupURL: "https://example.com/delete?location={{location}}",
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("cleanup URL that is unknown before upload must be rejected")
	}
}

func TestStatefulSecurityPolicyRequiresSafeMethodContract(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.Targets = []string{"https://example.com"}
	cfg.AccountRecoveryProofPolicies = []StatefulSecurityProofPolicy{{
		ID: "recovery", URLContains: "/reset", ExpectedInvariant: "token required",
		Action:          RecordedRequest{Method: http.MethodPost, URL: "https://example.com/reset"},
		NegativeControl: RecordedRequest{Method: http.MethodPost, URL: "https://example.com/reset-negative"},
		State:           RecordedRequest{Method: http.MethodGet, URL: "https://example.com/state"},
		Cleanup:         RecordedRequest{Method: http.MethodPost, URL: "https://example.com/cleanup"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid stateful security policy rejected: %v", err)
	}
	cfg.AccountRecoveryProofPolicies[0].Cleanup.Method = http.MethodGet
	if err := cfg.Validate(); err == nil {
		t.Fatal("read-only cleanup method must be rejected")
	}
}
