package sessionhealer

import "testing"

func TestDetectSilentSessionDriftAndGraphQLUnauthenticated(t *testing.T) {
	// GraphQL HTTP 200 UNAUTHENTICATED
	gqlBody := `{"data":null,"errors":[{"message":"not signed in","extensions":{"code":"UNAUTHENTICATED"}}]}`
	if lost, reason := DetectSessionLoss(200, nil, gqlBody); !lost || reason != ReasonTokenExpired {
		t.Fatalf("expected GraphQL UNAUTHENTICATED detection, got lost=%v reason=%q", lost, reason)
	}

	// Turkish login redirect
	if lost, reason := DetectSessionLoss(302, map[string]string{"Location": "https://app.test/giris-yap"}, ""); !lost || reason != ReasonLoginRedirect {
		t.Fatalf("expected Turkish login redirect detection, got lost=%v reason=%q", lost, reason)
	}

	// Silent HTTP 200 password form fallback
	authBody := `<html><body><nav>My Account | Logout</nav><main>{"email":"alice@example.com"}</main></body></html>`
	fp := BuildSessionFingerprint(200, map[string]string{"Content-Type": "text/html"}, authBody)
	if fp.HasPasswordForm || len(fp.AuthMarkers) == 0 {
		t.Fatalf("unexpected baseline fingerprint: %+v", fp)
	}
	guestLogin := `<html><body><h1>Sign In</h1><form><input type="password" name="pw"></form></body></html>`
	if drifted, reason := fp.DetectSilentDrift(200, nil, guestLogin); !drifted || reason != ReasonSilentGuestFallback {
		t.Fatalf("expected silent login form drift, got drifted=%v reason=%q", drifted, reason)
	}

	// Guest shell without password form, auth markers vanished
	guestShell := `<html><body><h1>Please log in to continue</h1></body></html>`
	if drifted, reason := fp.DetectSilentDrift(200, nil, guestShell); !drifted || reason != ReasonSilentGuestFallback {
		t.Fatalf("expected silent guest shell drift, got drifted=%v reason=%q", drifted, reason)
	}

	// Still authenticated page must NOT drift
	stillAuth := `<html><body><nav>Logout</nav><p>Welcome back</p></body></html>`
	if drifted, _ := fp.DetectSilentDrift(200, nil, stillAuth); drifted {
		t.Fatal("authenticated page must not trigger silent session drift")
	}

	// JSON API response with last_login field must NOT trigger silent guest drift
	jsonAPI := `{"user":"alice","last_login":"2026-12-21T10:00:00Z","sign in":"optional"}`
	if drifted, reason := fp.DetectSilentDrift(200, map[string]string{"Content-Type": "application/json"}, jsonAPI); drifted {
		t.Fatalf("JSON API response must not trigger silent guest fallback drift, got reason=%q", reason)
	}
}
