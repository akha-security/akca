package sessionhealer

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

var (
	authMarkerCandidates = []string{
		"logout", "log out", "sign out", "signout", "çıkış", "cikis",
		"my account", "hesabım", "hesabim", `"email":`, `"user_id":`, `"userid":`,
		`"username":`, `"profile":`, `"account":`,
	}
	guestLoginCues = []string{
		"sign in", "log in", "giriş yap", "giris yap", "oturum aç",
		"oturum ac", "forgot password", "şifremi unuttum", "sifremi unuttum",
		"enter your password", "please log in", "please sign in",
	}
)

// SessionFingerprint captures lightweight markers of an authenticated response
// so silent HTTP 200 guest/login fallbacks can be detected without LLM analysis.
type SessionFingerprint struct {
	AuthMarkers     []string `json:"auth_markers,omitempty"`
	HasPasswordForm bool     `json:"has_password_form,omitempty"`
	StatusCode      int      `json:"status_code"`
	BodyHash        string   `json:"body_hash"`
	ContentType     string   `json:"content_type,omitempty"`
}

func BuildSessionFingerprint(statusCode int, headers map[string]string, body string) SessionFingerprint {
	lower := strings.ToLower(body)
	var markers []string
	for _, m := range authMarkerCandidates {
		if strings.Contains(lower, m) {
			markers = append(markers, m)
		}
	}
	ct := ""
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Type") {
			ct = strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	sum := sha256.Sum256([]byte(body))
	return SessionFingerprint{
		AuthMarkers:     markers,
		HasPasswordForm: containsLoginPasswordForm(lower),
		StatusCode:      statusCode,
		BodyHash:        hex.EncodeToString(sum[:8]),
		ContentType:     ct,
	}
}

// DetectSilentDrift checks both explicit session-loss signals and silent HTTP
// 200 fallbacks (such as returning a login form or guest shell).
func (fp SessionFingerprint) DetectSilentDrift(statusCode int, headers map[string]string, body string) (bool, LossReason) {
	if lost, reason := DetectSessionLoss(statusCode, headers, body); lost {
		return true, reason
	}
	if statusCode != 200 || body == "" {
		return false, ""
	}
	respCT := ""
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Type") {
			respCT = strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	trimmed := strings.TrimSpace(body)
	isJSONResp := strings.Contains(respCT, "json") || (trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '['))
	if isJSONResp {
		return false, ""
	}
	lower := strings.ToLower(body)
	hasGuestCue := containsAny(lower, guestLoginCues)
	if !fp.HasPasswordForm && containsLoginPasswordForm(lower) && hasGuestCue {
		return true, ReasonSilentGuestFallback
	}
	if !strings.Contains(fp.ContentType, "json") && len(fp.AuthMarkers) > 0 && hasGuestCue {
		stillHasMarker := false
		for _, m := range fp.AuthMarkers {
			if strings.Contains(lower, m) {
				stillHasMarker = true
				break
			}
		}
		if !stillHasMarker {
			return true, ReasonSilentGuestFallback
		}
	}
	return false, ""
}

func containsLoginPasswordForm(lowerBody string) bool {
	return strings.Contains(lowerBody, "<input") &&
		(strings.Contains(lowerBody, `type="password"`) || strings.Contains(lowerBody, `type='password'`))
}

func containsAny(lowerBody string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(lowerBody, n) {
			return true
		}
	}
	return false
}
