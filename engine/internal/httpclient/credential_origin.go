package httpclient

import (
	"github.com/akha-security/akca/engine/internal/config"
	"net/url"
	"strings"
)

func originKey(u *url.URL) string {
	if u == nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + effectivePort(u)
}

func IsAuthenticationHeader(name string) bool { return isAuthenticationHeader(name) }

func (c *Client) CredentialsAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && c.credentialsAllowed(u)
}

// Alternative transports use the same explicit origin policy as the HTTP client.
func CredentialOriginAllowed(cfg config.ScanConfig, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "ws" {
		u.Scheme = "http"
	}
	if u.Scheme == "wss" {
		u.Scheme = "https"
	}
	allowed := cfg.CredentialOrigins
	if len(allowed) == 0 {
		if len(cfg.Targets) == 0 {
			return true
		}
		allowed = cfg.Targets[:1]
	}
	for _, rawAllowed := range allowed {
		a, err := url.Parse(rawAllowed)
		if err == nil && originKey(a) != "" && originKey(a) == originKey(u) {
			return true
		}
	}
	return false
}

func (c *Client) credentialsAllowed(u *url.URL) bool {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	key := originKey(u)
	if len(c.cfg.CredentialOrigins) > 0 {
		for _, raw := range c.cfg.CredentialOrigins {
			if allowed, err := url.Parse(raw); err == nil && key != "" && originKey(allowed) == key {
				return true
			}
		}
		return false
	}
	if c.credentialOrigin == "" {
		if len(c.cfg.Targets) > 0 {
			target, err := url.Parse(c.cfg.Targets[0])
			if err != nil {
				return false
			}
			c.credentialOrigin = originKey(target)
		} else {
			// Alternative embedders without targets bind once, never per request.
			c.credentialOrigin = key
		}
	}
	return key != "" && c.credentialOrigin == key
}
