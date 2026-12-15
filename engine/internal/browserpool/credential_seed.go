package browserpool

import (
	"context"
	"net/url"
	"strings"
)

func (r *HeadlessRenderer) seedBrowserCookies(ctx context.Context, session *browserSession, rawURL string) error {
	if r.credentialGuard != nil && !r.credentialGuard(rawURL) {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	key := strings.ToLower(u.Scheme + "://" + u.Host)
	if session.credentialSeeds[key] {
		return nil
	}
	for name, value := range r.cookies {
		if err = session.client.call(ctx, "Network.setCookie", map[string]interface{}{"name": name, "value": value, "url": rawURL}, nil); err != nil {
			return err
		}
	}
	if session.credentialSeeds == nil {
		session.credentialSeeds = map[string]bool{}
	}
	session.credentialSeeds[key] = true
	return nil
}
