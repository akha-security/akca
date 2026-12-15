package httpclient

import (
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/scope"
	"net/url"
	"testing"
	"time"
)

func TestPressureIsolatedByOrigin(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"a.test"}
	c, err := New(cfg, scope.NewEngine(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := url.Parse("https://a.test:8443/allowed")
	b, _ := url.Parse("https://a.test:9443/other")
	c.recordHostBase(a)
	c.recordHostBase(b)
	c.markIPBanned(originKey(a), time.Minute)
	if c.isIPBanned(originKey(b)) || c.HostUnderPressure(b.String()) {
		t.Fatal("cross-port ban")
	}
	if c.cleanProbeURL(originKey(b)) != b.String() {
		t.Fatal("cross-port clean probe")
	}
}
