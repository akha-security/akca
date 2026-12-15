package modules

import (
	"context"
	"crypto/tls"
	"github.com/akha-security/akca/engine/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestTLSProxyFailureNeverConnectsDirectly(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer s.Close()
	cfg := config.DefaultScanConfig()
	cfg.ProxyURL = "http://127.0.0.1:1"
	u, _ := url.Parse(s.URL)
	p := &networkTLSInspector{cfg: cfg}
	conn, err := p.dial(context.Background(), u.Host, u.Hostname(), tls.VersionTLS12, 0, nil)
	if err == nil {
		conn.Close()
		t.Fatal("target bypassed failed proxy")
	}
	if hits.Load() != 0 {
		t.Fatal("unexpected direct request")
	}
}

func TestProxyTunnelConnectAndReject(t *testing.T) {
	for _, status := range []int{200, 407} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != "CONNECT" || r.Host != "fixture.test:443" {
					t.Errorf("unexpected CONNECT: %s %s", r.Method, r.Host)
				}
				if status != 200 {
					w.WriteHeader(status)
					return
				}
				c, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					return
				}
				defer c.Close()
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nfixture")
			}))
			defer s.Close()
			c, err := dialProxyTunnel(context.Background(), "fixture.test:443", s.URL, false)
			if status != 200 {
				if err == nil {
					c.Close()
					t.Fatal("rejection ignored")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			b := make([]byte, 7)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "fixture" {
				t.Fatalf("tunnel bytes %q %v", b, err)
			}
			if hits.Load() != 1 {
				t.Fatal("proxy was not used")
			}
		})
	}
}
