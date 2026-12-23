package scanapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LiveDashboardSnapshot is a sanitized, read-only status payload shown by the
// local loopback web dashboard. It intentionally excludes secrets, tokens, and
// raw credentials.
type LiveDashboardSnapshot struct {
	ScanID          string         `json:"scan_id"`
	Target          string         `json:"target"`
	Status          string         `json:"status"`
	Phase           string         `json:"phase"`
	ProgressPercent int            `json:"progress_percent"`
	Requests        int            `json:"requests"`
	Endpoints       int            `json:"endpoints"`
	TotalFindings   int            `json:"total_findings"`
	BySeverity      map[string]int `json:"by_severity"`
	RequestRate     float64        `json:"request_rate"`
	ElapsedSeconds  int            `json:"elapsed_seconds"`
	RecentEvents    []string       `json:"recent_events"`
	UpdatedAt       string         `json:"updated_at"`
}

// LocalDashboard serves a lightweight, self-contained HTML dashboard bound
// strictly to a loopback address.
type LocalDashboard struct {
	srv      *http.Server
	listener net.Listener
	addr     string
}

func isLoopbackBindAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHostHeader(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	host := h
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAllowedDashboardOrigin(rawOrigin string) bool {
	if strings.TrimSpace(rawOrigin) == "" {
		return true
	}
	u, err := url.Parse(rawOrigin)
	if err != nil || u.Host == "" {
		return false
	}
	return isLoopbackHostHeader(u.Host)
}

func newLocalDashboardHandler(provider func() LiveDashboardSnapshot, onStop func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(liveDashboardHTML))
	})
	mux.HandleFunc("GET /api/live", func(w http.ResponseWriter, _ *http.Request) {
		snap := LiveDashboardSnapshot{Status: "running", BySeverity: map[string]int{}}
		if provider != nil {
			snap = provider()
			if snap.BySeverity == nil {
				snap.BySeverity = map[string]int{}
			}
		}
		if snap.UpdatedAt == "" {
			snap.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(snap)
	})
	mux.HandleFunc("POST /api/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AKCA-Dashboard") != "1" {
			http.Error(w, "missing X-AKCA-Dashboard header", http.StatusForbidden)
			return
		}
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") || !isAllowedDashboardOrigin(r.Header.Get("Origin")) {
			http.Error(w, "cross-origin stop rejected", http.StatusForbidden)
			return
		}
		if onStop != nil {
			onStop()
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"status":"stopping"}`))
	})
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHostHeader(r.Host) {
			http.Error(w, "non-loopback Host header rejected", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
	return securityHeaders(guard)
}

// StartLocalDashboard binds and starts a loopback-only live scan dashboard.
func StartLocalDashboard(addr string, provider func() LiveDashboardSnapshot, onStop func()) (*LocalDashboard, error) {
	addr = strings.TrimSpace(addr)
	if !isLoopbackBindAddr(addr) {
		return nil, fmt.Errorf("live dashboard must bind to a loopback address (e.g. 127.0.0.1:8787), got %q", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           newLocalDashboardHandler(provider, onStop),
		ReadHeaderTimeout: 5 * time.Second,
	}
	d := &LocalDashboard{
		srv:      srv,
		listener: ln,
		addr:     ln.Addr().String(),
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return d, nil
}

// Addr returns the bound loopback host:port string.
func (d *LocalDashboard) Addr() string {
	if d == nil {
		return ""
	}
	return d.addr
}

// Close shuts down the dashboard server gracefully.
func (d *LocalDashboard) Close() error {
	if d == nil || d.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return d.srv.Shutdown(ctx)
}

const liveDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AKCA Live Scan Dashboard</title>
<style>
  :root { color-scheme: dark; --bg:#0b1120; --card:#111827; --line:#293548; --ink:#e2e8f0; --muted:#94a3b8; --accent:#60a5fa; --crit:#ef4444; --high:#f97316; --med:#eab308; --low:#3b82f6; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--ink); }
  .wrap { max-width:1100px; margin:24px auto; padding:0 18px 40px; }
  header { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:16px 20px; background:var(--card); border:1px solid var(--line); border-radius:12px; flex-wrap:wrap; }
  header h1 { margin:0; font-size:18px; }
  .meta { color:var(--muted); font-size:12.5px; }
  .btn-stop { background:#7f1d1d; color:#fee2e2; border:1px solid #dc2626; border-radius:8px; padding:8px 14px; font-weight:600; cursor:pointer; }
  .btn-stop:hover { background:#991b1b; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-top:16px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; }
  .card span { display:block; color:var(--muted); font-size:11.5px; text-transform:uppercase; letter-spacing:.5px; }
  .card strong { display:block; font-size:24px; margin-top:4px; }
  .sev-crit strong { color:var(--crit); } .sev-high strong { color:var(--high); } .sev-med strong { color:var(--med); } .sev-low strong { color:var(--low); }
  .bar-track { height:10px; background:#1e293b; border-radius:999px; overflow:hidden; margin-top:10px; }
  .bar-fill { height:100%; background:linear-gradient(90deg,#2563eb,#38bdf8); width:0%; transition:width .3s ease; }
  .events { margin:0; padding-left:18px; font-family:ui-monospace,Consolas,monospace; font-size:12px; color:#cbd5e1; max-height:260px; overflow:auto; }
  .events li { margin:4px 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AKCA Live Scan Dashboard</h1>
      <div class="meta" id="metaLine">Connecting...</div>
    </div>
    <button type="button" class="btn-stop" id="stopBtn" onclick="stopScan()">Stop Scan</button>
  </header>
  <div class="card" style="margin-top:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
      <span id="phaseLabel">Initializing...</span>
      <strong id="pctLabel" style="font-size:16px;margin:0">0%</strong>
    </div>
    <div class="bar-track"><div class="bar-fill" id="barFill"></div></div>
  </div>
  <div class="grid">
    <div class="card"><span>Requests</span><strong id="reqs">0</strong></div>
    <div class="card"><span>Endpoints</span><strong id="eps">0</strong></div>
    <div class="card"><span>Req / sec</span><strong id="rps">0.0</strong></div>
    <div class="card"><span>Elapsed</span><strong id="elapsed">0s</strong></div>
    <div class="card sev-crit"><span>Critical</span><strong id="crit">0</strong></div>
    <div class="card sev-high"><span>High</span><strong id="high">0</strong></div>
    <div class="card sev-med"><span>Medium</span><strong id="med">0</strong></div>
    <div class="card sev-low"><span>Low</span><strong id="low">0</strong></div>
  </div>
  <div class="card" style="margin-top:16px">
    <span style="margin-bottom:8px">Recent Events</span>
    <ul class="events" id="events"><li>Waiting for scan events...</li></ul>
  </div>
</div>
<script>
async function poll() {
  try {
    const res = await fetch('/api/live', {cache:'no-store'});
    if (!res.ok) return;
    const d = await res.json();
    document.getElementById('metaLine').textContent = (d.target || '—') + '  ·  Scan ' + (d.scan_id || '—') + '  ·  ' + (d.status || 'running');
    document.getElementById('phaseLabel').textContent = d.phase || 'Idle';
    const pct = Math.max(0, Math.min(100, d.progress_percent || 0));
    document.getElementById('pctLabel').textContent = pct + '%';
    document.getElementById('barFill').style.width = pct + '%';
    document.getElementById('reqs').textContent = d.requests || 0;
    document.getElementById('eps').textContent = d.endpoints || 0;
    document.getElementById('rps').textContent = (d.request_rate || 0).toFixed(1);
    document.getElementById('elapsed').textContent = (d.elapsed_seconds || 0) + 's';
    const s = d.by_severity || {};
    document.getElementById('crit').textContent = s.critical || 0;
    document.getElementById('high').textContent = s.high || 0;
    document.getElementById('med').textContent = s.medium || 0;
    document.getElementById('low').textContent = s.low || 0;
    if (Array.isArray(d.recent_events) && d.recent_events.length) {
      const ul = document.getElementById('events');
      ul.innerHTML = '';
      d.recent_events.forEach(msg => {
        const li = document.createElement('li');
        li.textContent = msg;
        ul.appendChild(li);
      });
    }
  } catch (_) {}
}
async function stopScan() {
  const btn = document.getElementById('stopBtn');
  btn.disabled = true;
  btn.textContent = 'Stopping...';
  try {
    const res = await fetch('/api/stop', {method:'POST', headers:{'X-AKCA-Dashboard':'1'}});
    if (!res.ok) { btn.disabled = false; btn.textContent = 'Stop Failed'; }
  } catch (_) {
    btn.disabled = false;
    btn.textContent = 'Stop Failed';
  }
}
poll();
setInterval(poll, 1500);
</script>
</body>
</html>`
