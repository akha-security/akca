package modules

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/httpclient"
)

const (
	hostFailureThreshold = 10
	hostCooldownBase     = 1 * time.Second
	hostCooldownMax      = 5 * time.Second
	maxHostHealthEntries = 512
)

type hostHealthState struct {
	consecutiveFailures int
	cooldownCount       int
	cooldownUntil       time.Time
}

func canonicalHealthHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Host)
}

func isHostTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	if err == context.Canceled || err == httpclient.ErrHostDeferred {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "budget") ||
		strings.Contains(msg, "scope") ||
		strings.Contains(msg, "policy") ||
		strings.Contains(msg, "nil") {
		return false
	}
	return true
}

func (r *Runner) waitForHostHealth(ctx context.Context, rawURL string) error {
	if r == nil || r.budgetExhausted.Load() || !r.isLiveNetworkClient() {
		return nil
	}
	host := canonicalHealthHost(rawURL)
	if host == "" {
		return nil
	}
	r.healthMu.Lock()
	st := r.hostHealth[host]
	var wait time.Duration
	if st != nil {
		wait = time.Until(st.cooldownUntil)
	}
	r.healthMu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runner) recordHostProbeHealth(rawURL string, rr httpclient.RequestResponse, err error) {
	if r == nil {
		return
	}
	host := canonicalHealthHost(rawURL)
	if host == "" {
		return
	}
	healthy := err == nil && rr.Response.StatusCode > 0 && !isInfrastructureError(rr.Response.StatusCode)
	degraded := isHostTransportFailure(err) || (err == nil && isInfrastructureError(rr.Response.StatusCode))
	if !healthy && !degraded {
		return
	}

	r.healthMu.Lock()
	if r.hostHealth == nil {
		r.hostHealth = make(map[string]*hostHealthState)
	}
	st := r.hostHealth[host]
	if healthy {
		if st != nil {
			st.consecutiveFailures = 0
			st.cooldownCount = 0
			st.cooldownUntil = time.Time{}
		}
		r.healthMu.Unlock()
		return
	}
	if st == nil {
		if len(r.hostHealth) >= maxHostHealthEntries {
			r.hostHealth = make(map[string]*hostHealthState)
		}
		st = &hostHealthState{}
		r.hostHealth[host] = st
	}
	st.consecutiveFailures++
	tripped := false
	var cooldown time.Duration
	if st.consecutiveFailures >= hostFailureThreshold && r.isLiveNetworkClient() {
		shift := st.cooldownCount
		if shift > 3 {
			shift = 3
		}
		cooldown = hostCooldownBase << shift
		if cooldown > hostCooldownMax {
			cooldown = hostCooldownMax
		}
		st.cooldownUntil = time.Now().Add(cooldown)
		st.cooldownCount++
		st.consecutiveFailures = 0
		tripped = true
	}
	r.healthMu.Unlock()

	if tripped {
		r.emitOnce("host_degraded:"+host, "target_degraded_cooldown",
			fmt.Sprintf("Target %s experienced repeated transport/infrastructure errors; cooling down for %s", host, cooldown),
			map[string]interface{}{"scan_id": r.scanID, "host": host, "cooldown_ms": cooldown.Milliseconds()})
	}
}
