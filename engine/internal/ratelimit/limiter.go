package ratelimit

import (
	"context"
	"strings"
	"sync"
	"time"
)

type Limiter struct {
	mu              sync.Mutex
	globalRPS       float64
	perHostRPS      float64
	globalNext      time.Time
	hostNext        map[string]time.Time
	wafMultiplier   float64
	hostMultipliers map[string]float64
}

func New(globalRPS, perHostRPS float64) *Limiter {
	return &Limiter{
		globalRPS:       globalRPS,
		perHostRPS:      perHostRPS,
		hostNext:        make(map[string]time.Time),
		wafMultiplier:   1,
		hostMultipliers: make(map[string]float64),
	}
}

func normalizeLimiterHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func clampMultiplier(multiplier float64) float64 {
	if multiplier < 1 {
		return 1
	}
	if multiplier > 50.0 {
		return 50.0
	}
	return multiplier
}

// SetHostWAFSlowDown raises a host-specific slowdown multiplier without
// lowering an existing stronger backoff or throttling unrelated hosts.
func (l *Limiter) SetHostWAFSlowDown(host string, multiplier float64) {
	key := normalizeLimiterHost(host)
	if key == "" {
		l.SetWAFSlowDown(multiplier)
		return
	}
	multiplier = clampMultiplier(multiplier)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hostMultipliers == nil {
		l.hostMultipliers = make(map[string]float64)
	}
	if existing := l.hostMultipliers[key]; existing > multiplier {
		multiplier = existing
	}
	if multiplier > 1 {
		l.hostMultipliers[key] = multiplier
	}
}

// DecayHostWAFSlowDown linearly relaxes a host's WAF multiplier toward 1.0.
func (l *Limiter) DecayHostWAFSlowDown(host string, amount float64) {
	key := normalizeLimiterHost(host)
	if key == "" || amount <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.hostMultipliers[key]
	if cur <= 1.0 {
		delete(l.hostMultipliers, key)
		return
	}
	cur -= amount
	if cur <= 1.0 {
		delete(l.hostMultipliers, key)
		return
	}
	l.hostMultipliers[key] = cur
}

// StepDownHostWAFSlowDown multiplicatively eases a host's WAF multiplier after
// ban recovery instead of dropping straight back to full speed.
func (l *Limiter) StepDownHostWAFSlowDown(host string, factor float64) {
	key := normalizeLimiterHost(host)
	if key == "" {
		return
	}
	if factor <= 0 || factor >= 1 {
		factor = 0.5
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.hostMultipliers[key]
	if cur <= 1.0 {
		delete(l.hostMultipliers, key)
		return
	}
	cur *= factor
	if cur <= 1.05 {
		delete(l.hostMultipliers, key)
		return
	}
	l.hostMultipliers[key] = cur
}

// HostWAFMultiplier returns the effective slowdown multiplier for host.
func (l *Limiter) HostWAFMultiplier(host string) float64 {
	key := normalizeLimiterHost(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	mult := l.wafMultiplier
	if mult < 1 {
		mult = 1
	}
	if key != "" && l.hostMultipliers[key] > mult {
		mult = l.hostMultipliers[key]
	}
	return mult
}

func (l *Limiter) SetWAFSlowDown(multiplier float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if multiplier < 1 {
		multiplier = 1
	}
	if multiplier > 50.0 {
		multiplier = 50.0
	}
	l.wafMultiplier = multiplier
}

// SetRates updates the limiter after runtime WAF fingerprinting. Existing
// reservations are cleared so stale high-rate slots do not leak into the new
// cautious budget.
func (l *Limiter) SetRates(globalRPS, perHostRPS float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.globalRPS = globalRPS
	l.perHostRPS = perHostRPS
	l.globalNext = time.Time{}
	l.hostNext = make(map[string]time.Time)
	l.wafMultiplier = 1
}

func (l *Limiter) Rates() (globalRPS, perHostRPS, wafMultiplier float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.globalRPS, l.perHostRPS, l.wafMultiplier
}

func (l *Limiter) DecayWAFSlowDown(amount float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.wafMultiplier > 1.0 {
		l.wafMultiplier -= amount
		if l.wafMultiplier < 1.0 {
			l.wafMultiplier = 1.0
		}
	}
}

// ResetWAFSlowDown restores normal pacing immediately after a host ban clears.
func (l *Limiter) ResetWAFSlowDown() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.wafMultiplier = 1.0
}

func (l *Limiter) Wait(host string) {
	_ = l.WaitContext(context.Background(), host)
}

func (l *Limiter) WaitContext(ctx context.Context, host string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// reserveWait atomically claims this caller's slot and returns how long to
	// wait for it. It must be called exactly once per request: calling it in a
	// loop would re-claim a fresh slot on every wakeup, so multiple concurrent
	// callers would push the next-allowed time forward faster than real time and
	// starve forever (livelock).
	wait := l.reserveWait(host)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func (l *Limiter) reserveWait(host string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	var waits []time.Duration

	if l.globalRPS > 0 {
		interval := time.Duration(float64(time.Second) / (l.globalRPS / l.wafMultiplier))
		// Apply subtle non-periodic jitter (±5%) so requests appear organic
		jitterRange := int64(maxInt(int(interval/20), 1))
		jitterNanos := (now.UnixNano() % jitterRange)
		if jitterNanos < 0 {
			jitterNanos = -jitterNanos
		}
		jitterNanos -= jitterRange / 2 // center around zero
		interval += time.Duration(jitterNanos)
		if interval < 0 {
			interval = 0
		}
		if now.Before(l.globalNext) {
			waits = append(waits, l.globalNext.Sub(now))
		} else {
			l.globalNext = now
		}
		l.globalNext = maxTime(l.globalNext, now).Add(interval)
	}

	if l.perHostRPS > 0 && host != "" {
		hostMult := l.wafMultiplier
		if key := normalizeLimiterHost(host); key != "" && l.hostMultipliers[key] > hostMult {
			hostMult = l.hostMultipliers[key]
		}
		if hostMult < 1 {
			hostMult = 1
		}
		interval := time.Duration(float64(time.Second) / (l.perHostRPS / hostMult))
		jitterRange := int64(maxInt(int(interval/20), 1))
		jitterNanos := (now.UnixNano() % jitterRange)
		if jitterNanos < 0 {
			jitterNanos = -jitterNanos
		}
		jitterNanos -= jitterRange / 2
		interval += time.Duration(jitterNanos)
		if interval < 0 {
			interval = 0
		}
		next := l.hostNext[host]
		if now.Before(next) {
			waits = append(waits, next.Sub(now))
		}
		l.hostNext[host] = maxTime(next, now).Add(interval)
	}

	return maxDuration(waits)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func maxDuration(items []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range items {
		if d > m {
			m = d
		}
	}
	return m
}
