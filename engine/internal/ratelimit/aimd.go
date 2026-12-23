package ratelimit

import (
	"sort"
	"sync"
	"time"
)

const (
	aimdWindowSize      = 32
	aimdMaxHosts        = 512
	aimdMinSamples      = 8
	aimdLatencyFloor    = 400 * time.Millisecond
	aimdErrorThreshold  = 0.15
	aimdDecreaseGap     = 2 * time.Second
	aimdHealthyToStepUp = 12
)

type hostAIMDState struct {
	latencies            []time.Duration
	outcomes             []bool // true = degraded (transport error, 429, 5xx)
	baselineP50          time.Duration
	effectiveConcurrency int
	consecutiveHealthy   int
	lastDecrease         time.Time
}

// HostAIMDController dynamically tunes per-host concurrency and pacing based
// on rolling p95 latency and error rates without external dependencies.
type HostAIMDController struct {
	mu      sync.Mutex
	limiter *Limiter
	maxConc int
	hosts   map[string]*hostAIMDState
}

func NewHostAIMDController(maxHostConcurrency int, limiter *Limiter) *HostAIMDController {
	if maxHostConcurrency <= 0 {
		maxHostConcurrency = 8
	}
	return &HostAIMDController{
		limiter: limiter,
		maxConc: maxHostConcurrency,
		hosts:   make(map[string]*hostAIMDState),
	}
}

func (c *HostAIMDController) SetMaxConcurrency(maxHostConcurrency int) {
	if c == nil || maxHostConcurrency <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxConc = maxHostConcurrency
	for _, st := range c.hosts {
		if st.effectiveConcurrency > maxHostConcurrency {
			st.effectiveConcurrency = maxHostConcurrency
		}
	}
}

func (c *HostAIMDController) EffectiveHostConcurrency(host string, configuredLimit int) int {
	if c == nil || configuredLimit <= 1 {
		return configuredLimit
	}
	key := normalizeLimiterHost(host)
	if key == "" {
		return configuredLimit
	}
	c.mu.Lock()
	st := c.hosts[key]
	if st == nil {
		c.mu.Unlock()
		return configuredLimit
	}
	eff := st.effectiveConcurrency
	c.mu.Unlock()
	if eff < 1 {
		eff = 1
	}
	if eff > configuredLimit {
		eff = configuredLimit
	}
	return eff
}

func (c *HostAIMDController) RecordOutcome(host string, latency time.Duration, statusCode int, transportErr bool) {
	if c == nil {
		return
	}
	key := normalizeLimiterHost(host)
	if key == "" {
		return
	}
	degraded := transportErr || statusCode == 429 || statusCode >= 500
	healthy := !transportErr && statusCode >= 200 && statusCode < 500 && statusCode != 429

	c.mu.Lock()
	if c.hosts == nil {
		c.hosts = make(map[string]*hostAIMDState)
	}
	st := c.hosts[key]
	if st == nil {
		if len(c.hosts) >= aimdMaxHosts {
			c.hosts = make(map[string]*hostAIMDState)
		}
		st = &hostAIMDState{effectiveConcurrency: c.maxConc}
		c.hosts[key] = st
	}

	st.outcomes = appendBoundedBool(st.outcomes, degraded, aimdWindowSize)
	if healthy && latency > 0 {
		st.latencies = appendBoundedDuration(st.latencies, latency, aimdWindowSize)
		if len(st.latencies) == aimdMinSamples && st.baselineP50 == 0 {
			st.baselineP50 = percentileDuration(st.latencies, 0.50)
		} else if len(st.latencies) >= aimdMinSamples && st.baselineP50 > 0 {
			if latency <= st.baselineP50*2 {
				st.baselineP50 = (st.baselineP50*9 + latency) / 10
			}
		}
	}

	p95 := percentileDuration(st.latencies, 0.95)
	errRate := boolRate(st.outcomes)
	now := time.Now()

	errBurst := len(st.outcomes) >= aimdMinSamples && errRate >= aimdErrorThreshold
	latencySpike := len(st.latencies) >= aimdMinSamples && st.baselineP50 > 0 && p95 >= aimdLatencyFloor && p95 >= st.baselineP50*3

	var applyMult float64
	decay := false
	if (errBurst || latencySpike) && now.Sub(st.lastDecrease) >= aimdDecreaseGap {
		st.consecutiveHealthy = 0
		next := st.effectiveConcurrency / 2
		if next < 1 {
			next = 1
		}
		st.effectiveConcurrency = next
		st.lastDecrease = now
		if errBurst {
			applyMult = 2.5
		} else {
			applyMult = 1.75
		}
	} else if healthy && (!latencySpike && (p95 < aimdLatencyFloor || st.baselineP50 == 0 || p95 < st.baselineP50*2)) {
		st.consecutiveHealthy++
		if st.consecutiveHealthy >= aimdHealthyToStepUp {
			st.consecutiveHealthy = 0
			if st.effectiveConcurrency < c.maxConc {
				st.effectiveConcurrency++
			}
			decay = true
		}
	}
	limiter := c.limiter
	c.mu.Unlock()

	if limiter != nil {
		if applyMult > 1 {
			limiter.SetHostWAFSlowDown(key, applyMult)
		} else if decay {
			limiter.DecayHostWAFSlowDown(key, 0.25)
		}
	}
}

func (c *HostAIMDController) HostSnapshot(host string) (effectiveConcurrency int, p95 time.Duration, errorRate float64) {
	if c == nil {
		return 0, 0, 0
	}
	key := normalizeLimiterHost(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.hosts[key]
	if st == nil {
		return c.maxConc, 0, 0
	}
	return st.effectiveConcurrency, percentileDuration(st.latencies, 0.95), boolRate(st.outcomes)
}

func appendBoundedBool(in []bool, v bool, limit int) []bool {
	if len(in) >= limit {
		copy(in, in[1:])
		in[len(in)-1] = v
		return in
	}
	return append(in, v)
}

func appendBoundedDuration(in []time.Duration, v time.Duration, limit int) []time.Duration {
	if len(in) >= limit {
		copy(in, in[1:])
		in[len(in)-1] = v
		return in
	}
	return append(in, v)
}

func boolRate(vals []bool) float64 {
	if len(vals) == 0 {
		return 0
	}
	bad := 0
	for _, b := range vals {
		if b {
			bad++
		}
	}
	return float64(bad) / float64(len(vals))
}

func percentileDuration(vals []time.Duration, pct float64) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * pct)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}
