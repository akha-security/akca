package waf

import "github.com/akha-security/akca/engine/internal/models"

// TrafficBudget is the effective upper bound used after WAF fingerprinting.
// Passive WAF detection automatically caps default pacing to a safer 5 req/s
// per host (10 req/s global) to prevent triggering IP bans, while an observed
// challenge or 429 response lowers limits further.
type TrafficBudget struct {
	GlobalRateLimit    float64 `json:"global_rate_limit"`
	PerHostRateLimit   float64 `json:"per_host_rate_limit"`
	MaxConcurrency     int     `json:"max_concurrency"`
	PerHostConcurrency int     `json:"per_host_concurrency"`
	Reason             string  `json:"reason"`
	Adjusted           bool    `json:"adjusted"`
}

func RecommendTrafficBudget(profile models.WAFProfile, globalRate, perHostRate float64, maxConcurrency, perHostConcurrency int) TrafficBudget {
	budget := TrafficBudget{
		GlobalRateLimit: globalRate, PerHostRateLimit: perHostRate,
		MaxConcurrency: maxConcurrency, PerHostConcurrency: perHostConcurrency,
	}
	if !profile.CautiousModeRecommended {
		return budget
	}

	globalCap, hostCap := 10.0, 5.0
	maxWorkers, hostWorkers := 8, 4
	budget.Reason = "passive_waf_observed"
	if profile.RateLimitDetected || profile.ChallengePageDetected {
		// When active WAF protection (rate-limiting or challenge pages) is detected,
		// aggressively throttle to avoid IP bans. The HTTP client still reacts to
		// subsequent 429/52x responses with dynamic slowdown and circuit breaking.
		globalCap, hostCap = 3.0, 2.0
		maxWorkers, hostWorkers = 4, 2
		budget.Reason = "active_waf_challenge_or_rate_limit"
	}

	budget.GlobalRateLimit = capPositiveFloat(globalRate, globalCap)
	budget.PerHostRateLimit = capPositiveFloat(perHostRate, hostCap)
	budget.MaxConcurrency = capPositiveInt(maxConcurrency, maxWorkers)
	budget.PerHostConcurrency = capPositiveInt(perHostConcurrency, hostWorkers)
	budget.Adjusted = budget.GlobalRateLimit != globalRate || budget.PerHostRateLimit != perHostRate ||
		budget.MaxConcurrency != maxConcurrency || budget.PerHostConcurrency != perHostConcurrency
	return budget
}

func capPositiveFloat(current, cap float64) float64 {
	if current <= 0 || current > cap {
		return cap
	}
	return current
}

func capPositiveInt(current, cap int) int {
	if current <= 0 || current > cap {
		return cap
	}
	return current
}
