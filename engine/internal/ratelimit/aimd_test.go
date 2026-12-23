package ratelimit

import (
	"sync"
	"testing"
	"time"
)

func TestHostAIMDControllerLatencyAndErrorAdaptation(t *testing.T) {
	lim := New(50, 20)
	ctrl := NewHostAIMDController(8, lim)
	host := "api.example.test"

	// Fast healthy baseline (<400ms) must not throttle
	for i := 0; i < 12; i++ {
		ctrl.RecordOutcome(host, 50*time.Millisecond, 200, false)
	}
	if eff := ctrl.EffectiveHostConcurrency(host, 8); eff != 8 {
		t.Fatalf("fast healthy baseline must stay at max concurrency 8, got %d", eff)
	}

	// Error burst should halve concurrency (8 -> 4)
	for i := 0; i < 8; i++ {
		ctrl.RecordOutcome(host, 60*time.Millisecond, 503, false)
	}
	if eff := ctrl.EffectiveHostConcurrency(host, 8); eff != 4 {
		t.Fatalf("expected error burst to halve concurrency to 4, got %d", eff)
	}

	// Recovery after sustained healthy traffic should step back up (+1)
	for i := 0; i < 36; i++ {
		ctrl.RecordOutcome(host, 45*time.Millisecond, 200, false)
	}
	if eff := ctrl.EffectiveHostConcurrency(host, 8); eff <= 4 {
		t.Fatalf("expected additive recovery above 4, got %d", eff)
	}

	// Latency p95 spike >= 400ms and >= 3x baselineP50 should decrease concurrency
	latHost := "slow.example.test"
	for i := 0; i < 10; i++ {
		ctrl.RecordOutcome(latHost, 40*time.Millisecond, 200, false)
	}
	for i := 0; i < 4; i++ {
		ctrl.RecordOutcome(latHost, 800*time.Millisecond, 200, false)
	}
	if eff, p95, _ := ctrl.HostSnapshot(latHost); eff >= 8 || p95 < 400*time.Millisecond {
		t.Fatalf("expected latency spike to decrease concurrency, got eff=%d p95=%v", eff, p95)
	}
}

func TestHostAIMDControllerConcurrentAccessSafety(t *testing.T) {
	lim := New(50, 20)
	ctrl := NewHostAIMDController(8, lim)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if j%7 == 0 {
					ctrl.RecordOutcome("race.example.test", 500*time.Millisecond, 503, false)
				} else {
					ctrl.RecordOutcome("race.example.test", 25*time.Millisecond, 200, false)
				}
				eff := ctrl.EffectiveHostConcurrency("race.example.test", 8)
				if eff < 1 || eff > 8 {
					t.Errorf("concurrency out of bounds: %d", eff)
				}
				if j%20 == 0 {
					ctrl.SetMaxConcurrency(6 + (id % 3))
				}
			}
		}(i)
	}
	wg.Wait()
}
