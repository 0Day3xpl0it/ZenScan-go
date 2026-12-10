package timing

import (
	"context"
	"testing"
	"time"
)

func TestRTTEstimator(t *testing.T) {
	rtt := NewRTT(Profiles[3])
	check := func(want time.Duration) {
		t.Helper()
		if got := rtt.Timeout(); (got - want).Abs() > time.Microsecond {
			t.Errorf("timeout %v, want %v", got, want)
		}
	}
	check(1500 * time.Millisecond)
	rtt.Update(200 * time.Millisecond)
	check(600 * time.Millisecond)
	rtt.Update(100 * time.Second)
	check(3 * time.Second)
}

func TestRTTFloor(t *testing.T) {
	rtt := NewRTT(Profiles[3])
	rtt.Update(time.Millisecond)
	if got := rtt.Timeout(); got != 150*time.Millisecond {
		t.Errorf("timeout %v", got)
	}
}

func TestLimiterPaces(t *testing.T) {
	limiter := NewLimiter(20)
	start := time.Now()
	for range 30 {
		if err := limiter.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took < 350*time.Millisecond || took > 2*time.Second {
		t.Errorf("30 probes at 20/s took %v", took)
	}
}

func TestLimiterStopsOnCancel(t *testing.T) {
	limiter := NewLimiter(0.001)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := limiter.Wait(ctx); err == nil {
		t.Error("want a context error")
	}
}
