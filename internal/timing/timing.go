package timing

import (
	"context"
	"sync"
	"time"
)

// Profile holds the settings of one -T template.
type Profile struct {
	Name            string
	Concurrency     int
	InitialTimeout  time.Duration
	MinTimeout      time.Duration
	MaxTimeout      time.Duration
	MaxRetries      int
	ScanDelay       time.Duration
	HostParallelism int
}

const ms = time.Millisecond

// Profiles are -T0 to -T5.
var Profiles = [6]Profile{
	{"paranoid", 1, 5000 * ms, 1000 * ms, 10000 * ms, 2, 300000 * ms, 1},
	{"sneaky", 5, 3000 * ms, 500 * ms, 5000 * ms, 2, 15000 * ms, 2},
	{"polite", 25, 2000 * ms, 300 * ms, 4000 * ms, 2, 400 * ms, 8},
	{"normal", 200, 1500 * ms, 150 * ms, 3000 * ms, 1, 0, 64},
	{"aggressive", 500, 750 * ms, 100 * ms, 1500 * ms, 1, 0, 64},
	{"insane", 1000, 350 * ms, 50 * ms, 750 * ms, 0, 0, 64},
}

// RTT estimates probe timeouts from round-trip times (RFC 6298). It is safe for concurrent use.
type RTT struct {
	mu      sync.Mutex
	profile Profile
	sampled bool
	srtt    float64 // seconds
	rttvar  float64
}

// NewRTT starts an estimator with no samples.
func NewRTT(profile Profile) *RTT {
	return &RTT{profile: profile}
}

// Update adds one measured round trip.
func (r *RTT) Update(sample time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := sample.Seconds()
	if !r.sampled {
		r.sampled, r.srtt, r.rttvar = true, s, s/2
		return
	}
	r.rttvar = 0.75*r.rttvar + 0.25*max(r.srtt-s, s-r.srtt)
	r.srtt = 0.875*r.srtt + 0.125*s
}

// Timeout is how long to wait for the next probe.
func (r *RTT) Timeout() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sampled {
		return r.profile.InitialTimeout
	}
	rto := time.Duration((r.srtt + max(0.05, 4*r.rttvar)) * float64(time.Second))
	return max(r.profile.MinTimeout, min(r.profile.MaxTimeout, rto))
}

// Limiter is the token bucket behind --max-rate.
type Limiter struct {
	rate   float64
	turn   chan struct{} // held by the one caller using the bucket
	tokens float64
	last   time.Time
}

// NewLimiter allows rate probes per second; zero or less means no limit.
func NewLimiter(rate float64) *Limiter {
	return &Limiter{rate: rate, turn: make(chan struct{}, 1), tokens: rate, last: time.Now()}
}

// Wait blocks until one more probe may be sent, or the context ends.
func (l *Limiter) Wait(ctx context.Context) error {
	if l.rate <= 0 {
		return ctx.Err()
	}
	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-l.turn }()

	now := time.Now()
	l.tokens = min(l.rate, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	if l.tokens >= 1 {
		l.tokens--
		return ctx.Err()
	}
	wait := time.NewTimer(time.Duration((1 - l.tokens) / l.rate * float64(time.Second)))
	defer wait.Stop()
	select {
	case <-wait.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	l.tokens, l.last = 0, time.Now()
	return nil
}
