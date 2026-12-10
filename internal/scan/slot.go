package scan

import (
	"context"
	"time"
)

// pacer keeps the scan delay between successive probes to one host.
type pacer struct {
	turn chan struct{}
	last time.Time
}

func (s *Scanner) pacerFor(ip string) *pacer {
	s.pacingMu.Lock()
	defer s.pacingMu.Unlock()
	p, ok := s.pacing[ip]
	if !ok {
		p = &pacer{turn: make(chan struct{}, 1), last: time.Now()}
		s.pacing[ip] = p
	}
	return p
}

// slot waits until a probe to ip may be sent, honouring the scan delay, the connection
// budget and the rate limit. The caller must call release when the probe is over. No
// socket slot is held while waiting out a delay, so a paced host cannot starve others.
func (s *Scanner) slot(ctx context.Context, ip string) (release func(), err error) {
	delay := s.profile.ScanDelay
	if delay <= 0 {
		return s.takeSocket(ctx)
	}
	p := s.pacerFor(ip)
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-p.turn }()
	if err := sleep(ctx, time.Until(p.last.Add(delay))); err != nil {
		return nil, err
	}
	release, err = s.takeSocket(ctx)
	p.last = time.Now()
	return release, err
}

func (s *Scanner) takeSocket(ctx context.Context) (func(), error) {
	sockets := s.sockets
	select {
	case sockets <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-sockets }
	if err := s.limiter.Wait(ctx); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
