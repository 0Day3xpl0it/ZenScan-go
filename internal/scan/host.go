package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
)

// guessOS makes a rough operating system guess from banners, services and TTL values.
func guessOS(results []model.Port) []model.OSGuess {
	var seen []string
	var ttls []int
	windowsService := false
	for _, p := range results {
		seen = append(seen, p.Banner+" "+p.VersionString())
		if p.TTL != nil {
			ttls = append(ttls, *p.TTL)
		}
		if p.State == "open" && p.Service == "ms-wbt-server" {
			windowsService = true
		}
	}
	banners := strings.ToLower(strings.Join(seen, " "))
	has := func(word string) bool { return strings.Contains(banners, word) }

	switch {
	case has("ubuntu"):
		return []model.OSGuess{{Name: "Linux (Ubuntu)", Accuracy: 92, Evidence: "Service banner"}}
	case has("debian"):
		return []model.OSGuess{{Name: "Linux (Debian)", Accuracy: 92, Evidence: "Service banner"}}
	case has("microsoft-iis") || windowsService:
		return []model.OSGuess{{Name: "Microsoft Windows", Accuracy: 90, Evidence: "Service/port fingerprint"}}
	case has("darwin") || has("macos"):
		return []model.OSGuess{{Name: "Apple macOS", Accuracy: 88, Evidence: "Service banner"}}
	case len(ttls) == 0:
		return nil
	}
	total := 0
	for _, ttl := range ttls {
		total += ttl
	}
	average := float64(total) / float64(len(ttls))
	guess := model.OSGuess{Name: "Cisco IOS / Solaris (TTL ~255)", Accuracy: 70, Evidence: fmt.Sprintf("Observed TTL=%d", int(average))}
	if average <= 64 {
		guess.Name, guess.Accuracy = "Linux / Unix / macOS (TTL ~64)", 75
	} else if average <= 128 {
		guess.Name, guess.Accuracy = "Microsoft Windows (TTL ~128)", 75
	}
	return []model.OSGuess{guess}
}

// waitForDNSSlot waits in line for a lookup, but gives up if the resolver is stuck:
// that is, if no lookup at all finished during a whole DNS timeout.
func (s *Scanner) waitForDNSSlot(ctx context.Context, slots chan struct{}) bool {
	for {
		before := s.dnsFinished.Load()
		timer := time.NewTimer(s.config.DNSTimeout)
		select {
		case slots <- struct{}{}:
			timer.Stop()
			return true
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
			if s.dnsFinished.Load() == before {
				return false
			}
		}
	}
}

// reverseDNS returns the name of an address, or "" if none arrives in time.
func (s *Scanner) reverseDNS(ctx context.Context, ip string) string {
	if s.config.NoDNS {
		return ""
	}
	slots := s.dnsSlots
	// Wait for a free lookup first so that queueing does not use up the timeout
	if !s.waitForDNSSlot(ctx, slots) {
		return ""
	}
	answer := make(chan []string, 1)
	lookup := s.lookupAddr
	go func() {
		names, err := lookup(ip)
		if err != nil {
			names = nil
		}
		answer <- slices.Clone(names)
		s.dnsFinished.Add(1)
		<-slots // only when the lookup has really finished
	}()
	timer := time.NewTimer(s.config.DNSTimeout)
	defer timer.Stop()
	select {
	case names := <-answer:
		if len(names) > 0 {
			return strings.TrimSuffix(names[0], ".")
		}
	case <-timer.C:
	case <-ctx.Done():
	}
	return ""
}
