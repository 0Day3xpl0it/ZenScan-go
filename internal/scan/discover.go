package scan

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/packet"
)

type discovery struct {
	up      bool
	reason  string
	latency *float64 // milliseconds
}

var down = discovery{reason: "no-response"}

func minDiscoveryTimeout() time.Duration {
	if refusalIsDelayed {
		return 2500 * time.Millisecond
	}
	return 0
}

func milliseconds(since time.Time) *float64 {
	ms := float64(time.Since(since)) / float64(time.Millisecond)
	return &ms
}

// discover finds out whether a host is up, by ICMP echo if permitted, then TCP connects.
func (s *Scanner) discover(ctx context.Context, ip string, timeout time.Duration) (discovery, error) {
	if s.config.SkipDiscovery {
		return discovery{up: true, reason: "user-set"}, nil
	}
	if isICMPCapable() && isIPv4(ip) {
		if latency, err := s.ping(ctx, ip, timeout); err == nil && latency != nil {
			return discovery{up: true, reason: "echo-reply", latency: latency}, nil
		}
	}
	timeout = max(timeout, minDiscoveryTimeout())

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Slow templates (-T0 to -T2) probe one port at a time
	if s.profile.ScanDelay > 0 {
		for _, port := range s.config.DiscoveryPorts {
			result, err := s.knock(ctx, ip, port, timeout)
			if err != nil || result.up {
				return result, err
			}
		}
		return down, nil
	}

	type answer struct {
		result discovery
		err    error
	}
	answers := make(chan answer, len(s.config.DiscoveryPorts))
	for _, port := range s.config.DiscoveryPorts {
		go func() {
			result, err := s.knock(ctx, ip, port, timeout)
			answers <- answer{result, err}
		}()
	}
	for range s.config.DiscoveryPorts {
		if a := <-answers; a.err != nil || a.result.up {
			return a.result, a.err
		}
	}
	return down, nil
}

// knock tries one TCP connect. A refusal proves the host is up.
func (s *Scanner) knock(ctx context.Context, ip string, port int, timeout time.Duration) (discovery, error) {
	release, err := s.slot(ctx, ip)
	if err != nil {
		return down, err
	}
	defer release()
	start := time.Now()
	var conn net.Conn
	err = retryLocal(ctx, func() (err error) {
		conn, err = s.dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		return err
	})
	switch {
	case err == nil:
		latency := milliseconds(start)
		conn.Close()
		return discovery{up: true, reason: fmt.Sprintf("syn-ack(%d)", port), latency: latency}, nil
	case isRefused(err):
		result := discovery{up: true, reason: fmt.Sprintf("reset(%d)", port)}
		// On Windows the elapsed time is mostly the system retrying: not a latency
		if !refusalIsDelayed {
			result.latency = milliseconds(start)
		}
		return result, nil
	case isLocal(err):
		return down, err
	}
	return down, nil
}

// ping sends one ICMP echo request and returns the latency, or nil if none came back.
func (s *Scanner) ping(ctx context.Context, ip string, timeout time.Duration) (*float64, error) {
	release, err := s.slot(ctx, ip)
	if err != nil {
		return nil, err
	}
	defer release()

	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	identifier := uint16(os.Getpid())
	start := time.Now()
	conn.SetDeadline(start.Add(timeout))
	target := &net.IPAddr{IP: net.ParseIP(ip)}
	if _, err := conn.WriteTo(packet.ICMPEcho(identifier, 1, []byte("zenscan-ping")), target); err != nil {
		return nil, err
	}
	buffer := make([]byte, 1024)
	for {
		n, from, err := conn.ReadFrom(buffer) // the IP header is already removed
		if err != nil {
			return nil, nil
		}
		if address, ok := from.(*net.IPAddr); ok && address.IP.Equal(target.IP) && packet.IsEchoReply(buffer[:n], identifier) {
			return milliseconds(start), nil
		}
	}
}
