package scan

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/targets"
	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

// Windows takes about 2 s to report a refused connection.
var patient = timing.Profile{
	Name: "test", Concurrency: 100, InitialTimeout: 4 * time.Second, MinTimeout: 4 * time.Second,
	MaxTimeout: 5 * time.Second, HostParallelism: 64,
}

func newScanner(t *testing.T, config Config) *Scanner {
	t.Helper()
	config.Timing = 3
	config.NoDNS = true
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	s.profile = patient
	return s
}

func local(ips ...string) []targets.Target {
	var list []targets.Target
	for _, ip := range ips {
		list = append(list, targets.Target{Display: ip, IP: ip})
	}
	return list
}

func run(t *testing.T, s *Scanner, tcp, udp []int) model.Host {
	t.Helper()
	hosts, err := s.Run(context.Background(), local("127.0.0.1"), ports.List{TCP: tcp, UDP: udp})
	if err != nil {
		t.Fatal(err)
	}
	return hosts[0]
}

func states(host model.Host) map[int]string {
	out := map[int]string{}
	for _, p := range host.Ports {
		out[p.Port] = p.State
	}
	return out
}

func noICMP(t *testing.T) {
	old := isICMPCapable
	isICMPCapable = func() bool { return false }
	t.Cleanup(func() { isICMPCapable = old })
}

func TestOpenAndClosed(t *testing.T) {
	open, closed := testserv.TCP(t, "http"), testserv.ClosedTCP(t)
	host := run(t, newScanner(t, Config{SkipDiscovery: true}), []int{open, closed}, nil)
	got := states(host)
	if got[open] != "open" || got[closed] != "closed" {
		t.Errorf("got %v, reasons %+v", got, host.Ports)
	}
}

func TestFiltered(t *testing.T) {
	s := newScanner(t, Config{SkipDiscovery: true})
	s.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		return nil, os.ErrDeadlineExceeded
	}
	host := run(t, s, []int{9}, nil)
	if p := host.Ports[0]; p.State != "filtered" || p.Reason != "no-response" {
		t.Errorf("got %+v", p)
	}
}

func TestUDPOpenAndClosed(t *testing.T) {
	open, closed := testserv.UDPEcho(t), testserv.ClosedUDP(t)
	host := run(t, newScanner(t, Config{SkipDiscovery: true}), nil, []int{open, closed})
	got := states(host)
	if got[open] != "open" || got[closed] != "closed" {
		t.Errorf("got %v", got)
	}
}

func TestVersionAndScripts(t *testing.T) {
	web := testserv.TCP(t, "http")
	s := newScanner(t, Config{SkipDiscovery: true, ServiceVersion: true, Scripts: []string{"banner", "http-title"}})
	p := run(t, s, []int{web}, nil).Ports[0]
	if p.Service != "http" || p.Product != "nginx" || p.Version != "1.2.3" {
		t.Errorf("version: %+v", p)
	}
	if len(p.Scripts) != 2 || p.Scripts[1].Output != "Title: Test Page" {
		t.Errorf("scripts: %+v", p.Scripts)
	}
}

func TestDiscoveryFindsHost(t *testing.T) {
	noICMP(t)
	for _, port := range []int{testserv.TCP(t, "http"), testserv.ClosedTCP(t)} {
		s, err := New(Config{Timing: 3, PingOnly: true, NoDNS: true, DiscoveryPorts: []int{port}})
		if err != nil {
			t.Fatal(err)
		}
		host := run(t, s, nil, nil)
		if host.Status != "up" {
			t.Fatalf("host is %s (%s)", host.Status, host.StatusReason)
		}
		if strings.HasPrefix(host.StatusReason, "reset") && refusalIsDelayed {
			if host.LatencyMs != nil {
				t.Errorf("latency of a delayed refusal reported: %v", *host.LatencyMs)
			}
		} else if host.LatencyMs == nil || *host.LatencyMs > 500 {
			t.Errorf("latency %v", host.LatencyMs)
		}
	}
}

// counter is a fake dialer that records how connections overlap and when they start.
type counter struct {
	mu                sync.Mutex
	open, peak, total int
	times             map[string][]time.Time
}

func (c *counter) dial(_ context.Context, _, address string, _ time.Duration) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	c.mu.Lock()
	c.open++
	c.total++
	c.peak = max(c.peak, c.open)
	if c.times == nil {
		c.times = map[string][]time.Time{}
	}
	c.times[host] = append(c.times[host], time.Now())
	c.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	c.mu.Lock()
	c.open--
	c.mu.Unlock()
	return nil, errors.New("unreachable")
}

func TestDiscoveryRespectsTheSocketBudget(t *testing.T) {
	noICMP(t)
	s := newScanner(t, Config{PingOnly: true, DiscoveryPorts: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}})
	s.profile.Concurrency = 1
	c := &counter{}
	s.dial = c.dial
	if host := run(t, s, nil, nil); host.Status != "down" {
		t.Errorf("host is %s", host.Status)
	}
	if c.peak != 1 || c.total != 10 {
		t.Errorf("peak %d, total %d", c.peak, c.total)
	}
}

func TestScanDelaySpacesProbesPerHost(t *testing.T) {
	s := newScanner(t, Config{SkipDiscovery: true})
	s.profile.ScanDelay = 100 * time.Millisecond
	c := &counter{}
	s.dial = c.dial
	start := time.Now()
	if _, err := s.Run(context.Background(), local("127.0.0.1", "127.0.0.2"), ports.List{TCP: []int{1, 2, 3, 4, 5}}); err != nil {
		t.Fatal(err)
	}
	for host, seen := range c.times {
		if len(seen) != 5 {
			t.Fatalf("%s: %d probes", host, len(seen))
		}
		for i := 1; i < len(seen); i++ {
			if gap := seen[i].Sub(seen[i-1]); gap < 70*time.Millisecond {
				t.Errorf("%s: probes only %v apart", host, gap)
			}
		}
	}
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("hosts were not paced side by side: %v", took)
	}
}

func TestScanDelayAppliesToUDP(t *testing.T) {
	echo := testserv.UDPEcho(t)
	s := newScanner(t, Config{SkipDiscovery: true})
	s.profile.ScanDelay = 100 * time.Millisecond
	start := time.Now()
	host := run(t, s, nil, []int{echo, echo, echo, echo})
	if took := time.Since(start); took < 350*time.Millisecond {
		t.Errorf("took only %v", took)
	}
	for _, p := range host.Ports {
		if p.State != "open" {
			t.Errorf("got %+v", p)
		}
	}
}

func lookups(t *testing.T, s *Scanner, n int) []string {
	names := make([]string, n)
	var group sync.WaitGroup
	for i := range n {
		group.Add(1)
		go func() {
			defer group.Done()
			names[i] = s.reverseDNS(context.Background(), "10.0.0.1")
		}()
	}
	group.Wait()
	return names
}

func TestQueuedDNSLookupsKeepTheirNames(t *testing.T) {
	s := newScanner(t, Config{})
	s.config.NoDNS, s.config.DNSTimeout = false, 350*time.Millisecond
	s.lookupAddr = func(ip string) ([]string, error) {
		time.Sleep(200 * time.Millisecond)
		return []string{"box.example."}, nil
	}
	for _, name := range lookups(t, s, 60) {
		if name != "box.example" {
			t.Fatalf("got %q", name)
		}
	}
}

func TestUnansweredDNSDoesNotQueueHosts(t *testing.T) {
	s := newScanner(t, Config{})
	s.config.NoDNS, s.config.DNSTimeout = false, 200*time.Millisecond
	release := make(chan struct{})
	defer close(release)
	s.lookupAddr = func(ip string) ([]string, error) { <-release; return nil, nil }
	start := time.Now()
	for _, name := range lookups(t, s, 60) {
		if name != "" {
			t.Fatalf("got %q", name)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
}

func TestRunningOutOfDescriptorsIsNotANetworkResult(t *testing.T) {
	for _, failures := range []int{2, 99} {
		s := newScanner(t, Config{SkipDiscovery: true})
		calls := 0
		s.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
			calls++
			if calls <= failures {
				return nil, &net.OpError{Op: "dial", Err: syscall.EMFILE}
			}
			return nil, syscall.ECONNREFUSED
		}
		var log strings.Builder
		s.config.Log = &log
		host := run(t, s, []int{80}, nil)
		if failures == 2 {
			if host.Status != "up" || host.Ports[0].State != "closed" {
				t.Errorf("after a short shortage: %+v", host)
			}
		} else if host.Status != "error" || len(host.Ports) != 0 || !strings.Contains(log.String(), "could not scan 127.0.0.1") {
			// reported as a failure, not as a filtered port
			t.Errorf("after a lasting shortage: %+v, log %q", host, log.String())
		}
	}
}

func TestCapFor(t *testing.T) {
	for _, c := range []struct {
		wanted, want int
		limit        uint64
	}{{500, 192, 256}, {25, 25, 256}, {1000, 50, 100}, {1000, 1000, ^uint64(0)}, {10, 1, 1}} {
		if got := capFor(c.wanted, c.limit); got != c.want {
			t.Errorf("capFor(%d, %d) = %d, want %d", c.wanted, c.limit, got, c.want)
		}
	}
}

func TestRawScanNeedsLinuxAndRoot(t *testing.T) {
	oldSupported, oldPrivileged := rawSupported, isPrivileged
	t.Cleanup(func() { rawSupported, isPrivileged = oldSupported, oldPrivileged })
	for _, onLinux := range []bool{false, true} {
		rawSupported = onLinux
		isPrivileged = func() bool { return !onLinux }
		want := "Linux"
		if onLinux {
			want = "root"
		}
		if _, err := New(Config{ScanType: 'F', Timing: 3}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("onLinux=%v: %v", onLinux, err)
		}
		s, err := New(Config{ScanType: 'S', Timing: 3})
		if err != nil || s.config.ScanType != 'T' || s.useRaw {
			t.Errorf("-sS did not fall back: %v", err)
		}
	}
}

func TestRawScanReportsIPv6AsError(t *testing.T) {
	s := newScanner(t, Config{SkipDiscovery: true})
	s.config.ScanType, s.useRaw = 'F', true
	hosts, err := s.Run(context.Background(), local("::1"), ports.List{TCP: []int{80}})
	if err != nil || hosts[0].Status != "error" || !strings.Contains(hosts[0].StatusReason, "IPv4") {
		t.Errorf("got %+v %v", hosts, err)
	}
}

func TestOverrides(t *testing.T) {
	retries, delay := 5, 0.0
	s, err := New(Config{Timing: 2, MaxRetries: &retries, ScanDelay: &delay})
	if err != nil || s.profile.HostParallelism != 8 || s.profile.MaxRetries != 5 || s.profile.ScanDelay != 0 {
		t.Errorf("got %+v %v", s.profile, err)
	}
}

func TestGuessOS(t *testing.T) {
	ttl := 63
	for want, results := range map[string][]model.Port{
		"Linux (Ubuntu)":                 {{Banner: "SSH-2.0-OpenSSH Ubuntu"}},
		"Microsoft Windows":              {{State: "open", Service: "ms-wbt-server"}},
		"Linux / Unix / macOS (TTL ~64)": {{TTL: &ttl}},
	} {
		if got := guessOS(results); len(got) != 1 || got[0].Name != want {
			t.Errorf("got %+v, want %s", got, want)
		}
	}
	if got := guessOS([]model.Port{{Service: "ssh"}}); got != nil {
		t.Errorf("guess from nothing: %+v", got)
	}
}

func TestInterruptedHostsAreNotReportedAsFailed(t *testing.T) {
	s := newScanner(t, Config{SkipDiscovery: true, Verbose: 1})
	s.profile.ScanDelay = 5 * time.Second
	var log strings.Builder
	s.config.Log = &log
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := s.Run(ctx, local("127.0.0.1", "127.0.0.2"), ports.List{TCP: []int{1, 2}})
	if err == nil || log.String() != "" {
		t.Errorf("err %v, log %q", err, log.String())
	}
}

// Python's gethostbyaddr names the loopback address; Go must agree.
func TestLookupNameOfLoopback(t *testing.T) {
	names, err := lookupName("127.0.0.1")
	if err != nil || len(names) == 0 || names[0] == "" {
		t.Errorf("got %q, %v", names, err)
	}
}

func TestUnreachableReasonUsesPythonsNumber(t *testing.T) {
	for code, want := range map[syscall.Errno]string{10013: "host-unreach(13)", 10051: "host-unreach(10051)"} {
		s := newScanner(t, Config{SkipDiscovery: true})
		s.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: code}
		}
		if p := run(t, s, []int{80}, nil).Ports[0]; p.State != "filtered" || p.Reason != want {
			t.Errorf("got %+v, want %s", p, want)
		}
	}
}

// endsOf is a connection with chosen addresses and nothing behind it.
type endsOf struct {
	net.Conn
	local, remote net.Addr
}

func (c endsOf) LocalAddr() net.Addr  { return c.local }
func (c endsOf) RemoteAddr() net.Addr { return c.remote }
func (c endsOf) Close() error         { return nil }

func TestTCPConnectionToItselfIsNotAnOpenPort(t *testing.T) {
	s := newScanner(t, Config{SkipDiscovery: true})
	s.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		address := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
		return endsOf{local: address, remote: address}, nil
	}
	got := run(t, s, []int{40000}, nil).Ports[0]
	if got.State != "closed" || got.Reason != "conn-refused" {
		t.Errorf("got %s (%s)", got.State, got.Reason)
	}
}

func TestUDPProbeToItselfIsNotAReply(t *testing.T) {
	port := testserv.ClosedUDP(t)
	s := newScanner(t, Config{SkipDiscovery: true})
	s.dial = func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
		from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		return (&net.Dialer{Timeout: timeout, LocalAddr: from}).DialContext(ctx, network, address)
	}
	got := run(t, s, nil, []int{port}).Ports[0]
	if got.State != "closed" || got.Reason != "port-unreach" {
		t.Errorf("got %s (%s)", got.State, got.Reason)
	}
}

func TestDelayedRefusalsDoNotChangeTheEstimate(t *testing.T) {
	was := refusalIsDelayed
	defer func() { refusalIsDelayed = was }()

	for _, delayed := range []bool{true, false} {
		refusalIsDelayed = delayed
		s := newScanner(t, Config{})
		s.dial = func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
			time.Sleep(60 * time.Millisecond)
			return nil, syscall.ECONNREFUSED
		}
		s.profile.MinTimeout = 100 * time.Millisecond
		estimate := timing.NewRTT(s.profile)
		result, err := s.scanTCP(context.Background(), "127.0.0.1", 9, estimate)
		if err != nil || result.State != "closed" {
			t.Fatalf("delayed=%v: %v, %v", delayed, result.State, err)
		}
		// With no sample the timeout is the profile's initial one (4 s here); one sample
		// of 60 ms brings it down to the profile's minimum or less.
		if learned := estimate.Timeout() != s.profile.InitialTimeout; learned == delayed {
			t.Fatalf("delayed=%v but the estimate learned from the refusal: %v", delayed, learned)
		}
	}
}

func TestVersionDetectionStartsBeforeTheScanEnds(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	open := listener.Addr().(*net.TCPAddr).Port
	slow := open + 1 // answered only after 800 ms

	start := time.Now()
	var mu sync.Mutex
	var accepted []time.Duration // the scan's own connection, then the version probe
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, time.Since(start))
			mu.Unlock()
			conn.Close()
		}
	}()

	s := newScanner(t, Config{SkipDiscovery: true, ServiceVersion: true})
	real := s.dial
	s.dial = func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
		if strings.HasSuffix(address, ":"+strconv.Itoa(slow)) {
			time.Sleep(800 * time.Millisecond)
			return nil, syscall.ECONNREFUSED
		}
		return real(ctx, network, address, timeout)
	}
	run(t, s, []int{open, slow}, nil)

	mu.Lock()
	defer mu.Unlock()
	if len(accepted) < 2 || accepted[1] > 400*time.Millisecond {
		t.Fatalf("the version probe came at %v, after the slow port was done", accepted)
	}
}
