package scan

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/probe"
	"github.com/0Day3xpl0it/ZenScan-go/internal/scripts"
	"github.com/0Day3xpl0it/ZenScan-go/internal/targets"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

// Config holds the scan settings from the command line.
type Config struct {
	ScanType       byte // T, S, F, N, X, A or W
	Timing         int  // -T template
	ServiceVersion bool
	OSDetect       bool
	Scripts        []string
	SkipDiscovery  bool
	PingOnly       bool
	DiscoveryPorts []int
	MaxRate        float64
	MaxRetries     *int
	ScanDelay      *float64 // seconds
	Sequential     bool
	RandomizeHosts bool
	SourcePort     int // 0: random
	Verbose        int
	NoDNS          bool
	DNSTimeout     time.Duration
	Log            io.Writer // warnings and progress
}

const dnsWorkers = 16

// Overridable in tests.
var (
	rawSupported  = runtime.GOOS == "linux"
	isPrivileged  = privileged
	isICMPCapable = icmpCapable
)

// Windows retries a refused connect for about 2 s before reporting it, unless the retries
// can be switched off (dial_windows.go).
var refusalIsDelayed = delayedRefusals()

// Scanner discovers hosts and scans their ports.
type Scanner struct {
	config  Config
	profile timing.Profile
	limiter *timing.Limiter
	useRaw  bool

	sockets chan struct{} // the connection budget shared by all hosts
	workers chan struct{} // the probes in flight, all hosts together

	pacingMu sync.Mutex
	pacing   map[string]*pacer

	rawMu sync.Mutex
	raw   *rawMux // the raw socket shared by every raw scan, once one has started

	dnsSlots    chan struct{}
	dnsFinished atomic.Int64

	logMu sync.Mutex

	dial       func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error)
	lookupAddr func(ip string) ([]string, error)
	openRaw    func() (rawConn, error)
}

// New checks the settings and prepares a scanner.
func New(config Config) (*Scanner, error) {
	if config.Log == nil {
		config.Log = io.Discard
	}
	if config.ScanType == 0 {
		config.ScanType = 'T'
	}
	if config.DNSTimeout == 0 {
		config.DNSTimeout = 2 * time.Second
	}
	if len(config.DiscoveryPorts) == 0 {
		config.DiscoveryPorts = []int{80, 443, 22, 21, 25, 3389}
	}
	if config.SourcePort < 0 || config.SourcePort > 65535 {
		return nil, fmt.Errorf("source port must be between 0 and 65535, got %d", config.SourcePort)
	}
	s := &Scanner{
		config:     config,
		profile:    timing.Profiles[config.Timing],
		limiter:    timing.NewLimiter(config.MaxRate),
		dial:       dialContext,
		lookupAddr: lookupName,
		openRaw:    openRawSocket,
	}
	if config.MaxRetries != nil {
		s.profile.MaxRetries = *config.MaxRetries
	}
	if config.ScanDelay != nil {
		s.profile.ScanDelay = time.Duration(*config.ScanDelay * float64(time.Second))
	}
	if allowed := descriptorCap(s.profile.Concurrency); allowed < s.profile.Concurrency {
		if config.Verbose > 0 {
			s.logf("[!] Open-file limit: using %d concurrent connections.", allowed)
		}
		s.profile.Concurrency = allowed
	}
	s.reset()

	s.useRaw = strings.IndexByte("SFNXAW", config.ScanType) >= 0
	if s.useRaw {
		problem := ""
		switch {
		case !rawSupported:
			// BSD and macOS never deliver TCP replies to raw sockets
			problem = "is only supported on Linux"
		case !isPrivileged():
			problem = "requires root privileges (CAP_NET_RAW)"
		}
		if problem != "" {
			if config.ScanType != 'S' {
				return nil, fmt.Errorf("Scan type -s%c %s.", config.ScanType, problem)
			}
			s.logf("[!] TCP SYN scan (-sS) %s; falling back to TCP Connect (-sT).", problem)
			s.config.ScanType, s.useRaw = 'T', false
		}
	}
	return s, nil
}

func dialContext(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout, Control: dialControl}).DialContext(ctx, network, address)
}

func (s *Scanner) reset() {
	s.sockets = make(chan struct{}, max(s.profile.Concurrency, 1))
	s.workers = make(chan struct{}, max(s.profile.Concurrency, 1))
	s.dnsSlots = make(chan struct{}, dnsWorkers)
	s.pacing = map[string]*pacer{}
}

func (s *Scanner) logf(format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.config.Log, format+"\n", args...)
}

// Run scans every target and returns the results in the order given. A host that cannot
// be scanned is reported with status "error" and does not stop the others.
func (s *Scanner) Run(ctx context.Context, list []targets.Target, selected ports.List) ([]model.Host, error) {
	if s.config.RandomizeHosts {
		list = slices.Clone(list)
		rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	}
	s.reset()
	defer s.closeRaw()
	results := make([]model.Host, len(list))
	found := make([]*timing.RTT, len(list)) // set for hosts that are up and still to be scanned
	var done atomic.Int64
	finish := func(i int, host model.Host) {
		results[i] = host
		if n := done.Add(1); s.config.Verbose > 0 {
			s.logf("[%d/%d] %s %s", n, len(list), list[i].IP, host.Status)
		}
	}
	fail := func(i int, err error) {
		s.logf("zenscan-go: could not scan %s: %v", list[i].IP, err)
		host := model.NewHost(list[i].Display, list[i].IP)
		host.Status, host.StatusReason, host.End = "error", err.Error(), time.Now()
		finish(i, host)
	}

	// Every address is looked at first, many at once, so the silent ones cost one timeout
	// together instead of one each per round of hosts
	width := max(s.profile.HostParallelism, 1)
	if s.profile.ScanDelay <= 0 {
		width = max(width, s.profile.Concurrency)
	}
	each(len(list), width, func(i int) {
		host, estimate, err := s.findHost(ctx, list[i])
		switch {
		case ctx.Err() != nil: // interrupted: the host did not fail, and the results are discarded
		case err != nil:
			fail(i, err)
		case host.Status != "up" || s.config.PingOnly:
			host.End = time.Now()
			finish(i, host)
		default:
			results[i], found[i] = host, estimate
		}
	})
	each(len(list), max(s.profile.HostParallelism, 1), func(i int) {
		if found[i] == nil || ctx.Err() != nil {
			return
		}
		host, err := s.scanFound(ctx, results[i], found[i], selected)
		switch {
		case ctx.Err() != nil:
		case err != nil:
			fail(i, err)
		default:
			finish(i, host)
		}
	})
	return results, ctx.Err()
}

// each calls work(0..n-1) using at most limit goroutines.
func each(n, limit int, work func(i int)) {
	var next atomic.Int64
	var group sync.WaitGroup
	for range min(n, limit) {
		group.Add(1)
		go func() {
			defer group.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				work(i)
			}
		}()
	}
	group.Wait()
}

// scanPorts probes each port and stops at the first local failure. Without a scan delay the
// probes of all hosts share one limit, so a few hosts, or one slow host at the end, can use
// the whole budget and thousands of idle goroutines are never started.
func (s *Scanner) scanPorts(list []int, found func(*model.Port), one func(port int) (model.Port, error)) ([]model.Port, error) {
	results := make([]model.Port, len(list))
	var failed atomic.Pointer[error]
	probe := func(i int) {
		if failed.Load() != nil {
			return
		}
		result, err := one(list[i])
		if err != nil {
			failed.CompareAndSwap(nil, &err)
			return
		}
		results[i] = result
		if found != nil {
			found(&results[i])
		}
	}
	if s.profile.ScanDelay > 0 {
		// Paced hosts wait on their own clocks: holding shared slots would starve the others
		each(len(list), s.profile.Concurrency, probe)
	} else {
		var group sync.WaitGroup
		for i := range list {
			if failed.Load() != nil {
				break
			}
			s.workers <- struct{}{}
			group.Add(1)
			go func() {
				defer group.Done()
				defer func() { <-s.workers }()
				probe(i)
			}()
		}
		group.Wait()
	}
	if err := failed.Load(); err != nil {
		return nil, *err
	}
	return results, nil
}

func (s *Scanner) order(list []int) []int {
	list = slices.Clone(list)
	if !s.config.Sequential {
		rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	}
	return list
}

// findHost finds out whether a host is up and what it is called.
func (s *Scanner) findHost(ctx context.Context, target targets.Target) (model.Host, *timing.RTT, error) {
	host := model.NewHost(target.Display, target.IP)
	ip := target.IP
	estimate := timing.NewRTT(s.profile)

	found, err := s.discover(ctx, ip, s.profile.InitialTimeout)
	if err != nil {
		return host, nil, err
	}
	host.Status, host.StatusReason = "down", found.reason
	if found.up {
		host.Status = "up"
	}
	if found.latency != nil {
		rounded := round2(*found.latency)
		host.LatencyMs = &rounded
		estimate.Update(time.Duration(rounded * float64(time.Millisecond)))
	}

	if target.Display != ip {
		host.Hostname = target.Display
	} else if found.up {
		host.Hostname = s.reverseDNS(ctx, ip)
	}
	return host, estimate, nil
}

// scanFound scans the ports of a host that is up.
func (s *Scanner) scanFound(ctx context.Context, host model.Host, estimate *timing.RTT, selected ports.List) (model.Host, error) {
	ip := host.IP
	var err error
	var results []model.Port

	// Version detection and scripts start on a port as soon as it is found open, while
	// the rest of the ports are still being probed
	var inspections sync.WaitGroup
	defer inspections.Wait()
	inspect := func(port *model.Port) {
		if port.Proto == "tcp" && port.State == "open" && (s.config.ServiceVersion || len(s.config.Scripts) > 0) {
			inspections.Add(1)
			go func() {
				defer inspections.Done()
				s.inspect(ctx, ip, host.Hostname, port)
			}()
		}
	}

	if tcp := s.order(selected.TCP); len(tcp) > 0 {
		useRaw := s.useRaw
		if useRaw && !isIPv4(ip) {
			if s.config.ScanType != 'S' {
				return host, fmt.Errorf("-s%c supports IPv4 targets only", s.config.ScanType)
			}
			s.logf("[!] %s: -sS supports IPv4 only; using TCP Connect (-sT).", ip)
			useRaw = false
		}
		var found []model.Port
		if useRaw {
			found, err = s.scanRaw(ctx, ip, tcp, estimate)
			for i := range found {
				inspect(&found[i])
			}
		} else {
			found, err = s.scanPorts(tcp, inspect, func(port int) (model.Port, error) { return s.scanTCP(ctx, ip, port, estimate) })
		}
		if err != nil {
			return host, err
		}
		// The inspections write into found, so they finish before it is copied
		inspections.Wait()
		results = append(results, found...)
	}
	if udp := s.order(selected.UDP); len(udp) > 0 {
		found, err := s.scanPorts(udp, nil, func(port int) (model.Port, error) { return s.scanUDP(ctx, ip, port, estimate) })
		if err != nil {
			return host, err
		}
		results = append(results, found...)
	}

	if s.config.OSDetect {
		host.OSGuesses = guessOS(results)
	}
	slices.SortStableFunc(results, func(a, b model.Port) int {
		if c := strings.Compare(a.Proto, b.Proto); c != 0 {
			return c
		}
		return a.Port - b.Port
	})
	host.Ports = results
	host.End = time.Now()
	return host, nil
}

// inspect runs version detection, then the scripts, on one open TCP port.
func (s *Scanner) inspect(ctx context.Context, ip, hostname string, port *model.Port) {
	timeout := max(s.profile.InitialTimeout, 1500*time.Millisecond)
	withSocket := func(work func()) {
		select {
		case s.sockets <- struct{}{}:
		case <-ctx.Done():
			return
		}
		defer func() { <-s.sockets }()
		work()
	}
	if s.config.ServiceVersion {
		withSocket(func() {
			info := probe.Service(ctx, ip, port.Port, hostname, timeout, port.Service)
			port.Service, port.Product, port.Version = info.Service, info.Product, info.Version
			port.ExtraInfo, port.Banner, port.TLS = info.ExtraInfo, info.Banner, info.TLS
		})
	}
	// The scripts run side by side and are reported in the order they were asked for
	outputs := make([]string, len(s.config.Scripts))
	var group sync.WaitGroup
	for i, name := range s.config.Scripts {
		group.Add(1)
		go func() {
			defer group.Done()
			withSocket(func() {
				subject := scripts.Target{IP: ip, Hostname: hostname, Port: *port, Timeout: timeout}
				outputs[i] = scripts.Run(ctx, name, subject)
			})
		}()
	}
	group.Wait()
	for i, output := range outputs {
		if output != "" {
			port.Scripts = append(port.Scripts, model.Script{Name: s.config.Scripts[i], Output: output})
		}
	}
}

func isIPv4(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4()
}
