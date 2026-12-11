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

	pacingMu sync.Mutex
	pacing   map[string]*pacer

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
	results := make([]model.Host, len(list))
	var done atomic.Int64
	each(len(list), max(s.profile.HostParallelism, 1), func(i int) {
		target := list[i]
		host, err := s.scanHost(ctx, target, selected)
		if ctx.Err() != nil {
			return // interrupted: the host did not fail, and the results are discarded
		}
		if err != nil {
			s.logf("zenscan-go: could not scan %s: %v", target.IP, err)
			host = model.NewHost(target.Display, target.IP)
			host.Status, host.StatusReason, host.End = "error", err.Error(), time.Now()
		}
		results[i] = host
		if n := done.Add(1); s.config.Verbose > 0 {
			s.logf("[%d/%d] %s %s", n, len(list), target.IP, host.Status)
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

// scanPorts probes each port and stops at the first local failure.
func (s *Scanner) scanPorts(list []int, one func(port int) (model.Port, error)) ([]model.Port, error) {
	results := make([]model.Port, len(list))
	var failed atomic.Pointer[error]
	each(len(list), s.profile.Concurrency, func(i int) {
		if failed.Load() != nil {
			return
		}
		result, err := one(list[i])
		if err != nil {
			failed.CompareAndSwap(nil, &err)
			return
		}
		results[i] = result
	})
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

func (s *Scanner) scanHost(ctx context.Context, target targets.Target, selected ports.List) (model.Host, error) {
	host := model.NewHost(target.Display, target.IP)
	ip := target.IP
	estimate := timing.NewRTT(s.profile)

	found, err := s.discover(ctx, ip, s.profile.InitialTimeout)
	if err != nil {
		return host, err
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
	if !found.up || s.config.PingOnly {
		host.End = time.Now()
		return host, nil
	}

	var results []model.Port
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
		} else {
			found, err = s.scanPorts(tcp, func(port int) (model.Port, error) { return s.scanTCP(ctx, ip, port, estimate) })
		}
		if err != nil {
			return host, err
		}
		results = append(results, found...)
	}
	if udp := s.order(selected.UDP); len(udp) > 0 {
		found, err := s.scanPorts(udp, func(port int) (model.Port, error) { return s.scanUDP(ctx, ip, port, estimate) })
		if err != nil {
			return host, err
		}
		results = append(results, found...)
	}

	s.inspect(ctx, ip, host.Hostname, results)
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

// inspect runs version detection and scripts on the open TCP ports.
func (s *Scanner) inspect(ctx context.Context, ip, hostname string, results []model.Port) {
	var open []*model.Port
	for i := range results {
		if results[i].Proto == "tcp" && results[i].State == "open" {
			open = append(open, &results[i])
		}
	}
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
		each(len(open), s.profile.Concurrency, func(i int) {
			port := open[i]
			withSocket(func() {
				info := probe.Service(ctx, ip, port.Port, hostname, timeout, port.Service)
				port.Service, port.Product, port.Version = info.Service, info.Product, info.Version
				port.ExtraInfo, port.Banner, port.TLS = info.ExtraInfo, info.Banner, info.TLS
			})
		})
	}
	if len(s.config.Scripts) > 0 {
		each(len(open), s.profile.Concurrency, func(i int) {
			port := open[i]
			for _, name := range s.config.Scripts {
				withSocket(func() {
					subject := scripts.Target{IP: ip, Hostname: hostname, Port: *port, Timeout: timeout}
					if output := scripts.Run(ctx, name, subject); output != "" {
						port.Scripts = append(port.Scripts, model.Script{Name: name, Output: output})
					}
				})
			}
		})
	}
}

func isIPv4(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4()
}
