package scan

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/packet"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/probe"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

// Replies from every parallel raw scan queue up here; the default buffer holds only a
// few hundred.
const rawReceiveBuffer = 8 * 1024 * 1024

// rawConn is a raw TCP socket. Receive returns whole IPv4 packets, header included.
type rawConn interface {
	Send(segment []byte, to netip.Addr) error
	Receive(buffer []byte, deadline time.Time) (n int, from netip.Addr, err error)
	Close() error
}

type ipSocket struct{ conn *net.IPConn }

func openRawSocket() (rawConn, error) {
	conn, err := net.ListenIP("ip4:tcp", &net.IPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	if err := enlargeReceiveBuffer(conn, rawReceiveBuffer); err != nil {
		conn.Close()
		return nil, err
	}
	return ipSocket{conn}, nil
}

func (s ipSocket) Send(segment []byte, to netip.Addr) error {
	_, err := s.conn.WriteToIP(segment, &net.IPAddr{IP: to.AsSlice()})
	return err
}

func (s ipSocket) Receive(buffer []byte, deadline time.Time) (int, netip.Addr, error) {
	s.conn.SetReadDeadline(deadline)
	// ReadMsgIP keeps the IP header, which ReadFromIP would remove along with the TTL
	n, _, _, from, err := s.conn.ReadMsgIP(buffer, nil)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	address, _ := netip.AddrFromSlice(from.IP)
	return n, address.Unmap(), nil
}

func (s ipSocket) Close() error { return s.conn.Close() }

// sourceAddress is the local address packets to target will come from.
var sourceAddress = func(target netip.Addr) (netip.Addr, error) {
	conn, err := net.Dial("udp4", netip.AddrPortFrom(target, 80).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

var rawFlags = map[byte]byte{
	'S': packet.SYN,
	'F': packet.FIN,
	'N': 0,
	'X': packet.FIN | packet.PSH | packet.URG,
	'A': packet.ACK,
	'W': packet.ACK,
}

type sentProbe struct {
	ourPort uint16
	at      time.Time
}

// rawScan is the state shared by the sender and the reader of one host.
type rawScan struct {
	scanType byte
	target   netip.Addr

	mu      sync.Mutex
	sent    map[uint16]sentProbe // by target port
	results map[int]model.Port
}

// handle records a received packet if it answers one of our probes.
func (r *rawScan) handle(data []byte, from netip.Addr) {
	if from != r.target {
		return
	}
	reply, ok := packet.ParseTCPReply(data)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sent, ok := r.sent[reply.SourcePort]
	port := int(reply.SourcePort)
	if _, seen := r.results[port]; seen || !ok || sent.ourPort != reply.TargetPort {
		return
	}

	reset := reply.Flags&packet.RST != 0
	var state, reason string
	switch {
	case r.scanType == 'S' && reply.Flags&(packet.SYN|packet.ACK) == packet.SYN|packet.ACK:
		// No RST is sent from here: the kernel resets a connection it did not open
		state, reason = "open", "syn-ack"
	case !reset:
		return
	case r.scanType == 'A':
		state, reason = "unfiltered", "reset"
	case r.scanType == 'W' && reply.Window > 0:
		state, reason = "open", "reset"
	default:
		state, reason = "closed", "reset"
	}
	ttl, window := reply.TTL, int(reply.Window)
	r.results[port] = timed(model.Port{
		Port: port, Proto: "tcp", State: state, Reason: reason, Service: ports.Service(port, "tcp"),
		TTL: &ttl, Window: &window,
	}, sent.at)
}

func (r *rawScan) answered() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.results)
}

// rawMux is the one raw socket, and the one reader of it, that every raw scan shares. The
// replies of all hosts arrive on the same socket, and each goes to the scan of its sender.
type rawMux struct {
	conn rawConn

	mu    sync.Mutex
	scans map[netip.Addr][]*rawScan

	stop    chan struct{}
	stopped chan struct{}
	failed  atomic.Pointer[error]
}

// rawSocket returns the shared socket, opening it and starting its reader on first use.
func (s *Scanner) rawSocket() (*rawMux, error) {
	s.rawMu.Lock()
	defer s.rawMu.Unlock()
	if s.raw != nil {
		return s.raw, nil
	}
	conn, err := s.openRaw()
	if err != nil {
		return nil, err
	}
	m := &rawMux{conn: conn, scans: map[netip.Addr][]*rawScan{}, stop: make(chan struct{}), stopped: make(chan struct{})}
	go m.read()
	s.raw = m
	return m, nil
}

// closeRaw stops the reader and closes the socket.
func (s *Scanner) closeRaw() {
	s.rawMu.Lock()
	m := s.raw
	s.raw = nil
	s.rawMu.Unlock()
	if m != nil {
		close(m.stop)
		<-m.stopped
		m.conn.Close()
	}
}

func (m *rawMux) read() {
	defer close(m.stopped)
	buffer := make([]byte, 4096)
	for {
		select {
		case <-m.stop:
			return
		default:
		}
		n, from, err := m.conn.Receive(buffer, time.Now().Add(50*time.Millisecond))
		if err != nil {
			if probe.IsTimeout(err) {
				continue
			}
			m.failed.Store(&err)
			return
		}
		m.mu.Lock()
		scans := m.scans[from]
		m.mu.Unlock()
		for _, scan := range scans {
			scan.handle(buffer[:n], from)
		}
	}
}

func (m *rawMux) add(scan *rawScan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[scan.target] = append(m.scans[scan.target], scan)
}

func (m *rawMux) remove(scan *rawScan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[scan.target] = slices.DeleteFunc(m.scans[scan.target], func(other *rawScan) bool { return other == scan })
	if len(m.scans[scan.target]) == 0 {
		delete(m.scans, scan.target)
	}
}

// scanRaw runs the SYN, FIN, NULL, Xmas, ACK and Window scans (IPv4, privileged). Probes that
// get no answer are sent again, as many times as the timing template allows.
func (s *Scanner) scanRaw(ctx context.Context, ip string, list []int, estimate *timing.RTT) ([]model.Port, error) {
	target, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	source, err := sourceAddress(target)
	if err != nil {
		return nil, err
	}
	mux, err := s.rawSocket()
	if err != nil {
		return nil, err
	}

	scan := &rawScan{scanType: s.config.ScanType, target: target, sent: map[uint16]sentProbe{}, results: map[int]model.Port{}}
	mux.add(scan)
	defer mux.remove(scan)

	base := s.config.SourcePort
	if base == 0 {
		base = 40000 + rand.IntN(20001)
	}
	// send probes the ports given; the replies are read meanwhile by the shared reader
	send := func(batch []int, offset func(port int) int) error {
		for _, port := range batch {
			ourPort := s.config.SourcePort
			if ourPort == 0 {
				ourPort = base + offset(port)%5000
			}
			segment, err := packet.TCPSegment(source, target, uint16(ourPort), uint16(port), rawFlags[s.config.ScanType], 1+rand.Uint32N(0xffffffff))
			if err != nil {
				return err
			}
			release, err := s.slot(ctx, ip)
			if err != nil {
				return err
			}
			scan.mu.Lock()
			scan.sent[uint16(port)] = sentProbe{uint16(ourPort), time.Now()}
			scan.mu.Unlock()
			err = retryLocal(ctx, func() error { return mux.conn.Send(segment, target) })
			release()
			if err != nil {
				return err
			}
		}
		return nil
	}
	index := make(map[int]int, len(list))
	for i, port := range list {
		index[port] = i
	}
	position := func(port int) int { return index[port] }

	batch := list
	for attempt := 0; ; attempt++ {
		if err := send(batch, position); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(max(estimate.Timeout(), time.Second))
		for scan.answered() < len(list) && time.Now().Before(deadline) {
			if err := mux.failed.Load(); err != nil {
				return nil, *err
			}
			if err := sleep(ctx, 20*time.Millisecond); err != nil {
				return nil, err
			}
		}
		if scan.answered() >= len(list) || attempt >= s.profile.MaxRetries {
			break
		}
		batch = scan.unanswered(list)
	}
	if err := mux.failed.Load(); err != nil {
		return nil, *err
	}

	silent := "filtered"
	if t := s.config.ScanType; t == 'F' || t == 'N' || t == 'X' {
		silent = "open|filtered"
	}
	results := make([]model.Port, 0, len(list))
	scan.mu.Lock()
	defer scan.mu.Unlock()
	for _, port := range list {
		result, ok := scan.results[port]
		if !ok {
			result = model.Port{Port: port, Proto: "tcp", State: silent, Reason: "no-response", Service: ports.Service(port, "tcp")}
		}
		results = append(results, result)
	}
	return results, nil
}

// unanswered lists the ports with no reply yet.
func (r *rawScan) unanswered(list []int) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []int
	for _, port := range list {
		if _, ok := r.results[port]; !ok {
			out = append(out, port)
		}
	}
	return out
}
