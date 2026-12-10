package scan

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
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

// scanRaw runs the SYN, FIN, NULL, Xmas, ACK and Window scans (IPv4, privileged).
func (s *Scanner) scanRaw(ctx context.Context, ip string, list []int, estimate *timing.RTT) ([]model.Port, error) {
	target, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	source, err := sourceAddress(target)
	if err != nil {
		return nil, err
	}
	conn, err := s.openRaw()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	scan := &rawScan{scanType: s.config.ScanType, target: target, sent: map[uint16]sentProbe{}, results: map[int]model.Port{}}
	wanted := map[int]bool{}
	for _, port := range list {
		wanted[port] = true
	}

	// Replies are read while probes are still going out, or the buffer overflows
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 4096)
		for scan.answered() < len(wanted) {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			n, from, err := conn.Receive(buffer, time.Now().Add(50*time.Millisecond))
			if err != nil {
				if probe.IsTimeout(err) {
					continue
				}
				done <- err
				return
			}
			scan.handle(buffer[:n], from)
		}
		done <- nil
	}()
	var readError error
	finished := false
	finish := func() {
		if !finished {
			finished = true
			close(stop)
			readError = <-done
		}
	}
	defer finish()

	base := s.config.SourcePort
	if base == 0 {
		base = 40000 + rand.IntN(20001)
	}
	for index, port := range list {
		ourPort := s.config.SourcePort
		if ourPort == 0 {
			ourPort = base + index%5000
		}
		segment, err := packet.TCPSegment(source, target, uint16(ourPort), uint16(port), rawFlags[s.config.ScanType], 1+rand.Uint32N(0xffffffff))
		if err != nil {
			return nil, err
		}
		release, err := s.slot(ctx, ip)
		if err != nil {
			return nil, err
		}
		scan.mu.Lock()
		scan.sent[uint16(port)] = sentProbe{uint16(ourPort), time.Now()}
		scan.mu.Unlock()
		err = retryLocal(ctx, func() error { return conn.Send(segment, target) })
		release()
		if err != nil {
			return nil, err
		}
	}

	deadline := time.Now().Add(max(estimate.Timeout(), time.Second))
	for scan.answered() < len(wanted) && time.Now().Before(deadline) {
		if err := sleep(ctx, 20*time.Millisecond); err != nil {
			return nil, err
		}
	}
	finish()
	if readError != nil {
		return nil, readError
	}

	silent := "filtered"
	if t := s.config.ScanType; t == 'F' || t == 'N' || t == 'X' {
		silent = "open|filtered"
	}
	results := make([]model.Port, 0, len(wanted))
	for _, port := range list {
		result, ok := scan.results[port]
		if !ok {
			result = model.Port{Port: port, Proto: "tcp", State: silent, Reason: "no-response", Service: ports.Service(port, "tcp")}
		}
		results = append(results, result)
	}
	return results, nil
}
