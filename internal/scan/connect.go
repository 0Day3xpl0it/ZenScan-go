package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/probe"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

// round2 matches Python's round(value, 2).
func round2(value float64) float64 {
	out, _ := strconv.ParseFloat(strconv.FormatFloat(value, 'f', 2, 64), 64)
	return out
}

func timed(result model.Port, start time.Time) model.Port {
	rtt := round2(*milliseconds(start))
	result.RTTms = &rtt
	return result
}

// toItself reports a socket whose two ends are the same. Scanning this computer, the system
// can pick the scanned port as the source port: a TCP socket then connects to itself and a
// UDP socket receives its own probe, though nothing listens there.
func toItself(conn net.Conn) bool {
	switch local := conn.LocalAddr().(type) {
	case *net.TCPAddr:
		return local.String() == conn.RemoteAddr().String()
	case *net.UDPAddr:
		return local.String() == conn.RemoteAddr().String()
	}
	return false
}

// datagrams holds the buffers replies are read into: a datagram can be 64 KiB, and every
// probe in flight needs one.
var datagrams = sync.Pool{New: func() any { b := make([]byte, 65536); return &b }}

// scanTCP is the connect scan of one port.
func (s *Scanner) scanTCP(ctx context.Context, ip string, port int, estimate *timing.RTT) (model.Port, error) {
	result := model.Port{Port: port, Proto: "tcp", Service: ports.Service(port, "tcp"), State: "filtered", Reason: "no-response"}
	address := net.JoinHostPort(ip, strconv.Itoa(port))

	for range s.profile.MaxRetries + 1 {
		release, err := s.slot(ctx, ip)
		if err != nil {
			return result, err
		}
		start := time.Now()
		var conn net.Conn
		err = retryLocal(ctx, func() (err error) {
			conn, err = s.dial(ctx, "tcp", address, estimate.Timeout())
			if err == nil && toItself(conn) { // the net package retries this, but only twice
				conn.Close()
				return syscall.ECONNREFUSED
			}
			return err
		})
		elapsed := time.Since(start)
		release()

		switch {
		case err == nil:
			conn.Close()
			estimate.Update(elapsed)
			result.State, result.Reason = "open", "syn-ack"
			return timed(result, start), nil
		case isRefused(err):
			if !refusalIsDelayed { // otherwise the time is the system retrying, not the network
				estimate.Update(elapsed)
			}
			result.State, result.Reason = "closed", "conn-refused"
			return timed(result, start), nil
		case isLocal(err) || ctx.Err() != nil:
			return result, err
		case !probe.IsTimeout(err):
			var number syscall.Errno
			errors.As(err, &number)
			result.Reason = fmt.Sprintf("host-unreach(%d)", pythonErrno(number))
			return result, nil
		}
	}
	return result, nil
}

// scanUDP sends one datagram. A connected socket is told about ICMP port-unreachable
// and only accepts replies from the scanned peer.
func (s *Scanner) scanUDP(ctx context.Context, ip string, port int, estimate *timing.RTT) (model.Port, error) {
	result := model.Port{Port: port, Proto: "udp", Service: ports.Service(port, "udp")}
	release, err := s.slot(ctx, ip)
	if err != nil {
		return result, err
	}
	defer release()

	var data []byte
	var start time.Time
	err = retryLocal(ctx, func() error {
		start = time.Now()
		conn, err := s.dial(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)), estimate.Timeout())
		if err != nil {
			return err
		}
		defer conn.Close()
		if toItself(conn) {
			return syscall.ECONNREFUSED
		}
		reportUnreachable(conn)
		conn.SetDeadline(time.Now().Add(estimate.Timeout()))
		if _, err := conn.Write(probe.UDPPayload(port)); err != nil {
			return err
		}
		buffer := datagrams.Get().(*[]byte)
		defer datagrams.Put(buffer)
		n, err := conn.Read(*buffer)
		data = append(data[:0], (*buffer)[:min(n, 256)]...) // only the start is reported
		return err
	})

	switch {
	case err == nil || isAny(err, wsaMessageSize):
		result.State, result.Reason = "open", "udp-response"
		result.Banner = text.Strip(text.Decode(data[:min(len(data), 256)]))
		return timed(result, start), nil
	case isUnreachablePort(err):
		result.State, result.Reason = "closed", "port-unreach"
		return timed(result, start), nil
	case probe.IsTimeout(err):
		result.State, result.Reason = "open|filtered", "no-response"
	case isLocal(err) || ctx.Err() != nil:
		return result, err
	default:
		result.State, result.Reason = "filtered", "icmp-unreach"
	}
	return result, nil
}
