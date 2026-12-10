package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

// Address joins an IP and a port, bracketing IPv6.
func Address(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// Dial opens a TCP connection within the timeout.
func Dial(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", Address(ip, port))
}

// DialTLS opens a TLS connection. Certificates are not verified: a scanner inspects
// whatever a service presents, and sends nothing secret.
func DialTLS(ctx context.Context, ip string, port int, hostname string, timeout time.Duration) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &tls.Dialer{Config: &tls.Config{ServerName: hostname, InsecureSkipVerify: true}}
	conn, err := dialer.DialContext(ctx, "tcp", Address(ip, port))
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

// Read returns whatever arrives first, up to size bytes. A closed connection gives no
// data and no error.
func Read(conn net.Conn, size int, timeout time.Duration) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buffer := make([]byte, size)
	n, err := conn.Read(buffer)
	if n > 0 || errors.Is(err, io.EOF) {
		return buffer[:n], nil
	}
	return nil, err
}

// ReadUntil reads a reply that may arrive in pieces: until done reports that enough is
// there, the peer closes, size bytes have come or the timeout ends. Only a reply of which
// nothing arrived is an error.
func ReadUntil(conn net.Conn, size int, timeout time.Duration, done func([]byte) bool) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buffer := make([]byte, size)
	total := 0
	for total < size {
		n, err := conn.Read(buffer[total:])
		total += n
		if n > 0 && done(buffer[:total]) {
			break
		}
		if err != nil {
			if total == 0 && !errors.Is(err, io.EOF) {
				return nil, err
			}
			break
		}
	}
	return buffer[:total], nil
}

// Write sends data within the timeout.
func Write(conn net.Conn, data []byte, timeout time.Duration) error {
	conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(data)
	return err
}

// IsTimeout reports whether an error means nothing happened in time.
func IsTimeout(err error) bool {
	var netError net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netError) && netError.Timeout())
}
