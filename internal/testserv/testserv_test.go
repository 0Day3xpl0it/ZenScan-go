package testserv

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dial(t *testing.T, network string, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func TestHTTP(t *testing.T) {
	conn := dial(t, "tcp4", TCP(t, "http"))
	io.WriteString(conn, "GET / HTTP/1.1\r\n\r\n")
	body, err := io.ReadAll(conn)
	if err != nil || !strings.Contains(string(body), "<title>Test Page</title>") {
		t.Fatalf("got %q, %v", body, err)
	}
}

func TestGreeting(t *testing.T) {
	conn := dial(t, "tcp4", TCP(t, "ftp"))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "220 ") {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
}

func TestUDPEcho(t *testing.T) {
	conn := dial(t, "udp4", UDPEcho(t))
	io.WriteString(conn, "ping")
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
}
