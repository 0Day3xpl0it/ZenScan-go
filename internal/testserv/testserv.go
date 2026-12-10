// Package testserv runs fake services on 127.0.0.1 for tests. No test touches the network.
// It matches tests/conftest.py in the Python ZenScan.
package testserv

import (
	"bytes"
	"net"
	"strconv"
	"testing"
	"time"
)

type reply struct {
	prefix, body string
}

const page = "HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\nConnection: close\r\n\r\n" +
	"<html><title>Test Page</title></html>"

var services = map[string]struct {
	greeting string
	replies  []reply
}{
	"http":   {replies: []reply{{"GET", page}, {"HEAD", page}}},
	"ftp":    {greeting: "220 (vsFTPd 3.0.3)\r\n", replies: []reply{{"USER", "331 need password\r\n"}, {"PASS", "230 ok\r\n"}}},
	"redis":  {replies: []reply{{"INFO", "$24\r\nredis_version:7.0.0\r\n\r\n"}}},
	"smtp":   {greeting: "220 mail ESMTP Postfix\r\n", replies: []reply{{"EHLO", "250-mail\r\n250-PIPELINING\r\n250 8BITMIME\r\n"}}},
	"binary": {greeting: "\x00\x81\x1b\x01junk\r\n"},
}

// TCP starts the named fake service and returns its port. It stops when the test ends.
func TCP(t testing.TB, name string) int {
	t.Helper()
	service, ok := services[name]
	if !ok {
		t.Fatalf("unknown fake service %q", name)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn, service.greeting, service.replies)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func serve(conn net.Conn, greeting string, replies []reply) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if greeting != "" {
		conn.Write([]byte(greeting))
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		for _, r := range replies {
			if bytes.HasPrefix(buf[:n], []byte(r.prefix)) {
				conn.Write([]byte(r.body))
				if r.prefix == "GET" || r.prefix == "HEAD" {
					return
				}
				break
			}
		}
	}
}

// UDPEcho starts a UDP server that sends each datagram back and returns its port.
func UDPEcho(t testing.TB) int {
	t.Helper()
	conn := listenUDP(t)
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 0 {
				conn.WriteToUDP([]byte("x"), addr)
				continue
			}
			conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// ClosedTCP returns a port with nothing listening on it.
func ClosedTCP(t testing.TB) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// ClosedUDP returns a UDP port with nothing bound to it.
func ClosedUDP(t testing.TB) int {
	t.Helper()
	conn := listenUDP(t)
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func listenUDP(t testing.TB) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func itoa(n int) string { return strconv.Itoa(n) }
