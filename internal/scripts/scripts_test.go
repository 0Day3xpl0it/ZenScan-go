package scripts

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/probe"
	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
)

func target(port int, service string) Target {
	return Target{IP: "127.0.0.1", Timeout: 5 * time.Second, Port: model.Port{Port: port, Proto: "tcp", Service: service}}
}

func TestScripts(t *testing.T) {
	for _, c := range []struct{ server, script, want string }{
		{"http", "http-title", "Title: Test Page"},
		{"http", "http-headers", "Server: nginx/1.2.3\nConnection: close"},
		{"ftp", "ftp-anon", "Anonymous FTP login allowed (FTP code 230)"},
		{"redis", "redis-info", "Redis version: 7.0.0"},
		{"smtp", "smtp-commands", "PIPELINING, 8BITMIME"},
	} {
		got := Run(context.Background(), c.script, target(testserv.TCP(t, c.server), c.server))
		if got != c.want {
			t.Errorf("%s = %q, want %q", c.script, got, c.want)
		}
	}
}

func TestScriptsSkipOtherServices(t *testing.T) {
	for _, name := range Names() {
		if got := Run(context.Background(), name, target(testserv.ClosedTCP(t), "unknown")); got != "" {
			t.Errorf("%s = %q", name, got)
		}
	}
}

func TestBannerIsClean(t *testing.T) {
	subject := target(1, "x")
	subject.Port.Banner = "a\x00\x01junk " + strings.Repeat("é", 200) + "\nsecond"
	got := Run(context.Background(), "banner", subject)
	if !strings.HasPrefix(got, "ajunk ") || len([]rune(got)) != 140 {
		t.Errorf("got %q", got)
	}
}

func TestCertificateAndTLSDetection(t *testing.T) {
	port := testserv.TLS(t)
	subject := target(port, "unknown")
	subject.Port.TLS = true
	got := Run(context.Background(), "ssl-cert", subject)
	want := "subject: countryName=US, organizationName=ZenScan Test, commonName=test.invalid\n" +
		"issuer: countryName=US, organizationName=ZenScan Test, commonName=test.invalid\n" +
		"expires: Jun  1 12:30:05 2036 GMT\nsha256: "
	if !strings.HasPrefix(got, want) {
		t.Errorf("got %q", got)
	}
	if got := Run(context.Background(), "http-title", Target{IP: "127.0.0.1", Timeout: 5 * time.Second,
		Port: model.Port{Port: port, Service: "https", TLS: true}}); got != "Title: Test Page" {
		t.Errorf("title over TLS = %q", got)
	}
}

func TestVersionDetection(t *testing.T) {
	got := probe.Service(context.Background(), "127.0.0.1", testserv.TCP(t, "http"), "", 5*time.Second, "unknown")
	if got.Service != "http" || got.Product != "nginx" || got.Version != "1.2.3" || got.TLS {
		t.Errorf("got %+v", got)
	}
}

func TestResolve(t *testing.T) {
	got, err := Resolve("banner, default,banner", false)
	want := []string{"banner", "http-title", "ftp-anon", "redis-info", "ssl-cert", "smtp-commands"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v %v", got, err)
	}
	if got, err := Resolve("", true); err != nil || len(got) != 6 {
		t.Errorf("-sC gave %v %v", got, err)
	}
	if _, err := Resolve("nope", false); err == nil || !strings.Contains(err.Error(), "Unknown script 'nope'") {
		t.Errorf("got %v", err)
	}
}

func TestHTTPReplyArrivingInPieces(t *testing.T) {
	for _, c := range []struct{ script, want string }{
		{"http-title", "Title: Split Page"},
		{"http-headers", "Server: slow/1.0"},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.Read(make([]byte, 4096))
			for _, piece := range []string{"HTTP/1.1 200 OK\r\n", "Server: slow/1.0\r\n\r\n", "<title>Split ", "Page</title>"} {
				if _, err := conn.Write([]byte(piece)); err != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		port := listener.Addr().(*net.TCPAddr).Port
		if got := Run(context.Background(), c.script, target(port, "http")); got != c.want {
			t.Errorf("%s = %q, want %q", c.script, got, c.want)
		}
	}
}
