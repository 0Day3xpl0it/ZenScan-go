package testserv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// Certificate makes a throwaway self-signed certificate; no key is stored anywhere.
func Certificate(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := pkix.Name{Country: []string{"US"}, Organization: []string{"ZenScan Test"}, CommonName: "test.invalid"}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: name,
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2036, 6, 1, 12, 30, 5, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TLS starts the fake web server behind TLS. It listens on the first free port of the
// preferred ones, else on any port, and returns it.
func TLS(t testing.TB, preferred ...int) int {
	t.Helper()
	config := &tls.Config{Certificates: []tls.Certificate{Certificate(t)}}
	var listener net.Listener
	for _, port := range append(preferred, 0) {
		l, err := tls.Listen("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), config)
		if err == nil {
			listener = l
			break
		}
	}
	if listener == nil {
		t.Fatal("cannot listen for TLS")
	}
	t.Cleanup(func() { listener.Close() })
	service := services["http"]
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
