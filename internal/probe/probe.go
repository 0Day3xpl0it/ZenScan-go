package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/signatures"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Info is what version detection learned about a port.
type Info struct {
	Service, Product, Version, ExtraInfo, Banner string
	TLS                                          bool
}

var (
	tlsPorts  = []int{443, 465, 636, 853, 993, 995, 2376, 5061, 6443, 8443, 9443}
	httpPorts = []int{80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090, 9200}
)

func httpGet(host, agent string) []byte {
	return []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n", host, agent))
}

func (i *Info) apply(banner []byte) bool {
	match, ok := signatures.Find(banner)
	if ok {
		i.Service, i.Product, i.Version = match.Service, match.Product, match.Version
	}
	return ok
}

// Service detects the service and version on an open TCP port.
func Service(ctx context.Context, ip string, port int, hostname string, timeout time.Duration, service string) Info {
	info := Info{Service: service}
	host := hostname
	if host == "" {
		host = ip
	}

	// TLS first on the ports where it is usual
	if slices.Contains(tlsPorts, port) {
		if secure, ok := inspectTLS(ctx, ip, port, hostname, host, timeout, info); ok {
			switch {
			case secure.Service == "unknown" && slices.Contains([]int{443, 8443, 9443}, port):
				secure.Service = "https"
			case secure.Service == "unknown":
				secure.Service = "ssl"
			case secure.Service == "http":
				secure.Service = "https"
			}
			return secure
		}
	}

	conn, err := Dial(ctx, ip, port, timeout)
	if err != nil {
		return info
	}
	defer conn.Close()

	// Many services speak first
	banner, err := Read(conn, 2048, min(600*time.Millisecond, timeout))
	if err != nil && !IsTimeout(err) {
		return info
	}
	if len(banner) > 0 {
		info.Banner = text.Strip(text.Decode(banner))
		if info.apply(banner) {
			return info
		}
	}

	var request []byte
	switch {
	case slices.Contains(httpPorts, port):
		request = httpGet(host, "User-Agent: ZenScan/"+model.Version+"\r\n")
	case port == 6379:
		request = []byte("PING\r\n")
	case port == 11211:
		request = []byte("stats\r\n")
	case port == 5432:
		// PostgreSQL SSLRequest packet
		request = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
	default:
		// A plain HTTP request finds most web servers on unusual ports
		request = httpGet(host, "")
	}
	if Write(conn, request, timeout) != nil {
		return info
	}
	response, _ := Read(conn, 4096, min(time.Second, timeout))
	if len(response) > 0 {
		if info.Banner == "" {
			info.Banner = text.Strip(text.Decode(response[:min(len(response), 512)]))
		}
		info.apply(response)
	}
	return info
}

func inspectTLS(ctx context.Context, ip string, port int, hostname, host string, timeout time.Duration, info Info) (Info, bool) {
	conn, err := DialTLS(ctx, ip, port, hostname, timeout)
	if err != nil {
		return info, false
	}
	defer conn.Close()
	if Write(conn, httpGet(host, ""), timeout) != nil {
		return info, false
	}
	response, err := Read(conn, 4096, min(time.Second, timeout))
	if err != nil && !IsTimeout(err) {
		return info, false
	}
	info.TLS = true
	info.ExtraInfo = versionName(conn.ConnectionState().Version)
	if len(response) > 0 {
		info.apply(response)
	}
	return info, true
}

// versionName writes a TLS version the way OpenSSL, and so the Python version, does.
func versionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1"
	}
	return "TLS"
}

// UDPPayload is the request that makes the service on a UDP port answer.
func UDPPayload(port int) []byte {
	switch port {
	case 53: // DNS query for version.bind, CHAOS TXT
		return []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03")
	case 123: // NTP version 3 client request
		return append([]byte{0x1b}, make([]byte, 47)...)
	case 161: // SNMPv1 GetRequest for sysDescr.0, community "public"
		return []byte("\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01" +
			"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00")
	case 1900:
		return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
			"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	}
	return []byte{0}
}
