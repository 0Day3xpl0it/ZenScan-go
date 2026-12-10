package scripts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/probe"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Target is the open port a script looks at.
type Target struct {
	IP       string
	Hostname string
	Port     model.Port
	Timeout  time.Duration
}

type script struct {
	name      string
	isDefault bool
	run       func(ctx context.Context, t Target) string // "" when there is nothing to report
}

var builtin = []script{
	{"http-title", true, httpTitle},
	{"http-headers", false, httpHeaders},
	{"banner", true, banner},
	{"ftp-anon", true, ftpAnon},
	{"redis-info", true, redisInfo},
	{"ssl-cert", true, sslCert},
	{"smtp-commands", true, smtpCommands},
}

// Names lists every script.
func Names() []string {
	var names []string
	for _, s := range builtin {
		names = append(names, s.name)
	}
	return names
}

func defaults() []string {
	var names []string
	for _, s := range builtin {
		if s.isDefault {
			names = append(names, s.name)
		}
	}
	return names
}

// Resolve turns the --script value (and -sC) into the scripts to run.
func Resolve(list string, useDefaults bool) ([]string, error) {
	if list == "" {
		if useDefaults {
			return defaults(), nil
		}
		return nil, nil
	}
	var selected []string
	add := func(names ...string) {
		for _, name := range names {
			if !slices.Contains(selected, name) {
				selected = append(selected, name)
			}
		}
	}
	for _, token := range strings.Split(list, ",") {
		token = text.Strip(token)
		switch {
		case token == "default":
			add(defaults()...)
		case token == "all":
			add(Names()...)
		case slices.Contains(Names(), token):
			add(token)
		default:
			return nil, fmt.Errorf("Unknown script '%s'. Available: %s", token, strings.Join(Names(), ", "))
		}
	}
	return selected, nil
}

// Run executes one script and returns its output, or "" if it has none.
func Run(ctx context.Context, name string, t Target) string {
	for _, s := range builtin {
		if s.name == name {
			return s.run(ctx, t)
		}
	}
	return ""
}

var webServices = []string{"http", "https", "http-proxy", "http-alt"}

func (t Target) host() string {
	if t.Hostname != "" {
		return t.Hostname
	}
	return t.IP
}

func (t Target) connect(ctx context.Context) (net.Conn, error) {
	return probe.Dial(ctx, t.IP, t.Port.Port, t.Timeout)
}

// web sends one HTTP request, over TLS where the port calls for it, and reads the reply
// until end appears in it, in any letter case.
func web(ctx context.Context, t Target, method string, size int, end string) ([]byte, bool) {
	var conn net.Conn
	var err error
	if t.Port.TLS || slices.Contains([]int{443, 8443, 9443}, t.Port.Port) {
		conn, err = probe.DialTLS(ctx, t.IP, t.Port.Port, t.Hostname, t.Timeout)
	} else {
		conn, err = t.connect(ctx)
	}
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	request := fmt.Sprintf("%s / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, t.host())
	if probe.Write(conn, []byte(request), t.Timeout) != nil {
		return nil, false
	}
	response, err := probe.ReadUntil(conn, size, t.Timeout, func(data []byte) bool {
		return bytes.Contains(bytes.ToLower(data), []byte(end))
	})
	return response, err == nil
}

// The title patterns work on one rune per byte, like Python's bytes patterns
var (
	titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	spaces       = regexp.MustCompile(`[\t\n\v\f\r ]+`)
)

func httpTitle(ctx context.Context, t Target) string {
	if !slices.Contains(webServices, t.Port.Service) && !slices.Contains([]int{80, 443, 8000, 8080, 8443}, t.Port.Port) {
		return ""
	}
	response, ok := web(ctx, t, "GET", 16384, "</title>")
	if !ok {
		return ""
	}
	runes := make([]rune, len(response))
	for i, b := range response {
		runes[i] = rune(b)
	}
	found := titlePattern.FindStringSubmatch(string(runes))
	if found == nil {
		return ""
	}
	var raw []byte
	for _, r := range spaces.ReplaceAllString(found[1], " ") {
		raw = append(raw, byte(r))
	}
	title := text.Strip(text.Decode(raw))
	if title == "" {
		return "Site doesn't have a title."
	}
	return "Title: " + title
}

func httpHeaders(ctx context.Context, t Target) string {
	if !slices.Contains(webServices, t.Port.Service) {
		return ""
	}
	response, ok := web(ctx, t, "HEAD", 4096, "\r\n\r\n")
	if !ok {
		return ""
	}
	block, _, _ := bytes.Cut(response, []byte("\r\n\r\n"))
	all := text.SplitLines(text.Decode(block))
	var lines []string
	for i := 1; i < len(all) && i < 8; i++ {
		if line := text.Strip(all[i]); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func banner(_ context.Context, t Target) string {
	lines := text.SplitLines(t.Port.Banner)
	if len(lines) == 0 {
		return ""
	}
	first := []rune(text.Clean(lines[0]))
	return string(first[:min(len(first), 140)])
}

func ftpAnon(ctx context.Context, t Target) string {
	if t.Port.Service != "ftp" && t.Port.Port != 21 {
		return ""
	}
	conn, err := t.connect(ctx)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if _, err := probe.Read(conn, 1024, t.Timeout); err != nil {
		return ""
	}
	command := func(line string) []byte {
		if probe.Write(conn, []byte(line+"\r\n"), t.Timeout) != nil {
			return nil
		}
		reply, _ := probe.Read(conn, 1024, t.Timeout)
		return reply
	}
	const allowed = "Anonymous FTP login allowed (FTP code 230)"
	reply := command("USER anonymous")
	if bytes.HasPrefix(reply, []byte("230")) {
		return allowed
	}
	if bytes.HasPrefix(reply, []byte("331")) && bytes.HasPrefix(command("PASS anonymous@example.com"), []byte("230")) {
		return allowed
	}
	return ""
}

var redisVersion = regexp.MustCompile(`redis_version:([^\r\n]+)`)

func redisInfo(ctx context.Context, t Target) string {
	if t.Port.Service != "redis" && t.Port.Port != 6379 {
		return ""
	}
	conn, err := t.connect(ctx)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if probe.Write(conn, []byte("INFO server\r\n"), t.Timeout) != nil {
		return ""
	}
	raw, err := probe.Read(conn, 2048, t.Timeout)
	if err != nil {
		return ""
	}
	reply := text.Decode(raw)
	if found := redisVersion.FindStringSubmatch(reply); found != nil {
		return "Redis version: " + found[1]
	}
	if strings.Contains(reply, "NOAUTH") {
		return "Authentication required"
	}
	return ""
}

// attributeNames are OpenSSL's names for certificate fields, which the Python version prints.
var attributeNames = map[string]string{
	"2.5.4.3": "commonName", "2.5.4.4": "surname", "2.5.4.5": "serialNumber", "2.5.4.6": "countryName",
	"2.5.4.7": "localityName", "2.5.4.8": "stateOrProvinceName", "2.5.4.9": "streetAddress",
	"2.5.4.10": "organizationName", "2.5.4.11": "organizationalUnitName", "2.5.4.12": "title",
	"2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.42": "givenName",
	"2.5.4.97": "organizationIdentifier", "1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.25": "domainComponent",
	"1.3.6.1.4.1.311.60.2.1.1":   "jurisdictionLocalityName",
	"1.3.6.1.4.1.311.60.2.1.2":   "jurisdictionStateOrProvinceName",
	"1.3.6.1.4.1.311.60.2.1.3":   "jurisdictionCountryName",
}

func describeName(name pkix.Name) string {
	var parts []string
	for _, attribute := range name.Names {
		label, ok := attributeNames[attribute.Type.String()]
		if !ok {
			label = attribute.Type.String()
		}
		parts = append(parts, fmt.Sprintf("%s=%v", label, attribute.Value))
	}
	return strings.Join(parts, ", ")
}

func describeCertificate(der []byte) string {
	var out []string
	if cert, err := x509.ParseCertificate(der); err == nil {
		out = append(out,
			"subject: "+describeName(cert.Subject),
			"issuer: "+describeName(cert.Issuer),
			"expires: "+cert.NotAfter.UTC().Format("Jan _2 15:04:05 2006 GMT"))
	}
	out = append(out, fmt.Sprintf("sha256: %x", sha256.Sum256(der)))
	return strings.Join(out, "\n")
}

func sslCert(ctx context.Context, t Target) string {
	if !t.Port.TLS && !slices.Contains([]int{443, 465, 993, 995, 8443, 9443}, t.Port.Port) {
		return ""
	}
	conn, err := probe.DialTLS(ctx, t.IP, t.Port.Port, t.Hostname, t.Timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	certificates := conn.ConnectionState().PeerCertificates
	if len(certificates) == 0 {
		return ""
	}
	return describeCertificate(certificates[0].Raw)
}

func smtpCommands(ctx context.Context, t Target) string {
	if t.Port.Service != "smtp" && t.Port.Service != "submission" && t.Port.Port != 25 && t.Port.Port != 587 {
		return ""
	}
	conn, err := t.connect(ctx)
	if err != nil {
		return ""
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 65536)
	// readLine returns one line; at the end of the connection, whatever was left
	readLine := func() ([]byte, bool) {
		conn.SetReadDeadline(time.Now().Add(t.Timeout))
		line, err := reader.ReadSlice('\n')
		return line, err == nil || errors.Is(err, io.EOF)
	}
	if _, ok := readLine(); !ok {
		return ""
	}
	if probe.Write(conn, []byte("EHLO zenscan.local\r\n"), t.Timeout) != nil {
		return ""
	}
	var commands []string
	for range 50 {
		line, ok := readLine()
		if !ok {
			return ""
		}
		if !bytes.HasPrefix(line, []byte("250")) {
			break
		}
		commands = append(commands, text.Clean(text.Strip(text.Decode(line[min(4, len(line)):]))))
		if len(line) > 3 && line[3] == ' ' {
			break
		}
	}
	if len(commands) < 2 {
		return ""
	}
	return strings.Join(commands[1:], ", ")
}
