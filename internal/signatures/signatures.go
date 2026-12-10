package signatures

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Match is a service identified from a banner.
type Match struct {
	Service, Product, Version string
}

type signature struct {
	service string
	pattern *regexp.Regexp
	product string // may refer to groups as \1, \2
	version string
}

// ws is the whitespace set of \s in a Python bytes pattern (Go's \s lacks \v).
const ws = `[\t\n\v\f\r ]`

func sig(service, pattern, product, version string) signature {
	return signature{service, regexp.MustCompile(pattern), product, version}
}

var all = []signature{
	sig("ssh", `(?i)^SSH-([0-9.]+)-OpenSSH[_-]?([^\r\n ]+)`, "OpenSSH", `\2`),
	sig("ssh", `(?i)^SSH-([0-9.]+)-([^\r\n ]+)`, `\2`, `\1`),
	sig("ftp", `(?i)^220[- ].*?vsFTPd`+ws+`+([0-9.]+)`, "vsftpd", `\1`),
	sig("ftp", `(?i)^220[- ].*?ProFTPD`+ws+`+([0-9.]+)`, "ProFTPD", `\1`),
	sig("ftp", `(?i)^220[- ].*?Pure-FTPd`, "Pure-FTPd", ""),
	sig("ftp", `(?i)^220[- ].*FTP`, "FTP", ""),
	sig("smtp", `(?i)^220[- ].*?Postfix`, "Postfix smtpd", ""),
	sig("smtp", `(?i)^220[- ].*?Exim`+ws+`+([0-9.]+)`, "Exim smtpd", `\1`),
	sig("smtp", `(?i)^220[- ].*?(?:ESMTP|SMTP)`, "SMTP", ""),
	sig("pop3", `(?i)^\+OK`+ws+`+Dovecot`, "Dovecot pop3d", ""),
	sig("imap", `(?i)^\* OK.*?Dovecot`, "Dovecot imapd", ""),
	sig("http", `(?i)Server:`+ws+`*nginx/?([0-9.]+)?`, "nginx", `\1`),
	sig("http", `(?i)Server:`+ws+`*Apache/?([0-9.]+)?`, "Apache httpd", `\1`),
	sig("http", `(?i)Server:`+ws+`*Microsoft-IIS/([0-9.]+)`, "Microsoft IIS httpd", `\1`),
	sig("http", `(?i)Server:`+ws+`*cloudflare`, "Cloudflare", ""),
	sig("http", `(?i)Server:`+ws+`*([^\r\n]+)`, `\1`, ""),
	sig("http", `(?i)^HTTP/1\.[01]`+ws+`+[0-9]{3}`, "HTTP", ""),
	sig("redis", `(?i)^\+PONG`, "Redis key-value store", ""),
	sig("redis", `(?i)^-NOAUTH Authentication required`, "Redis key-value store", ""),
	sig("memcached", `(?i)^STAT pid [0-9]+`, "Memcached", ""),
	sig("mysql", `(?s)^.\x00\x00\x00\x0a([0-9.]+[^\x00]*)\x00`, "MySQL", `\1`),
	// Python's $ also matches just before a final newline
	sig("postgresql", `^[SN]\n?\z`, "PostgreSQL DB", ""),
	sig("vnc", `(?i)^RFB`+ws+`+([0-9]{3}\.[0-9]{3})`, "VNC", `protocol \1`),
}

// Find returns the first signature that matches the banner.
func Find(data []byte) (Match, bool) {
	// One rune per byte, so the patterns see bytes as Python's bytes patterns do
	runes := make([]rune, len(data))
	for i, b := range data {
		runes[i] = rune(b)
	}
	subject := string(runes)

	for _, s := range all {
		groups := s.pattern.FindStringSubmatch(subject)
		if groups == nil {
			continue
		}
		fill := func(template string) string {
			if template == "" {
				return ""
			}
			for i, group := range groups[1:] {
				raw := make([]byte, 0, len(group))
				for _, r := range group {
					raw = append(raw, byte(r))
				}
				template = strings.ReplaceAll(template, `\`+strconv.Itoa(i+1), text.Strip(text.Decode(raw)))
			}
			return text.Strip(template)
		}
		return Match{s.service, fill(s.product), fill(s.version)}, true
	}
	return Match{}, false
}
