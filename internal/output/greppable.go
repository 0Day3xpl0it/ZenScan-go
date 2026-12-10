package output

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Greppable writes one line per host, plus one for its open ports.
func Greppable(hosts []model.Host) string {
	lines := []string{fmt.Sprintf("# ZenScan %s greppable output", model.Version)}
	for _, h := range hosts {
		name := ""
		if h.Hostname != "" {
			name = " (" + text.OneLine(h.Hostname) + ")"
		}
		lines = append(lines, fmt.Sprintf("Host: %s%s\tStatus: %s", h.IP, name, capitalize(h.Status)))
		var open []string
		for _, p := range h.Ports {
			if p.State == "open" || p.State == "open|filtered" {
				open = append(open, fmt.Sprintf("%d/%s/%s//%s//%s/",
					p.Port, p.State, p.Proto, text.OneLine(p.Service), text.OneLine(p.VersionString())))
			}
		}
		if len(open) > 0 {
			lines = append(lines, fmt.Sprintf("Host: %s%s\tPorts: %s", h.IP, name, strings.Join(open, ", ")))
		}
	}
	return text.Clean(strings.Join(lines, "\n"))
}

// capitalize upper-cases the first letter and lower-cases the rest, like Python's.
func capitalize(value string) string {
	runes := []rune(strings.ToLower(value))
	if len(runes) > 0 {
		runes[0] = unicode.ToUpper(runes[0])
	}
	return string(runes)
}

// WriteFile saves a report with the platform's line endings, as Python's text mode does.
func WriteFile(path, report string) error {
	return os.WriteFile(path, []byte(native(report, runtime.GOOS)), 0o666)
}

func native(report, goos string) string {
	if goos == "windows" {
		return strings.ReplaceAll(report, "\n", "\r\n")
	}
	return report
}
