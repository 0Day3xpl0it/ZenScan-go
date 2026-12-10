package output

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Options changes what the normal report shows.
type Options struct {
	ShowReason bool // --reason
	OpenOnly   bool // --open
	PingOnly   bool // -sn
	Started    time.Time
}

func shown(state string) bool {
	return state == "open" || state == "open|filtered" || state == "unfiltered"
}

// Normal writes the human-readable report.
func Normal(hosts []model.Host, elapsed float64, o Options) string {
	started := o.Started
	if started.IsZero() {
		started = time.Now()
		if len(hosts) > 0 {
			started = slices.MinFunc(hosts, func(a, b model.Host) int { return a.Start.Compare(b.Start) }).Start
		}
	}
	lines := []string{fmt.Sprintf("Starting ZenScan %s at %s", model.Version, started.UTC().Format("2006-01-02 15:04 UTC"))}
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }

	up := 0
	for _, h := range hosts {
		var open []model.Port
		for _, p := range h.Ports {
			if shown(p.State) {
				open = append(open, p)
			}
		}
		if h.Status == "error" {
			add("\nZenScan scan report for %s", h.IP)
			add("Could not scan host (%s).", text.OneLine(h.StatusReason))
			continue
		}
		if o.OpenOnly && !o.PingOnly && len(open) == 0 {
			if h.Status != "down" {
				up++
			}
			continue
		}
		label := h.IP
		if h.Hostname != "" && h.Hostname != h.IP {
			label = fmt.Sprintf("%s (%s)", text.OneLine(h.Hostname), h.IP)
		}
		add("\nZenScan scan report for %s", label)
		if h.Status == "down" {
			add("Host is down (%s).", h.StatusReason)
			continue
		}
		up++
		latency := ""
		if h.LatencyMs != nil {
			latency = fmt.Sprintf(" (%.5fs latency)", *h.LatencyMs/1000)
		}
		add("Host is up%s.", latency)
		if o.PingOnly {
			continue
		}

		if hidden := len(h.Ports) - len(open); hidden > 0 {
			add("Not shown: %d closed/filtered ports", hidden)
		}
		if len(open) > 0 {
			header := fmt.Sprintf("%-11s%-15s%-18s", "PORT", "STATE", "SERVICE")
			if o.ShowReason {
				header += fmt.Sprintf("%-16s", "REASON")
			}
			lines = append(lines, rstrip(header+"VERSION"))
			for _, p := range open {
				service := p.Service
				if p.TLS && !strings.HasPrefix(service, "ssl") && service != "https" {
					service = "ssl/" + service
				}
				row := fmt.Sprintf("%-11s%-15s%-18s", fmt.Sprintf("%d/%s", p.Port, p.Proto), p.State, text.OneLine(service))
				if o.ShowReason {
					row += fmt.Sprintf("%-16s", p.Reason)
				}
				lines = append(lines, rstrip(row+text.OneLine(p.VersionString())))

				for _, s := range p.Scripts {
					output := splitLines(s.Output)
					if len(output) == 0 {
						output = []string{""}
					}
					add("| %s: %s", s.Name, output[0])
					for _, extra := range output[1:] {
						add("|   %s", extra)
					}
				}
			}
		}
		if len(h.OSGuesses) > 0 {
			add("OS guesses:")
			for _, g := range h.OSGuesses {
				add("  %s (%d%% - %s)", g.Name, g.Accuracy, g.Evidence)
			}
		}
	}
	add("\nZenScan done: %d IP address(es) (%d host(s) up) scanned in %.2f seconds", len(hosts), up, elapsed)
	return text.Clean(strings.Join(lines, "\n"))
}

func rstrip(value string) string {
	return strings.TrimRightFunc(value, text.IsSpace)
}

// splitLines breaks text where Python's str.splitlines does.
func splitLines(value string) []string {
	var out []string
	start := 0
	skipLF := false
	for i, r := range value {
		if skipLF {
			skipLF = false
			if r == '\n' {
				start = i + 1
				continue
			}
		}
		switch r {
		case '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, value[start:i])
			start = i + len(string(r))
			skipLF = r == '\r'
		}
	}
	if start < len(value) {
		out = append(out, value[start:])
	}
	return out
}
