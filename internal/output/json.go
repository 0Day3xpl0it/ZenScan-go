package output

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// object keeps keys in the order they were added, as a Python dict does.
type object []member

type member struct {
	key   string
	value any
}

// JSON writes the report exactly as Python's json.dumps(indent=2) would: ASCII only,
// with every string cleaned of control characters.
func JSON(hosts []model.Host, elapsed float64, args string) string {
	list := []any{}
	for _, h := range hosts {
		guesses := []any{}
		for _, g := range h.OSGuesses {
			guesses = append(guesses, object{{"name", g.Name}, {"accuracy", g.Accuracy}, {"evidence", g.Evidence}})
		}
		ports := []any{}
		for _, p := range h.Ports {
			scripts := object{}
			for _, s := range p.Scripts {
				scripts = append(scripts, member{s.Name, s.Output})
			}
			ports = append(ports, object{
				{"port", p.Port}, {"protocol", p.Proto}, {"state", p.State}, {"reason", p.Reason},
				{"service", p.Service}, {"product", p.Product}, {"version", p.Version},
				{"extrainfo", p.ExtraInfo}, {"tls", p.TLS}, {"rtt_ms", p.RTTms}, {"scripts", scripts},
			})
		}
		list = append(list, object{
			{"target", h.Target}, {"ip", h.IP}, {"hostname", h.Hostname}, {"status", h.Status},
			{"status_reason", h.StatusReason}, {"latency_ms", h.LatencyMs},
			{"os_guesses", guesses}, {"ports", ports},
		})
	}
	var out strings.Builder
	write(&out, object{
		{"scanner", "zenscan"}, {"version", model.Version}, {"args", args},
		{"elapsed_seconds", round(elapsed, 3)}, {"hosts", list},
	}, "")
	return out.String()
}

// round matches Python's round(value, places).
func round(value float64, places int) float64 {
	out, _ := strconv.ParseFloat(strconv.FormatFloat(value, 'f', places, 64), 64)
	return out
}

func write(out *strings.Builder, value any, indent string) {
	inner := indent + "  "
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case *float64:
		if v == nil {
			out.WriteString("null")
			return
		}
		out.WriteString(pyFloat(*v))
	case float64:
		out.WriteString(pyFloat(v))
	case int:
		out.WriteString(strconv.Itoa(v))
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case string:
		writeString(out, text.Clean(v))
	case []any:
		if len(v) == 0 {
			out.WriteString("[]")
			return
		}
		out.WriteString("[\n")
		for i, item := range v {
			if i > 0 {
				out.WriteString(",\n")
			}
			out.WriteString(inner)
			write(out, item, inner)
		}
		out.WriteString("\n" + indent + "]")
	case object:
		if len(v) == 0 {
			out.WriteString("{}")
			return
		}
		out.WriteString("{\n")
		for i, m := range v {
			if i > 0 {
				out.WriteString(",\n")
			}
			out.WriteString(inner)
			writeString(out, text.Clean(m.key))
			out.WriteString(": ")
			write(out, m.value, inner)
		}
		out.WriteString("\n" + indent + "}")
	default:
		panic(fmt.Sprintf("output: cannot write %T as JSON", value))
	}
}

// pyFloat formats a number like Python's repr: plain from 1e-4 up to 1e16, else exponent.
func pyFloat(value float64) string {
	scientific := strconv.FormatFloat(value, 'e', -1, 64)
	_, exponentText, found := strings.Cut(scientific, "e")
	if !found {
		return scientific // infinity or NaN, which a scan never produces
	}
	exponent, _ := strconv.Atoi(exponentText)
	if value != 0 && (exponent < -4 || exponent >= 16) {
		return scientific
	}
	plain := strconv.FormatFloat(value, 'f', -1, 64)
	if !strings.Contains(plain, ".") {
		plain += ".0"
	}
	return plain
}

func writeString(out *strings.Builder, value string) {
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		default:
			switch {
			case r >= 0x20 && r < 0x7f:
				out.WriteRune(r)
			case r > 0xffff:
				high, low := utf16.EncodeRune(r)
				fmt.Fprintf(out, `\u%04x\u%04x`, high, low)
			default:
				fmt.Fprintf(out, `\u%04x`, r)
			}
		}
	}
	out.WriteByte('"')
}
