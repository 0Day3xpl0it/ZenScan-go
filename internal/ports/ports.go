package ports

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

const maxPort = 65535

// Options selects the ports to scan, as -p, -F and --top-ports do.
type Options struct {
	Spec     string // -p value; empty when not given
	TopPorts *int   // --top-ports value; nil when not given
	Fast     bool   // -F
	TCP, UDP bool   // protocols that unprefixed ports apply to
}

// List holds the selected ports in ascending order.
type List struct {
	TCP, UDP []int
}

type set [maxPort + 1]bool

func (s *set) add(low, high int) {
	for p := low; p <= high; p++ {
		s[p] = true
	}
}

func (s *set) sorted() []int {
	out := []int{}
	for p, in := range s {
		if in {
			out = append(out, p)
		}
	}
	return out
}

// Parse reads nmap-style port specifications.
func Parse(o Options) (List, error) {
	if o.TopPorts != nil && *o.TopPorts < 1 {
		return List{}, fmt.Errorf("--top-ports needs a number of at least 1, got %d", *o.TopPorts)
	}
	var tcp, udp set
	switch {
	case o.Spec != "":
		if err := parseSpec(o, &tcp, &udp); err != nil {
			return List{}, err
		}
	default:
		n := 100
		if !o.Fast && o.TopPorts != nil {
			n = *o.TopPorts
		}
		if o.TCP {
			count := addTop(&tcp, topTCP, n)
			// More than the curated list holds: fill from port 1 upward
			if n > len(topTCP) {
				pad(&tcp, count, n)
			}
		}
		if o.UDP {
			count := addTop(&udp, topUDP, n)
			// Pad only for an explicit --top-ports; -F and the default stay curated
			if o.TopPorts != nil && !o.Fast && n > len(topUDP) {
				pad(&udp, count, n)
			}
		}
	}
	return List{TCP: tcp.sorted(), UDP: udp.sorted()}, nil
}

// addTop adds the first n curated ports and returns how many ports are now selected.
func addTop(s *set, table []entry, n int) int {
	for _, e := range table[:min(n, len(table))] {
		s[e.port] = true
	}
	return len(s.sorted())
}

func pad(s *set, count, n int) {
	for p := 1; p <= maxPort && count < n; p++ {
		if !s[p] {
			s[p] = true
			count++
		}
	}
}

func parseSpec(o Options, tcp, udp *set) error {
	if text.Strip(o.Spec) == "-" {
		if o.TCP {
			tcp.add(1, maxPort)
		}
		if o.UDP {
			udp.add(1, maxPort)
		}
		return nil
	}
	proto := ""
	for _, token := range strings.Split(o.Spec, ",") {
		token = text.Strip(token)
		if token == "" {
			continue
		}
		if len(token) >= 2 && strings.EqualFold(token[:2], "T:") {
			proto, token = "tcp", token[2:]
		} else if len(token) >= 2 && strings.EqualFold(token[:2], "U:") {
			proto, token = "udp", token[2:]
		}

		low, high, err := bounds(token)
		if err != nil {
			return err
		}
		if proto == "tcp" || (proto == "" && o.TCP) {
			tcp.add(low, high)
		}
		if proto == "udp" || (proto == "" && o.UDP) {
			udp.add(low, high)
		}
	}
	return nil
}

func bounds(token string) (int, int, error) {
	lowText, highText, isRange := strings.Cut(token, "-")
	if !isRange {
		p, err := Int(token)
		if err != nil {
			return 0, 0, err
		}
		if p < 1 || p > maxPort {
			return 0, 0, fmt.Errorf("Invalid port number: %d", p)
		}
		return p, p, nil
	}
	low, high := 1, maxPort
	var err error
	if lowText != "" {
		if low, err = Int(lowText); err != nil {
			return 0, 0, err
		}
	}
	if highText != "" {
		if high, err = Int(highText); err != nil {
			return 0, 0, err
		}
	}
	if low < 1 || low > high || high > maxPort {
		return 0, 0, fmt.Errorf("Invalid port range: %s", token)
	}
	return low, high, nil
}

// Int reads a number the way Python's int() does: surrounding space, a sign and single
// underscores between digits are allowed.
func Int(value string) (int, error) {
	digits := text.Strip(value)
	sign := ""
	if digits != "" && (digits[0] == '+' || digits[0] == '-') {
		sign, digits = digits[:1], digits[1:]
	}
	plain := strings.ReplaceAll(digits, "_", "")
	valid := plain != "" && strings.Trim(plain, "0123456789") == "" &&
		!strings.HasPrefix(digits, "_") && !strings.HasSuffix(digits, "_") && !strings.Contains(digits, "__")
	if valid {
		if n, err := strconv.Atoi(sign + plain); err == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("invalid literal for int() with base 10: '%s'", value)
}
