package cli

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Args is the parsed command line. The JSON names are those of the Python version's
// argparse namespace, which the parity test compares against.
type Args struct {
	Targets       []string `json:"targets"`
	InputList     *string  `json:"input_list"`
	Exclude       *string  `json:"exclude"`
	Pn            bool     `json:"Pn"`
	PS            *string  `json:"PS"`
	NoDNS         bool     `json:"no_dns"`
	Sn            bool     `json:"sn"`
	ST            bool     `json:"sT"`
	SS            bool     `json:"sS"`
	SU            bool     `json:"sU"`
	SF            bool     `json:"sF"`
	SN            bool     `json:"sN"`
	SX            bool     `json:"sX"`
	SA            bool     `json:"sA"`
	SW            bool     `json:"sW"`
	Ports         *string  `json:"ports"`
	Fast          bool     `json:"fast"`
	TopPorts      *int     `json:"top_ports"`
	Sequential    bool     `json:"sequential"`
	VersionDetect bool     `json:"version_detect"`
	SC            bool     `json:"sC"`
	Script        *string  `json:"script"`
	OSDetect      bool     `json:"os_detect"`
	Aggressive    bool     `json:"A"`
	Timing        int      `json:"T"`
	MaxRate       *float64 `json:"max_rate"`
	MaxRetries    *int     `json:"max_retries"`
	ScanDelay     *float64 `json:"scan_delay"`
	RandomHosts   bool     `json:"randomize_hosts"`
	SourcePort    *int     `json:"source_port"`
	ON            *string  `json:"oN"`
	OX            *string  `json:"oX"`
	OJ            *string  `json:"oJ"`
	OG            *string  `json:"oG"`
	Reason        bool     `json:"reason"`
	Open          bool     `json:"open"`
	Verbose       int      `json:"verbose"`
}

type option struct {
	names []string
	value string // placeholder in the help; empty for a flag
	help  string
	set   func(a *Args, value string) error
}

var (
	// ErrHelp and ErrVersion mean -h or -V was given.
	ErrHelp    = errors.New("help")
	ErrVersion = errors.New("version")
)

func flag(field func(a *Args) *bool) func(*Args, string) error {
	return func(a *Args, _ string) error { *field(a) = true; return nil }
}

func str(field func(a *Args) **string) func(*Args, string) error {
	return func(a *Args, v string) error { *field(a) = &v; return nil }
}

func integer(name string, field func(a *Args) **int) func(*Args, string) error {
	return func(a *Args, v string) error {
		n, err := ports.Int(v)
		if err != nil {
			return fmt.Errorf("argument %s: invalid int value: '%s'", name, v)
		}
		*field(a) = &n
		return nil
	}
}

func number(name string, field func(a *Args) **float64) func(*Args, string) error {
	return func(a *Args, v string) error {
		f, err := strconv.ParseFloat(text.Strip(v), 64)
		if err != nil {
			return fmt.Errorf("argument %s: invalid float value: '%s'", name, v)
		}
		*field(a) = &f
		return nil
	}
}

func names(n ...string) []string { return n }

// options is every option, in the order the help lists them.
var options []option

func init() {
	options = []option{
		{names("-h", "--help"), "", "Show this help and exit", func(*Args, string) error { return ErrHelp }},
		{names("-iL", "--input-list"), "FILE", "Read targets from file", str(func(a *Args) **string { return &a.InputList })},
		{names("--exclude"), "LIST", "Comma-separated targets/CIDRs to exclude", str(func(a *Args) **string { return &a.Exclude })},
		{names("-Pn"), "", "Skip host discovery; treat all hosts as online", flag(func(a *Args) *bool { return &a.Pn })},
		{names("-PS"), "PORTS", "TCP ports used for host discovery (e.g. -PS 22,80,443)", str(func(a *Args) **string { return &a.PS })},
		{names("-n", "--no-dns"), "", "Skip reverse DNS lookups", flag(func(a *Args) *bool { return &a.NoDNS })},
		{names("-sn"), "", "Ping scan - disable port scan", flag(func(a *Args) *bool { return &a.Sn })},
		{names("-sT"), "", "TCP Connect scan (default)", flag(func(a *Args) *bool { return &a.ST })},
		{names("-sS"), "", "TCP SYN stealth scan (raw sockets)", flag(func(a *Args) *bool { return &a.SS })},
		{names("-sU"), "", "UDP scan", flag(func(a *Args) *bool { return &a.SU })},
		{names("-sF"), "", "TCP FIN scan (raw sockets)", flag(func(a *Args) *bool { return &a.SF })},
		{names("-sN"), "", "TCP NULL scan (raw sockets)", flag(func(a *Args) *bool { return &a.SN })},
		{names("-sX"), "", "TCP Xmas scan (raw sockets)", flag(func(a *Args) *bool { return &a.SX })},
		{names("-sA"), "", "TCP ACK scan (raw sockets)", flag(func(a *Args) *bool { return &a.SA })},
		{names("-sW"), "", "TCP Window scan (raw sockets)", flag(func(a *Args) *bool { return &a.SW })},
		{names("-p", "--ports"), "SPEC", "Port specification (e.g. 22,80,443 or 1-1024 or -)", str(func(a *Args) **string { return &a.Ports })},
		{names("-F", "--fast"), "", "Fast mode - scan top 100 ports", flag(func(a *Args) *bool { return &a.Fast })},
		{names("--top-ports"), "N", "Scan N most common ports", integer("--top-ports", func(a *Args) **int { return &a.TopPorts })},
		{names("-r", "--sequential"), "", "Scan ports sequentially (don't randomize)", flag(func(a *Args) *bool { return &a.Sequential })},
		{names("-sV", "--version-detect"), "", "Probe open ports for service/version info", flag(func(a *Args) *bool { return &a.VersionDetect })},
		{names("-sC"), "", "Run default built-in scripts", flag(func(a *Args) *bool { return &a.SC })},
		{names("--script"), "LIST", "Comma-separated scripts or 'default'/'all'", str(func(a *Args) **string { return &a.Script })},
		{names("-O", "--os-detect"), "", "Enable OS detection heuristics", flag(func(a *Args) *bool { return &a.OSDetect })},
		{names("-A"), "", "Aggressive: enable -O, -sV, and -sC", flag(func(a *Args) *bool { return &a.Aggressive })},
		{names("-T"), "0-5", "Timing template (0=paranoid .. 5=insane)", func(a *Args, v string) error {
			n, err := ports.Int(v)
			if err != nil {
				return fmt.Errorf("argument -T: invalid int value: '%s'", v)
			}
			if n < 0 || n > 5 {
				return fmt.Errorf("argument -T: invalid choice: %d (choose from 0, 1, 2, 3, 4, 5)", n)
			}
			a.Timing = n
			return nil
		}},
		{names("--max-rate"), "N", "Send packets no faster than N per second", number("--max-rate", func(a *Args) **float64 { return &a.MaxRate })},
		{names("--max-retries"), "N", "Cap number of port scan probe retransmissions", integer("--max-retries", func(a *Args) **int { return &a.MaxRetries })},
		{names("--scan-delay"), "SECONDS", "Adjust delay between probes", number("--scan-delay", func(a *Args) **float64 { return &a.ScanDelay })},
		{names("--randomize-hosts"), "", "Randomize target host order", flag(func(a *Args) *bool { return &a.RandomHosts })},
		{names("-g", "--source-port"), "PORT", "Use given source port for raw scans", integer("-g/--source-port", func(a *Args) **int { return &a.SourcePort })},
		{names("-oN"), "FILE", "Output scan in normal format to file", str(func(a *Args) **string { return &a.ON })},
		{names("-oX"), "FILE", "Output scan in XML format to file", str(func(a *Args) **string { return &a.OX })},
		{names("-oJ"), "FILE", "Output scan in JSON format to file", str(func(a *Args) **string { return &a.OJ })},
		{names("-oG"), "FILE", "Output scan in greppable format to file", str(func(a *Args) **string { return &a.OG })},
		{names("--reason"), "", "Display the reason a port is in a particular state", flag(func(a *Args) *bool { return &a.Reason })},
		{names("--open"), "", "Only show open (or possibly open) ports", flag(func(a *Args) *bool { return &a.Open })},
		{names("-v", "--verbose"), "", "Increase verbosity level", func(a *Args, _ string) error { a.Verbose++; return nil }},
		{names("-V", "--version"), "", "Show the version and exit", func(*Args, string) error { return ErrVersion }},
	}
}

func lookup(name string) *option {
	for i := range options {
		for _, n := range options[i].names {
			if n == name {
				return &options[i]
			}
		}
	}
	return nil
}

var negativeNumber = regexp.MustCompile(`^-[0-9]+$|^-[0-9]*\.[0-9]+$`)

// token is one argument after classification, following the rules of Python's argparse.
type token struct {
	raw        string
	positional bool
	name       string // the option as matched, e.g. "--ports"
	option     *option
	value      string // attached value
	attached   bool
	equals     bool  // attached with "="
	err        error // reported when the argument is reached
	literal    bool  // came after "--", so is never an option value
}

func classify(arg string) token {
	positional := token{raw: arg, positional: true}
	if len(arg) < 2 || arg[0] != '-' {
		return positional
	}
	if o := lookup(arg); o != nil {
		return token{raw: arg, name: arg, option: o}
	}
	prefix, value, equals := strings.Cut(arg, "=")
	if o := lookup(prefix); equals && o != nil {
		return token{raw: arg, name: prefix, option: o, value: value, attached: true, equals: true}
	}

	// Abbreviations, and values or further flags joined to a one-letter option
	var matches []token
	for i := range options {
		for _, n := range options[i].names {
			switch {
			case !strings.HasPrefix(arg, "--") && n == arg[:2]:
				matches = append(matches, token{raw: arg, name: n, option: &options[i], value: arg[2:], attached: true})
			case strings.HasPrefix(n, prefix):
				matches = append(matches, token{raw: arg, name: n, option: &options[i], value: value, attached: equals, equals: equals})
			}
		}
	}
	if len(matches) > 1 {
		var found []string
		for _, m := range matches {
			found = append(found, m.name)
		}
		return token{raw: arg, err: fmt.Errorf("ambiguous option: %s could match %s", arg, strings.Join(found, ", "))}
	}
	if len(matches) == 1 {
		return matches[0]
	}
	if negativeNumber.MatchString(arg) || strings.Contains(arg, " ") {
		return positional
	}
	return token{raw: arg} // unknown option
}

// Parse reads the command line. It returns ErrHelp or ErrVersion for -h and -V.
func Parse(argv []string) (Args, error) {
	a := Args{Targets: []string{}, Timing: 3}
	var tokens []token
	for i, arg := range argv {
		if arg == "--" {
			for _, rest := range argv[i+1:] {
				tokens = append(tokens, token{raw: rest, positional: true, literal: true})
			}
			break
		}
		tokens = append(tokens, classify(arg))
	}

	var unknown []string
	targetsDone := false
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t.positional {
			// Targets must be given together: a later group is not accepted
			end := i
			for end < len(tokens) && tokens[end].positional {
				if targetsDone {
					unknown = append(unknown, tokens[end].raw)
				} else {
					a.Targets = append(a.Targets, tokens[end].raw)
				}
				end++
			}
			targetsDone = true
			i = end - 1
			continue
		}
		if t.err != nil {
			return a, t.err
		}
		if t.option == nil {
			unknown = append(unknown, t.raw)
			continue
		}
		o, name, value, attached, equals := t.option, t.name, t.value, t.attached, t.equals
		for {
			if o.value != "" {
				if !attached {
					if i+1 >= len(tokens) || !tokens[i+1].positional || tokens[i+1].literal {
						return a, fmt.Errorf("argument %s: expected one argument", strings.Join(o.names, "/"))
					}
					i++
					value = tokens[i].raw
				}
				if err := o.set(&a, value); err != nil {
					return a, err
				}
				break
			}
			if attached && (equals || strings.HasPrefix(name, "--")) {
				return a, fmt.Errorf("argument %s: ignored explicit argument '%s'", strings.Join(o.names, "/"), value)
			}
			if err := o.set(&a, ""); err != nil {
				return a, err
			}
			if !attached || value == "" {
				break
			}
			// "-nF" is -n followed by -F
			name = "-" + value[:1]
			next := lookup(name)
			if next == nil {
				unknown = append(unknown, "-"+value)
				break
			}
			o, value = next, value[1:]
			attached = value != ""
			if strings.HasPrefix(value, "=") {
				value, equals = value[1:], true
			}
		}
	}
	if len(unknown) > 0 {
		return a, fmt.Errorf("unrecognized arguments: %s", strings.Join(unknown, " "))
	}
	return a, nil
}

// Usage is the help text.
func Usage() string {
	var out strings.Builder
	out.WriteString("usage: zenscan-go [options] targets...\n\n")
	out.WriteString("ZenScan - port and network scanner\n\n")
	out.WriteString("  targets               Target hosts, IPs, CIDRs, or ranges (e.g. 192.168.1.0/24)\n\noptions:\n")
	for _, o := range options {
		left := strings.Join(o.names, ", ")
		if o.value != "" {
			left += " " + o.value
		}
		if len(left) > 21 {
			fmt.Fprintf(&out, "  %s\n  %-21s %s\n", left, "", o.help)
			continue
		}
		fmt.Fprintf(&out, "  %-21s %s\n", left, o.help)
	}
	return out.String()
}

// Flags lists every option name, for the documentation test.
func Flags() []string {
	var out []string
	for _, o := range options {
		out = append(out, o.names...)
	}
	return out
}
