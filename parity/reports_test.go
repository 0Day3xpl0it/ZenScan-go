package parity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/output"
)

// b64 is a string sent as base64 so that control characters arrive unchanged.
type b64 string

func (s b64) MarshalJSON() ([]byte, error) {
	return json.Marshal([]byte(s))
}

type portJSON struct {
	Port      int      `json:"port"`
	Proto     string   `json:"proto"`
	State     string   `json:"state"`
	Reason    b64      `json:"reason"`
	Service   b64      `json:"service"`
	Product   b64      `json:"product"`
	Version   b64      `json:"version"`
	ExtraInfo b64      `json:"extrainfo"`
	TLS       bool     `json:"tls"`
	RTT       *float64 `json:"rtt"`
	Scripts   [][2]b64 `json:"scripts"`
}

type guessJSON struct {
	Name     b64 `json:"name"`
	Accuracy int `json:"accuracy"`
	Evidence b64 `json:"evidence"`
}

type hostJSON struct {
	Target   b64         `json:"target"`
	IP       string      `json:"ip"`
	Hostname b64         `json:"hostname"`
	Status   string      `json:"status"`
	Reason   b64         `json:"reason"`
	Latency  *float64    `json:"latency"`
	Start    int64       `json:"start"`
	Ports    []portJSON  `json:"ports"`
	Guesses  []guessJSON `json:"guesses"`
}

type reportCase struct {
	Hosts      []hostJSON `json:"hosts"`
	Elapsed    float64    `json:"elapsed"`
	Args       b64        `json:"args"`
	ShowReason bool       `json:"show_reason"`
	OpenOnly   bool       `json:"open_only"`
	PingOnly   bool       `json:"ping_only"`
	Started    int64      `json:"started"` // zero: use the earliest host
}

type maker struct{ *rand.Rand }

// text builds a value a hostile server could send: controls, line breaks, markup, non-ASCII.
func (m maker) text() string {
	pieces := []string{
		"http", "nginx", " ", "  ", "\n", "\r\n", "\r", "\t", "\v", "\f", "\x00", "\x1b[31m", "\x1c", "\x7f", "\u0085",
		"\u00a0", "é", "ß", "漢", "😀", "\u2028", "\u2029", "\ufffd", "\ufffe", "<", ">", "&", `"`, "'", `\`, "/", "|",
		",", "%s", "1.2", "ssl",
	}
	var b strings.Builder
	for range m.IntN(6) {
		b.WriteString(pieces[m.IntN(len(pieces))])
	}
	return b.String()
}

func (m maker) pick(choices ...string) string { return choices[m.IntN(len(choices))] }

// number covers the ranges where Go and Python format floating point differently.
func (m maker) number() float64 {
	switch m.IntN(6) {
	case 0:
		return 0
	case 1:
		return float64(m.IntN(100000))
	case 2:
		return math.Round(m.Float64()*1e6) / 100
	case 3:
		return m.Float64() / 1e6
	case 4:
		return m.Float64() * 1e18
	}
	return m.Float64() * 5000
}

func (m maker) maybe() *float64 {
	if m.IntN(3) == 0 {
		return nil
	}
	n := m.number()
	return &n
}

func (m maker) port() portJSON {
	p := portJSON{
		Port: 1 + m.IntN(65535), Proto: m.pick("tcp", "udp"),
		State:   m.pick("open", "closed", "filtered", "unfiltered", "open|filtered"),
		Reason:  b64(m.pick("syn-ack", "no-response", "conn-refused")),
		Service: b64(m.pick("http", "https", "ssl/x", "unknown", m.text())),
		TLS:     m.IntN(3) == 0, RTT: m.maybe(), Scripts: [][2]b64{},
	}
	if m.IntN(2) == 0 {
		p.Product, p.Version, p.ExtraInfo = b64(m.text()), b64(m.text()), b64(m.text())
	}
	for _, name := range []string{"banner", "http-title"} {
		if m.IntN(3) == 0 {
			p.Scripts = append(p.Scripts, [2]b64{b64(name), b64("x" + m.text() + m.text())})
		}
	}
	return p
}

func (m maker) host() hostJSON {
	h := hostJSON{
		IP: m.pick("10.0.0.1", "192.0.2.7", "2001:db8::1"), Hostname: "",
		Status: m.pick("up", "up", "up", "down", "error"), Latency: m.maybe(),
		Reason: b64(m.pick("user-set", "no-response", m.text())), Start: 1_700_000_000 + int64(m.IntN(1_000_000)),
		Ports: []portJSON{}, Guesses: []guessJSON{},
	}
	h.Target = b64(h.IP)
	switch m.IntN(4) {
	case 0:
		h.Hostname = b64(m.text())
	case 1:
		h.Hostname = b64(h.IP)
	case 2:
		h.Hostname = "box.example"
	}
	for range m.IntN(5) {
		h.Ports = append(h.Ports, m.port())
	}
	if m.IntN(4) == 0 {
		h.Guesses = append(h.Guesses, guessJSON{b64("Linux " + m.text()), m.IntN(101), "Service banner"})
	}
	return h
}

func reportCases() []reportCase {
	m := maker{rand.New(rand.NewPCG(3, 4))}
	cases := []reportCase{{Hosts: []hostJSON{}, Args: "", Started: 1_700_000_000}}
	for range 400 {
		c := reportCase{
			Hosts: []hostJSON{}, Elapsed: m.number(), Args: b64("-sV " + m.text()),
			ShowReason: m.IntN(2) == 0, OpenOnly: m.IntN(3) == 0, PingOnly: m.IntN(5) == 0,
		}
		if m.IntN(2) == 0 {
			c.Started = 1_700_000_000 + int64(m.IntN(1_000_000))
		}
		for range 1 + m.IntN(3) {
			c.Hosts = append(c.Hosts, m.host())
		}
		cases = append(cases, c)
	}
	return cases
}

func hosts(in []hostJSON) []model.Host {
	out := []model.Host{}
	for _, h := range in {
		host := model.Host{
			Target: string(h.Target), IP: h.IP, Hostname: string(h.Hostname), Status: h.Status,
			StatusReason: string(h.Reason), LatencyMs: h.Latency, Start: time.Unix(h.Start, 0),
		}
		for _, p := range h.Ports {
			port := model.Port{
				Port: p.Port, Proto: p.Proto, State: p.State, Reason: string(p.Reason), Service: string(p.Service),
				Product: string(p.Product), Version: string(p.Version), ExtraInfo: string(p.ExtraInfo),
				TLS: p.TLS, RTTms: p.RTT,
			}
			for _, s := range p.Scripts {
				port.Scripts = append(port.Scripts, model.Script{Name: string(s[0]), Output: string(s[1])})
			}
			host.Ports = append(host.Ports, port)
		}
		for _, g := range h.Guesses {
			host.OSGuesses = append(host.OSGuesses, model.OSGuess{Name: string(g.Name), Accuracy: g.Accuracy, Evidence: string(g.Evidence)})
		}
		out = append(out, host)
	}
	return out
}

func TestReportsMatchPython(t *testing.T) {
	python := os.Getenv("ZENSCAN_PYTHON")
	if python == "" {
		t.Skip("ZENSCAN_PYTHON is not set")
	}
	cases := reportCases()
	input, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(python, "reports.py")
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	raw, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	var py [][]string
	if err := json.Unmarshal(raw, &py); err != nil {
		t.Fatal(err)
	}
	if len(py) != len(cases) {
		t.Fatalf("python answered %d of %d cases", len(py), len(cases))
	}

	names := []string{"normal", "JSON", "XML", "greppable"}
	failures := map[string]int{}
	for i, c := range cases {
		options := output.Options{ShowReason: c.ShowReason, OpenOnly: c.OpenOnly, PingOnly: c.PingOnly}
		if c.Started != 0 {
			options.Started = time.Unix(c.Started, 0)
		}
		list := hosts(c.Hosts)
		got := []string{
			output.Normal(list, c.Elapsed, options),
			output.JSON(list, c.Elapsed, string(c.Args)),
			output.XML(list, c.Elapsed, string(c.Args)),
			output.Greppable(list),
		}
		for j, name := range names {
			want, err := base64.StdEncoding.DecodeString(py[i][j])
			if err != nil {
				t.Fatal(err)
			}
			if got[j] != string(want) {
				if failures[name]++; failures[name] <= 2 {
					at := 0
					for at < len(got[j]) && at < len(want) && got[j][at] == want[at] {
						at++
					}
					from := max(at-60, 0)
					t.Errorf("case %d %s report differs at byte %d:\n  go     %q\n  python %q", i, name, at,
						got[j][from:min(at+60, len(got[j]))], want[from:min(at+60, len(want))])
				}
			}
		}
	}
	for name, n := range failures {
		t.Errorf("%d %s reports differ", n, name)
	}
}
