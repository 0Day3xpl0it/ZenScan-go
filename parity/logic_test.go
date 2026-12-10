package parity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/signatures"
	"github.com/0Day3xpl0it/ZenScan-go/internal/targets"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

type targetCase struct {
	Specs   []string `json:"specs"`
	Exclude []string `json:"exclude"`
}

type portCase struct {
	Spec string `json:"spec"`
	Top  *int   `json:"top"`
	Fast bool   `json:"fast"`
	TCP  bool   `json:"tcp"`
	UDP  bool   `json:"udp"`
}

type rttCase struct {
	Template int     `json:"template"`
	Samples  []int64 `json:"samples"` // microseconds
}

type question struct {
	Targets []targetCase `json:"targets"`
	Ports   []portCase   `json:"ports"`
	Banners []string     `json:"banners"`
	RTT     []rttCase    `json:"rtt"`
	// ServicePorts are looked up by name; asking for all 65535 takes minutes on Windows
	ServicePorts []int `json:"service_ports"`
}

type result struct {
	OK    any    `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
}

type bannerAnswer struct {
	Match   []string `json:"match"`
	Clean   string   `json:"clean"`
	Line    string   `json:"line"`
	Decoded string   `json:"decoded"`
}

type answer struct {
	Targets  []json.RawMessage   `json:"targets"`
	Ports    []json.RawMessage   `json:"ports"`
	Services map[string][]string `json:"services"`
	Banners  []bannerAnswer      `json:"banners"`
	Profiles [][]any             `json:"profiles"`
	RTT      [][]int64           `json:"rtt"`
}

func targetCases() []targetCase {
	var cases []targetCase
	for _, spec := range []string{
		"10.0.0.1", "192.168.1.0/24", "10.0.0.5/32", "10.0.0.0/31", "10.0.0.7/30", "10.0.0.9/255.255.255.0",
		"10.0.0.9/0.0.0.255", "10.0.0.0/0.0.0.0", "10.0.0.0/255.0.255.0", "10.0.0-1.1,3", "10.0.0.010",
		"10.0.0.1-3,2", "10.0.0.,", "2001:DB8::1", "2001:db8::/126", "2001:db8::/64", "::/0", "10.0.0.0/8",
		"0-255.0-255.0-255.1", "10.0.0.300-301", "10.0.0.5-1", "10.0.0.1-", "10.0.0.1-2-3", "10.0.0.256",
		"10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1", "10.0.0.0/24/1", "nonsense/24", " 10.0.0.2 ", "# comment", "", "localhost",
	} {
		cases = append(cases, targetCase{[]string{spec}, []string{}})
	}
	return append(cases,
		targetCase{[]string{"10.0.0.1", "192.168.1.1"}, []string{"10.0.0.0/8"}},
		targetCase{[]string{"10.0.0.1-3", "10.0.0.2"}, []string{"10.0.0.1", " 10.0.0.3-3 "}},
		targetCase{[]string{"2001:db8::/126"}, []string{"2001:db8::1", "10.0.0.0/8"}},
		targetCase{[]string{"10.0.0.0/16", "10.1.0.0/16"}, []string{}},
	)
}

func portCases() []portCase {
	var cases []portCase
	specs := []string{
		"", "-", " - ", "80", "80,22,100-102", "T:80,U:53", "t:1-5,u:7,9", "-1024", "65000-", "T:-,U:53",
		"1,,2", " 3 , 4 - 6 ", "+80", "8_0", "0", "70000", "10-5", "abc", "1-2-3", "1__0", "_1", "T:", "U:abc",
	}
	for _, spec := range specs {
		for _, proto := range [][2]bool{{true, false}, {false, true}, {true, true}} {
			cases = append(cases, portCase{Spec: spec, TCP: proto[0], UDP: proto[1]})
		}
	}
	for _, top := range []int{0, 1, 10, 24, 25, 50, 100, 112, 113, 1000, -5, -500} {
		for _, fast := range []bool{false, true} {
			cases = append(cases, portCase{Top: &top, Fast: fast, TCP: true, UDP: true})
		}
	}
	return cases
}

// banners mixes protocol fragments and raw bytes; the fixed seed keeps runs repeatable.
func banners() []string {
	pieces := []string{
		"SSH-", "2.0", "-", "OpenSSH", "_", "9.6", " ", "220", "220 ", "220-", "vsFTPd", "ProFTPD", "Pure-FTPd", "FTP",
		"ESMTP", "SMTP", "Postfix", "Exim", "+OK ", "* OK ", "Dovecot", "Server:", "server: ", "nginx", "/", "Apache",
		"Microsoft-IIS/", "cloudflare", "HTTP/1.1 ", "200", "+PONG", "-NOAUTH Authentication required", "STAT pid 12",
		"RFB ", "003.008", "S", "N", "1", ".", "\r", "\n", "\r\n", "\t", "\v", "\f", "\x00", "\x00\x00\x00\x0a", "\x1b",
		"\x1c", "\x7f", "\x85", "\xa0", "\xc2\x85", "\xc3\xa9", "\xe2\x82", "\xed\xa0\x80", "\xf0\x9f\x98\x80", "\xff",
		"\xef\xbf\xbe", "\xe2\x80\xa8", "x",
	}
	random := rand.New(rand.NewPCG(1, 2))
	out := []string{"", "S", "S\n", "N\n\n", "J\x00\x00\x00\x0a8.0.36\x00"}
	for range 6000 {
		var b strings.Builder
		for range 1 + random.IntN(9) {
			if random.IntN(12) == 0 {
				b.WriteByte(byte(random.IntN(256)))
				continue
			}
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		out = append(out, b.String())
	}
	return out
}

func same(t *testing.T, what string, got result, want json.RawMessage) {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	json.Unmarshal(encoded, &a)
	json.Unmarshal(want, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s:\n  go     %.300s\n  python %.300s", what, encoded, want)
	}
}

// TestLogicMatchesPython needs a Python that can import zenscan: set ZENSCAN_PYTHON to it.
func TestLogicMatchesPython(t *testing.T) {
	python := os.Getenv("ZENSCAN_PYTHON")
	if python == "" {
		t.Skip("ZENSCAN_PYTHON is not set")
	}
	raw := banners()
	ask := question{Targets: targetCases(), Ports: portCases(), RTT: []rttCase{
		{3, []int64{200000, 100000000, 1000, 5000, 5000}}, {0, []int64{10}}, {5, []int64{900000, 1, 1, 1, 1, 1}},
	}}
	for _, b := range raw {
		ask.Banners = append(ask.Banners, base64.StdEncoding.EncodeToString([]byte(b)))
	}
	// The low ports, every port Go has a name for, and a spread of the rest
	for p := 1; p <= 65535; p++ {
		if p <= 1100 || p%61 == 0 || ports.Service(p, "tcp") != "unknown" || ports.Service(p, "udp") != "unknown" {
			ask.ServicePorts = append(ask.ServicePorts, p)
		}
	}
	input, err := json.Marshal(ask)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(python, "reference.py")
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	var py answer
	if err := json.Unmarshal(output, &py); err != nil {
		t.Fatal(err)
	}

	for i, c := range ask.Targets {
		got := result{}
		found, err := targets.Collect(c.Specs, c.Exclude)
		if err != nil {
			got.Error = err.Error()
		} else {
			list := []string{}
			for _, f := range found {
				list = append(list, f.IP)
			}
			got.OK = list
		}
		same(t, "targets "+strings.Join(c.Specs, " ")+" exclude "+strings.Join(c.Exclude, " "), got, py.Targets[i])
	}

	for i, c := range ask.Ports {
		got := result{}
		list, err := ports.Parse(ports.Options{Spec: c.Spec, TopPorts: c.Top, Fast: c.Fast, TCP: c.TCP, UDP: c.UDP})
		if err != nil {
			got.Error = err.Error()
		} else {
			got.OK = [][]int{list.TCP, list.UDP}
		}
		label, _ := json.Marshal(c)
		same(t, "ports "+string(label), got, py.Ports[i])
	}

	for proto, names := range py.Services {
		mismatches := 0
		for i, want := range names {
			port := ask.ServicePorts[i]
			if got := ports.Service(port, proto); got != want {
				if mismatches++; mismatches <= 10 {
					t.Errorf("service %d/%s: go %q, python %q", port, proto, got, want)
				}
			}
		}
		if mismatches > 10 {
			t.Errorf("%d %s service names differ", mismatches, proto)
		}
	}

	failures := 0
	for i, b := range raw {
		var match []string
		if m, ok := signatures.Find([]byte(b)); ok {
			match = []string{m.Service, m.Product, m.Version}
		}
		decoded := text.Decode([]byte(b))
		got := bannerAnswer{match, text.Clean(decoded), text.OneLine(decoded), decoded}
		if !reflect.DeepEqual(got, py.Banners[i]) {
			if failures++; failures <= 10 {
				t.Errorf("banner %q:\n  go     %q\n  python %q", b, got, py.Banners[i])
			}
		}
	}
	if failures > 10 {
		t.Errorf("%d banners differ", failures)
	}

	for i, p := range timing.Profiles {
		ms := func(d time.Duration) any { return float64(d.Milliseconds()) }
		got := []any{p.Name, float64(p.Concurrency), ms(p.InitialTimeout), ms(p.MinTimeout), ms(p.MaxTimeout),
			float64(p.MaxRetries), ms(p.ScanDelay), float64(p.HostParallelism)}
		if !reflect.DeepEqual(got, py.Profiles[i]) {
			t.Errorf("-T%d: go %v, python %v", i, got, py.Profiles[i])
		}
	}

	for i, c := range ask.RTT {
		estimator := timing.NewRTT(timing.Profiles[c.Template])
		for j, sample := range c.Samples {
			estimator.Update(time.Duration(sample) * time.Microsecond)
			got, want := estimator.Timeout().Microseconds(), py.RTT[i][j]
			if got-want > 1 || want-got > 1 {
				t.Errorf("rtt case %d step %d: go %d us, python %d us", i, j, got, want)
			}
		}
	}
}
