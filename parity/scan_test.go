package parity

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
)

type outcome struct {
	code                     int
	normal, json, xml, grepp string
}

var volatileText = []struct {
	pattern     *regexp.Regexp
	replacement string
}{
	{regexp.MustCompile(`Starting ZenScan \S+ at .*`), "Starting"},
	{regexp.MustCompile(` \([0-9.]+s latency\)`), ""},
	{regexp.MustCompile(`scanned in [0-9.]+ seconds`), "scanned"},
	{regexp.MustCompile(`args="[^"]*"`), `args=""`},
	{regexp.MustCompile(`elapsed="[0-9.]+"`), `elapsed=""`},
}

func steady(report string) string {
	report = strings.ReplaceAll(report, "\r\n", "\n")
	for _, v := range volatileText {
		report = v.pattern.ReplaceAllString(report, v.replacement)
	}
	return strings.TrimRight(report, "\n")
}

func scanWith(t *testing.T, command string, args []string) outcome {
	t.Helper()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	full := append(append([]string{}, args...), "-oN", path("n"), "-oJ", path("j"), "-oX", path("x"), "-oG", path("g"))
	_, err := exec.Command(command, full...).Output()
	result := outcome{}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		result.code = exit.ExitCode()
	case err != nil:
		t.Fatalf("%s: %v", command, err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(path(name))
		if err != nil {
			return ""
		}
		return string(data)
	}
	result.normal, result.xml, result.grepp = steady(read("n")), steady(read("x")), steady(read("g"))
	if raw := read("j"); raw != "" {
		normalized, err := Normalize([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		result.json = normalized
	}
	return result
}

// TestScansMatchPython runs both scanners against the same local services.
func TestScansMatchPython(t *testing.T) {
	py, golang := reference(t), port(t)

	listed := []int{}
	for _, name := range []string{"http", "ftp", "redis", "smtp", "binary"} {
		listed = append(listed, testserv.TCP(t, name))
	}
	listed = append(listed, testserv.TLS(t, 8443, 9443))
	// Windows takes about 2 s to refuse a connection, so whether a closed port shows as
	// closed or filtered depends on timing there
	if runtime.GOOS != "windows" {
		listed = append(listed, testserv.ClosedTCP(t))
	}
	var parts []string
	for _, p := range listed {
		parts = append(parts, strconv.Itoa(p))
	}
	tcp := strings.Join(parts, ",")
	udp := strconv.Itoa(testserv.UDPEcho(t)) + "," + strconv.Itoa(testserv.ClosedUDP(t))

	cases := map[string][]string{
		"connect":          {"127.0.0.1", "-Pn", "-n", "-p", tcp},
		"versions":         {"127.0.0.1", "-Pn", "-n", "-sV", "-p", tcp},
		"everything":       {"127.0.0.1", "-Pn", "-n", "-A", "--script", "all", "-p", tcp},
		"default scripts":  {"127.0.0.1", "-Pn", "-n", "-sC", "-p", tcp, "--reason", "--open"},
		"udp":              {"127.0.0.1", "-Pn", "-n", "-sU", "-p", udp, "--reason"},
		"tcp and udp":      {"127.0.0.1", "-Pn", "-n", "-sT", "-sU", "-p", "T:" + parts[0] + ",U:" + udp},
		"discovery":        {"127.0.0.1", "-sn", "-n", "-PS", parts[0]},
		"nothing left":     {"127.0.0.1", "--exclude", "127.0.0.0/8"},
		"bad port":         {"127.0.0.1", "-p", "70000"},
		"bad top ports":    {"127.0.0.1", "--top-ports", "0"},
		"bad script":       {"127.0.0.1", "--script", "nope"},
		"bad discovery":    {"127.0.0.1", "-sn", "-PS", "U:53"},
		"bad target":       {"10.0.0.0/8"},
		"unknown option":   {"127.0.0.1", "--nope"},
		"syn without root": {"127.0.0.1", "-Pn", "-n", "-sS", "-p", parts[0]},
		"fin without root": {"127.0.0.1", "-Pn", "-n", "-sF", "-p", parts[0]},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if strings.HasSuffix(name, "without root") && os.Getuid() == 0 {
				t.Skip("running as root")
			}
			want, got := scanWith(t, py, args), scanWith(t, golang, args)
			if got.code != want.code {
				t.Errorf("exit code: go %d, python %d", got.code, want.code)
			}
			for _, report := range []struct{ kind, got, want string }{
				{"normal", got.normal, want.normal}, {"JSON", got.json, want.json},
				{"XML", got.xml, want.xml}, {"greppable", got.grepp, want.grepp},
			} {
				if report.got != report.want {
					t.Errorf("%s report differs:\n--- go\n%s\n--- python\n%s", report.kind, report.got, report.want)
				}
			}
		})
	}
}
