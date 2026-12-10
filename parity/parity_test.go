package parity

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
)

func TestNormalize(t *testing.T) {
	a, errA := Normalize([]byte(`{"args":"a","elapsed_seconds":1,"hosts":[{"ip":"x","latency_ms":2,"ports":[{"port":1,"rtt_ms":3}]}]}`))
	b, errB := Normalize([]byte(`{"hosts":[{"ports":[{"rtt_ms":9,"port":1}],"ip":"x"}],"args":"b"}`))
	if errA != nil || errB != nil || a != b {
		t.Fatalf("reports should match: %v %v\n%s\n%s", errA, errB, a, b)
	}
}

// The tests below need the Python reference: set ZENSCAN_PY to its zenscan command.
func reference(t *testing.T) string {
	t.Helper()
	path := os.Getenv("ZENSCAN_PY")
	if path == "" {
		t.Skip("ZENSCAN_PY is not set")
	}
	return path
}

func port(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "zenscan-go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "../cmd/zenscan-go")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	return bin
}

func stdoutOf(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return out
}

func TestVersion(t *testing.T) {
	py, golang := reference(t), port(t)
	want := strings.TrimSpace(string(stdoutOf(t, py, "--version")))
	got := strings.TrimSpace(string(stdoutOf(t, golang, "--version")))
	if got != want {
		t.Fatalf("zenscan-go says %q, zenscan says %q", got, want)
	}
}

// TestReferenceSeesFakeServices proves the harness before scanning is ported: the Python
// scanner must read the Go fake services. Port comparisons are added here as parts land.
func TestReferenceSeesFakeServices(t *testing.T) {
	py := reference(t)
	web := testserv.TCP(t, "http")
	report := filepath.Join(t.TempDir(), "py.json")
	stdoutOf(t, py, "127.0.0.1", "-Pn", "-n", "-sV", "--script", "http-title", "-p", strconv.Itoa(web), "-oJ", report)
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	normal, err := Normalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"state": "open"`, `"product": "nginx"`, `"version": "1.2.3"`, "Title: Test Page"} {
		if !strings.Contains(normal, want) {
			t.Errorf("report is missing %q:\n%s", want, normal)
		}
	}
}
