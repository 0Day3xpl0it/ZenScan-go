package output

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
)

func dirtyHost() model.Host {
	h := model.NewHost("10.0.0.1", "10.0.0.1")
	h.Hostname = "a\nHost: 10.9.9.9\tx"
	h.Ports = []model.Port{{
		Port: 139, Proto: "tcp", State: "open", Reason: "syn-ack", Service: "bad\x00svc", Product: "p\n22/tcp open",
		Scripts: []model.Script{{Name: "banner", Output: "a\x00\x1bb\nsecond"}},
	}}
	return h
}

func TestXMLSurvivesControlBytes(t *testing.T) {
	var report struct {
		Host struct {
			Ports []struct {
				Script struct {
					Output string `xml:"output,attr"`
				} `xml:"script"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal([]byte(XML([]model.Host{dirtyHost()}, 1, "x")), &report); err != nil {
		t.Fatal(err)
	}
	if got := report.Host.Ports[0].Script.Output; got != "ab\nsecond" {
		t.Errorf("script output %q", got)
	}
}

func TestJSONIsValidAndClean(t *testing.T) {
	var report map[string]any
	if err := json.Unmarshal([]byte(JSON([]model.Host{dirtyHost()}, 1, "a\x1bb é 😀")), &report); err != nil {
		t.Fatal(err)
	}
	if report["args"] != "ab é 😀" {
		t.Errorf("args %q", report["args"])
	}
}

func TestScannedDataCannotForgeLines(t *testing.T) {
	grep := strings.Split(Greppable([]model.Host{dirtyHost()}), "\n")
	if len(grep) != 3 {
		t.Fatalf("greppable has %d lines: %q", len(grep), grep)
	}
	for _, line := range strings.Split(Normal([]model.Host{dirtyHost()}, 1, Options{}), "\n") {
		if strings.HasPrefix(line, "Host: 10.9") || strings.HasPrefix(line, "22/tcp") {
			t.Errorf("forged line %q", line)
		}
	}
}

func TestOpenOnly(t *testing.T) {
	some := model.NewHost("a", "10.0.0.1")
	for i, state := range []string{"open|filtered", "unfiltered", "closed"} {
		some.Ports = append(some.Ports, model.Port{Port: i + 1, Proto: "udp", State: state, Service: "x"})
	}
	none := model.NewHost("b", "10.0.0.2")
	got := Normal([]model.Host{some, none}, 1, Options{OpenOnly: true})
	if !strings.Contains(got, "1/udp") || !strings.Contains(got, "2/udp") || strings.Contains(got, "3/udp") {
		t.Errorf("ports shown:\n%s", got)
	}
	if strings.Contains(got, "10.0.0.2") || !strings.Contains(got, "(2 host(s) up)") {
		t.Errorf("empty host:\n%s", got)
	}
}

func TestStartTime(t *testing.T) {
	when := time.Date(2020, 1, 2, 3, 4, 0, 0, time.UTC)
	host := dirtyHost()
	host.Start = when
	for _, got := range []string{Normal(nil, 99, Options{Started: when}), Normal([]model.Host{host}, 99, Options{})} {
		if !strings.Contains(got, "at 2020-01-02 03:04 UTC") {
			t.Errorf("start time missing:\n%s", got)
		}
	}
}

func TestPyFloat(t *testing.T) {
	for value, want := range map[float64]string{
		0: "0.0", 1: "1.0", 1.5: "1.5", 0.0001: "0.0001", 0.00001: "1e-05", 1234567.0: "1234567.0",
		1e15: "1000000000000000.0", 1e16: "1e+16", -2.5: "-2.5",
	} {
		if got := pyFloat(value); got != want {
			t.Errorf("pyFloat(%v) = %q, want %q", value, got, want)
		}
	}
}

func TestSplitLines(t *testing.T) {
	got := splitLines("a\nb\r\nc\rd e\n")
	if want := []string{"a", "b", "c", "d", "e"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if got := splitLines("\n\n"); len(got) != 2 {
		t.Errorf("got %q", got)
	}
}

func TestWriteFileLineEndings(t *testing.T) {
	if native("a\nb", "windows") != "a\r\nb" || native("a\nb", "linux") != "a\nb" {
		t.Error("wrong line endings")
	}
	path := filepath.Join(t.TempDir(), "r.txt")
	if err := WriteFile(path, "x\n"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(data), "x") {
		t.Errorf("got %q %v", data, err)
	}
}
