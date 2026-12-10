package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/scripts"
	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
)

func command(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// scanOne scans one local port and writes every format into dir.
func scanOne(t *testing.T, port int, extra ...string) (int, map[string]string, string) {
	t.Helper()
	dir := t.TempDir()
	paths := map[string]string{}
	args := append([]string{"127.0.0.1", "-Pn", "-n", "-p", strconv.Itoa(port)}, extra...)
	for _, kind := range []string{"N", "X", "J", "G"} {
		paths[kind] = filepath.Join(dir, "out."+kind)
		args = append(args, "-o"+kind, paths[kind])
	}
	code, _, stderr := command(args...)
	return code, paths, stderr
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestWritesAllFormats(t *testing.T) {
	code, paths, stderr := scanOne(t, testserv.TCP(t, "binary"), "-sV", "--script", "banner")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var anything struct{}
	if err := xml.Unmarshal(read(t, paths["X"]), &anything); err != nil {
		t.Error(err)
	}
	if !json.Valid(read(t, paths["J"])) {
		t.Error("JSON is not valid")
	}
	for _, kind := range []string{"N", "G"} {
		if !bytes.Contains(read(t, paths[kind]), []byte("open")) {
			t.Errorf("-o%s lists no open port", kind)
		}
	}
}

func TestOneFailingReportKeepsTheRest(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "ok.json")
	code, _, stderr := command("127.0.0.1", "-Pn", "-n", "-p", strconv.Itoa(testserv.TCP(t, "http")),
		"-oX", filepath.Join(dir, "missing", "x.xml"), "-oJ", good)
	if code != 1 || !strings.Contains(stderr, "could not write") || len(read(t, good)) == 0 {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

func TestExitCodes(t *testing.T) {
	for _, c := range []struct {
		args    []string
		code    int
		message string
	}{
		{[]string{"--version"}, 0, "ZenScan " + model.Version},
		{[]string{"-h"}, 0, "usage: zenscan-go"},
		{[]string{}, 1, "usage: zenscan-go"},
		{[]string{"127.0.0.1", "--exclude", "127.0.0.0/8"}, 1, "No valid targets"},
		{[]string{"no-such-host.invalid"}, 2, "zenscan-go: error: Failed to resolve"},
		{[]string{"127.0.0.1", "-p", "0"}, 2, "Invalid port number"},
		{[]string{"127.0.0.1", "--top-ports", "0"}, 2, "at least 1"},
		{[]string{"127.0.0.1", "--script", "nope"}, 2, "Unknown script"},
		{[]string{"127.0.0.1", "-sn", "-PS", "U:53"}, 2, "-PS needs TCP ports"},
		{[]string{"127.0.0.1", "-sn", "-PS", ""}, 2, "-PS needs TCP ports"},
		{[]string{"127.0.0.1", "-g", "70000"}, 2, "source port"},
		{[]string{"127.0.0.1", "--nope"}, 2, "unrecognized arguments"},
		{[]string{"-iL", "does-not-exist"}, 2, "zenscan-go: error"},
	} {
		code, stdout, stderr := command(c.args...)
		if code != c.code || !strings.Contains(stdout+stderr, c.message) {
			t.Errorf("%q: exit %d, want %d with %q; got %q", c.args, code, c.code, c.message, stdout+stderr)
		}
	}
}

func TestInputList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(path, []byte("# comment\r\n\r\n  127.0.0.1  \r\n"), 0o600)
	got, err := readList(path)
	if err != nil || len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("got %q %v", got, err)
	}
}

func TestInterrupt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"127.0.0.1", "-Pn", "-n", "-p", "1-50", "--scan-delay", "5"}, &stdout, &stderr)
	if code != 130 || !strings.Contains(stderr.String(), "interrupted") {
		t.Errorf("exit %d, %q", code, stderr.String())
	}
}

func TestReadmeDocumentsEverything(t *testing.T) {
	readme := string(read(t, filepath.Join("..", "..", "README.md")))
	for _, name := range Flags() {
		if name != "-T" && !strings.Contains(readme, "`"+name) {
			t.Errorf("README does not mention %s", name)
		}
	}
	for _, name := range append(scripts.Names(), "-T 0") {
		if !strings.Contains(readme, "`"+name+"`") {
			t.Errorf("README does not mention %s", name)
		}
	}
}
