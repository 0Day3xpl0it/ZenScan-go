package parity

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/0Day3xpl0it/ZenScan-go/internal/cli"
)

func commandLines() [][]string {
	var out [][]string
	for _, line := range []string{
		"a -p80", "a -p=80", "a --ports=80", "a --po 80", "a -p -", "a -p -1024", "a -p -10-20", "a -p -F", "a -p",
		"a -T4", "a -T=4", "a -T 7", "a -T x", "a -nF", "a -Fp80", "a -vvv", "a -i x", "a -o x", "a -oNx", "a -sSV",
		"a -s", "a -P", "a -PS80", "a -PS=80", "a --max-r 1", "a --max-ra 1", "a --reas", "a --top-ports -5",
		"a --scan-delay -1.5", "a --max-rate .5", "a -- -p", "a -p 80 b", "-p 80 a b", "-n a -v", "-n a -v b",
		"a b -n c", "a -", "-5", "a -x", "a --nope", "--exclude= a", "a --script=", "a -V", "a -h", "-V -x", "-x -h",
		"a -g -1", "a -ox", "a -oG=out", "-iLfile", "a -nV", "a --version-d", "a --fast=1", "a -F=1", "a -n80",
		"a -A -sC", "a -nFr", "a -OA", "a -vF -p=1", "a -Fn=1", "a -nT4", "a -nT", "a -n -- -x",
	} {
		out = append(out, strings.Fields(line))
	}
	out = append(out, []string{}, []string{"a b", "-n"}, []string{"-n", "-x y"}, []string{""}, []string{"a", "-p", ""})

	tokens := []string{
		"a", "b", "10.0.0.1", "80", "-1", "-1.5", "-", "--", "x y", "", "T:80", "=", "-p", "-p80", "-p=1", "--ports",
		"--ports=", "--por", "-F", "-n", "-r", "-v", "-vv", "-O", "-A", "-h", "-V", "-T", "-T3", "-T9", "-g", "-g5", "-i",
		"-iL", "-o", "-oN", "-oX=f", "-oJ", "-oG", "-s", "-sn", "-sT", "-sS", "-sU", "-sF", "-sV", "-sC", "-P", "-Pn",
		"-PS", "-PS=", "-x", "--x", "--max", "--max-rate", "--max-retries", "--scan-delay", "--top-ports", "--exclude",
		"--script", "--open", "--reason", "--verbose", "--no-dns", "--sequential", "--randomize-hosts", "--os",
		"--fast", "--version", "--help", "--so", "-nF", "-Fx", "-pn", "-n=", "-F=", "5", "2.5", "abc",
	}
	random := rand.New(rand.NewPCG(5, 6))
	for range 6000 {
		argv := []string{}
		for range 1 + random.IntN(6) {
			argv = append(argv, tokens[random.IntN(len(tokens))])
		}
		out = append(out, argv)
	}
	return out
}

// fromPython runs a helper script with the reference interpreter.
func fromPython(t *testing.T, script string, question, answer any) {
	t.Helper()
	python := os.Getenv("ZENSCAN_PYTHON")
	if python == "" {
		t.Skip("ZENSCAN_PYTHON is not set")
	}
	input, err := json.Marshal(question)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(python, script)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(output, answer); err != nil {
		t.Fatal(err)
	}
}

func TestCommandLinesMatchPython(t *testing.T) {
	lines := commandLines()
	var py []map[string]any
	fromPython(t, "args.py", lines, &py)

	failures := 0
	for i, argv := range lines {
		got := map[string]any{}
		args, err := cli.Parse(argv)
		switch {
		case errors.Is(err, cli.ErrHelp) || errors.Is(err, cli.ErrVersion):
			got["exit"] = 0.0
		case err != nil:
			got["exit"] = 2.0
		default:
			encoded, err := json.Marshal(args)
			if err != nil {
				continue // infinity and NaN cannot be encoded
			}
			var decoded any
			json.Unmarshal(encoded, &decoded)
			got["ok"] = decoded
		}
		if !reflect.DeepEqual(got, py[i]) {
			if failures++; failures <= 12 {
				a, _ := json.Marshal(got)
				b, _ := json.Marshal(py[i])
				t.Errorf("%q:\n  go     %s\n  python %s", argv, a, b)
			}
		}
	}
	if failures > 0 {
		t.Errorf("%d of %d command lines differ", failures, len(lines))
	}
}
