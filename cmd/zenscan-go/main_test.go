package main

import (
	"bytes"
	"testing"
)

func TestRun(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"--version"}, 0, "ZenScan " + version + "\n"},
		{[]string{"-V"}, 0, "ZenScan " + version + "\n"},
		{[]string{"127.0.0.1"}, 2, ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(c.args, &stdout, &stderr); code != c.code || stdout.String() != c.out {
			t.Errorf("run(%q) = %d %q, want %d %q", c.args, code, stdout.String(), c.code, c.out)
		}
	}
}
