package main

import (
	"bytes"
	"testing"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
)

func TestRun(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"--version"}, 0, "ZenScan " + model.Version + "\n"},
		{[]string{"-V"}, 0, "ZenScan " + model.Version + "\n"},
		{[]string{"127.0.0.1"}, 2, ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(c.args, &stdout, &stderr); code != c.code || stdout.String() != c.out {
			t.Errorf("run(%q) = %d %q, want %d %q", c.args, code, stdout.String(), c.code, c.out)
		}
	}
}
