package model

import "testing"

func TestVersionString(t *testing.T) {
	for want, p := range map[string]Port{
		"":              {},
		"nginx 1.2":     {Product: "nginx", Version: "1.2"},
		"1.2 (TLSv1.3)": {Version: "1.2", ExtraInfo: "TLSv1.3"},
		"(TLSv1.3)":     {ExtraInfo: "TLSv1.3"},
	} {
		if got := p.VersionString(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
