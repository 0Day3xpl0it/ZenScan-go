package text

import (
	"reflect"
	"testing"
)

func TestClean(t *testing.T) {
	if got := Clean("a\x00b\x1b\r\nc\td\u0085￾e"); got != "ab\nc\tde" {
		t.Errorf("Clean = %q", got)
	}
}

func TestOneLine(t *testing.T) {
	if got := OneLine("  a\nHost: x\t\ty z  "); got != "a Host: x y z" {
		t.Errorf("OneLine = %q", got)
	}
}

func TestDecode(t *testing.T) {
	for in, want := range map[string]string{
		"ok é":          "ok é",
		"\xff\xfe":      "��",
		"\xe2\x82":      "�",
		"\xe2\x82x":     "�x",
		"\xed\xa0\x80":  "���",
		"\xf0\x9f\x98a": "�a",
		"\xef\xbf\xbd":  "�",
	} {
		if got := Decode([]byte(in)); got != want {
			t.Errorf("Decode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitLines(t *testing.T) {
	got := SplitLines("a\nb\r\nc\rd e\n")
	if want := []string{"a", "b", "c", "d", "e"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if got := SplitLines("\n\n"); len(got) != 2 {
		t.Errorf("got %q", got)
	}
}
