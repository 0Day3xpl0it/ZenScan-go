package ports

import (
	"reflect"
	"strings"
	"testing"
)

func parse(t *testing.T, o Options) List {
	t.Helper()
	got, err := Parse(o)
	if err != nil {
		t.Fatalf("Parse(%+v): %v", o, err)
	}
	return got
}

func TestListsRangesAndPrefixes(t *testing.T) {
	if got := parse(t, Options{Spec: "80,22,100-102", TCP: true}); !reflect.DeepEqual(got.TCP, []int{22, 80, 100, 101, 102}) {
		t.Errorf("got %v", got.TCP)
	}
	got := parse(t, Options{Spec: "T:80,U:53", TCP: true, UDP: true})
	if !reflect.DeepEqual(got, List{[]int{80}, []int{53}}) {
		t.Errorf("got %v", got)
	}
}

func TestCounts(t *testing.T) {
	for _, c := range []struct {
		o        Options
		tcp, udp int
	}{
		{Options{Spec: "-", TCP: true}, 65535, 0},
		{Options{TCP: true}, 100, 0},
		{Options{TCP: true, Fast: true}, 100, 0},
		{Options{TCP: true, TopPorts: ptr(1000)}, 1000, 0},
		{Options{UDP: true}, 0, 24},
		{Options{UDP: true, Fast: true, TopPorts: ptr(500)}, 0, 24},
		{Options{UDP: true, TopPorts: ptr(50)}, 0, 50},
		{Options{TCP: true, TopPorts: ptr(100000)}, 65535, 0},
	} {
		got := parse(t, c.o)
		if len(got.TCP) != c.tcp || len(got.UDP) != c.udp {
			t.Errorf("Parse(%+v) = %d tcp %d udp, want %d %d", c.o, len(got.TCP), len(got.UDP), c.tcp, c.udp)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, spec := range []string{"0", "70000", "10-5", "abc", "1-2-3", "99999999999999999999", "_1", "1__0"} {
		if got, err := Parse(Options{Spec: spec, TCP: true}); err == nil {
			t.Errorf("Parse(%q) = %v, want an error", spec, got)
		}
	}
}

func ptr(n int) *int { return &n }

func TestTopPortsBelowOne(t *testing.T) {
	for _, n := range []int{0, -5} {
		if _, err := Parse(Options{TCP: true, TopPorts: ptr(n)}); err == nil {
			t.Errorf("--top-ports %d was accepted", n)
		}
	}
}

func TestService(t *testing.T) {
	for port, want := range map[int]string{22: "ssh", 80: "http", 6379: "redis"} {
		if got := Service(port, "tcp"); got != want {
			t.Errorf("Service(%d) = %q, want %q", port, got, want)
		}
	}
	if got := Service(53, "udp"); got != "domain" {
		t.Errorf("Service(53/udp) = %q", got)
	}
}

func TestParseServices(t *testing.T) {
	got := parseServices(strings.NewReader("# c\nfoo 7/tcp bar # x\nsecond 7/tcp\nfoo 7/udp\nbad line\n"))
	want := map[key]string{{7, "tcp"}: "foo", {7, "udp"}: "foo"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
