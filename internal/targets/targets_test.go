package targets

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func ips(t *testing.T, found []Target, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range found {
		out = append(out, f.IP)
	}
	return out
}

func TestCIDRSizes(t *testing.T) {
	for spec, want := range map[string]int{
		"192.168.1.0/24": 254, "10.0.0.5/32": 1, "10.0.0.0/31": 2, "10.0.0.9/255.255.255.0": 254,
		"10.0.0.9/0.0.0.255": 254, "2001:db8::/126": 4, "10.0.0.0/16": 65534,
	} {
		found, err := Expand(spec)
		if got := len(ips(t, found, err)); got != want {
			t.Errorf("Expand(%q) gave %d, want %d", spec, got, want)
		}
	}
}

func TestOctetRanges(t *testing.T) {
	found, err := Expand("10.0.0-1.1,3")
	want := []string{"10.0.0.1", "10.0.0.3", "10.0.1.1", "10.0.1.3"}
	if got := ips(t, found, err); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestRejected(t *testing.T) {
	for _, spec := range []string{
		"10.0.0.300-301", "2001:db8::/64", "10.0.0.0/8", "0-255.0-255.0-255.1",
		"10.0.0.0/33", "10.0.0.0/24/1", "10.0.0.0/", "10.0.0.1-.1",
	} {
		if found, err := Expand(spec); err == nil {
			t.Errorf("Expand(%q) = %d targets, want an error", spec, len(found))
		}
	}
}

func TestHostnameAndComment(t *testing.T) {
	old := lookupHost
	defer func() { lookupHost = old }()
	lookupHost = func(name string) ([]string, error) {
		if name == "box" {
			return []string{"10.9.9.9", "10.9.9.8"}, nil
		}
		return nil, errors.New("no such host")
	}
	found, err := Expand(" box ")
	if err != nil || !reflect.DeepEqual(found, []Target{{"box", "10.9.9.9"}}) {
		t.Errorf("got %v %v", found, err)
	}
	if _, err := Expand("nope"); err == nil || !strings.Contains(err.Error(), "Failed to resolve target 'nope'") {
		t.Errorf("got %v", err)
	}
	if found, err := Expand("# note"); err != nil || len(found) != 0 {
		t.Errorf("got %v %v", found, err)
	}
}

func TestExclude(t *testing.T) {
	found, err := Collect([]string{"10.0.0.1", "192.168.1.1"}, []string{"10.0.0.0/8"})
	if got := ips(t, found, err); !reflect.DeepEqual(got, []string{"192.168.1.1"}) {
		t.Errorf("large exclude: got %v", got)
	}
	found, err = Collect([]string{"10.0.0.1-3", "10.0.0.2"}, []string{"10.0.0.1"})
	if got := ips(t, found, err); !reflect.DeepEqual(got, []string{"10.0.0.2", "10.0.0.3"}) {
		t.Errorf("single exclude: got %v", got)
	}
}

func TestTotalIsCapped(t *testing.T) {
	_, err := Collect([]string{"10.0.0.0/16", "10.1.0.0/16"}, nil)
	if err == nil || !strings.Contains(err.Error(), "Too many targets") {
		t.Errorf("got %v", err)
	}
}
