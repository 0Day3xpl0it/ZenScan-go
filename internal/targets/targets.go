package targets

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

// Max is the largest number of addresses one run may cover.
const Max = 65536

// Target is one address to scan and the name it was given as.
type Target struct {
	Display, IP string
}

// lookupHost resolves names; tests replace it. net.LookupHost would give hosts-file entries
// in file order; LookupIPAddr sorts them as the system resolver, and so Python, does.
var lookupHost = func(name string) ([]string, error) {
	found, err := net.DefaultResolver.LookupIPAddr(context.Background(), name)
	addresses := make([]string, len(found))
	for i := range found {
		addresses[i] = found[i].String()
	}
	return addresses, err
}

var octetPattern = regexp.MustCompile(`^[0-9,\-]+$`)

// Expand turns one specification into targets: an IPv4 or IPv6 address, a CIDR block,
// an IPv4 octet range such as 192.168.1-3.10,20-25, or a hostname.
func Expand(spec string) ([]Target, error) {
	spec = text.Strip(spec)
	if spec == "" || strings.HasPrefix(spec, "#") {
		return nil, nil
	}
	if strings.Contains(spec, "/") {
		return expandCIDR(spec)
	}
	if addr, err := netip.ParseAddr(spec); err == nil {
		return []Target{{spec, addr.String()}}, nil
	}
	if octets := strings.Split(spec, "."); len(octets) == 4 && allMatch(octets) {
		return expandOctets(spec, octets)
	}
	found, err := lookupHost(spec)
	if err != nil {
		return nil, fmt.Errorf("Failed to resolve target '%s': %w", spec, err)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("Unable to parse target '%s'", spec)
	}
	return []Target{{spec, found[0]}}, nil
}

func allMatch(octets []string) bool {
	for _, o := range octets {
		if !octetPattern.MatchString(o) {
			return false
		}
	}
	return true
}

func sizeError(spec, count string) error {
	return fmt.Errorf("Target '%s' covers %s addresses; the limit is %d", spec, count, Max)
}

// parseNetwork reads "address/prefix". As in Python, an IPv4 prefix may also be written
// as a netmask or host mask, and host bits in the address are ignored.
func parseNetwork(spec string) (netip.Prefix, error) {
	bad := fmt.Errorf("'%s' does not appear to be an IPv4 or IPv6 network", spec)
	address, suffix, _ := strings.Cut(spec, "/")
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return netip.Prefix{}, bad
	}
	bits := -1
	if suffix != "" && strings.Trim(suffix, "0123456789") == "" {
		if n, err := strconv.Atoi(suffix); err == nil && n <= addr.BitLen() {
			bits = n
		}
	} else if addr.Is4() {
		bits = maskBits(suffix)
	}
	if bits < 0 {
		return netip.Prefix{}, bad
	}
	return netip.PrefixFrom(addr.WithZone(""), bits).Masked(), nil
}

// maskBits returns the prefix length of a netmask or host mask, or -1.
func maskBits(suffix string) int {
	mask, err := netip.ParseAddr(suffix)
	if err != nil || !mask.Is4() {
		return -1
	}
	raw := mask.As4()
	if ones, size := net.IPv4Mask(raw[0], raw[1], raw[2], raw[3]).Size(); size == 32 {
		return ones
	}
	if ones, size := net.IPv4Mask(^raw[0], ^raw[1], ^raw[2], ^raw[3]).Size(); size == 32 {
		return ones
	}
	return -1
}

func expandCIDR(spec string) ([]Target, error) {
	network, err := parseNetwork(spec)
	if err != nil {
		return nil, err
	}
	count := new(big.Int).Lsh(big.NewInt(1), uint(network.Addr().BitLen()-network.Bits()))
	if count.Cmp(big.NewInt(Max)) > 0 {
		return nil, sizeError(spec, count.String())
	}
	n := int(count.Int64())
	first, last := 0, n
	if network.Addr().Is4() && network.Bits() <= 30 {
		first, last = 1, n-1 // leave out the network and broadcast addresses
	}
	out := make([]Target, 0, last-first)
	addr := network.Addr()
	for i := 0; i < last; i, addr = i+1, addr.Next() {
		if i >= first {
			out = append(out, Target{addr.String(), addr.String()})
		}
	}
	return out, nil
}

func expandOctet(expr string) ([]int, error) {
	var values []int
	for _, part := range strings.Split(expr, ",") {
		part = text.Strip(part)
		if part == "" {
			continue
		}
		lowText, highText, isRange := strings.Cut(part, "-")
		if !isRange {
			highText = lowText
		}
		low, err := ports.Int(lowText)
		if err != nil {
			return nil, err
		}
		high, err := ports.Int(highText)
		if err != nil {
			return nil, err
		}
		if low < 0 || low > high || high > 255 {
			if isRange {
				return nil, fmt.Errorf("Invalid IPv4 octet range: %s", part)
			}
			return nil, fmt.Errorf("Invalid IPv4 octet: %s", part)
		}
		for v := low; v <= high; v++ {
			values = append(values, v)
		}
		if len(values) > Max*4 {
			return nil, sizeError(expr, strconv.Itoa(len(values)))
		}
	}
	return values, nil
}

func expandOctets(spec string, octets []string) ([]Target, error) {
	var parts [4][]int
	for i, o := range octets {
		values, err := expandOctet(o)
		if err != nil {
			return nil, err
		}
		parts[i] = values
	}
	count := big.NewInt(1)
	for _, p := range parts {
		count.Mul(count, big.NewInt(int64(len(p))))
	}
	if count.Cmp(big.NewInt(Max)) > 0 {
		return nil, sizeError(spec, count.String())
	}
	out := make([]Target, 0, count.Int64())
	for _, a := range parts[0] {
		for _, b := range parts[1] {
			for _, c := range parts[2] {
				for _, d := range parts[3] {
					ip := fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
					out = append(out, Target{ip, ip})
				}
			}
		}
	}
	return out, nil
}

// exclusion returns a test for excluded addresses. CIDR blocks are matched, not expanded.
func exclusion(specs []string) (func(ip string) bool, error) {
	var networks []netip.Prefix
	addresses := map[string]bool{}
	for _, spec := range specs {
		spec = text.Strip(spec)
		if strings.Contains(spec, "/") {
			network, err := parseNetwork(spec)
			if err != nil {
				return nil, err
			}
			networks = append(networks, network)
			continue
		}
		found, err := Expand(spec)
		if err != nil {
			return nil, err
		}
		for _, t := range found {
			addresses[t.IP] = true
		}
	}
	return func(ip string) bool {
		if addresses[ip] {
			return true
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		for _, network := range networks {
			if network.Contains(addr.WithZone("")) {
				return true
			}
		}
		return false
	}, nil
}

// Collect expands every specification, dropping exclusions and duplicates, within Max.
func Collect(specs, exclude []string) ([]Target, error) {
	excluded, err := exclusion(exclude)
	if err != nil {
		return nil, err
	}
	var out []Target
	seen := map[string]bool{}
	for _, spec := range specs {
		found, err := Expand(spec)
		if err != nil {
			return nil, err
		}
		for _, t := range found {
			if seen[t.IP] || excluded(t.IP) {
				continue
			}
			seen[t.IP] = true
			out = append(out, t)
			if len(out) > Max {
				return nil, fmt.Errorf("Too many targets; the limit is %d", Max)
			}
		}
	}
	return out, nil
}
