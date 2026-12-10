package scan

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0Day3xpl0it/ZenScan-go/internal/packet"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/testserv"
	"github.com/0Day3xpl0it/ZenScan-go/internal/timing"
)

// fakeRaw answers every probe at once with the given TCP flags.
type fakeRaw struct {
	flags              byte
	replies            chan []byte
	sent, read         atomic.Int64
	readBeforeLastSend atomic.Int64
}

func (f *fakeRaw) Send(segment []byte, to netip.Addr) error {
	f.sent.Add(1)
	f.readBeforeLastSend.Store(f.read.Load())
	reply := make([]byte, 40)
	reply[0], reply[8] = 0x45, 64
	copy(reply[20:], segment[2:4]) // swap the ports
	copy(reply[22:], segment[0:2])
	reply[33] = f.flags
	binary.BigEndian.PutUint16(reply[34:], 1024)
	f.replies <- reply
	return nil
}

func (f *fakeRaw) Receive(buffer []byte, deadline time.Time) (int, netip.Addr, error) {
	select {
	case reply := <-f.replies:
		f.read.Add(1)
		return copy(buffer, reply), netip.MustParseAddr("127.0.0.1"), nil
	case <-time.After(time.Until(deadline)):
		return 0, netip.Addr{}, os.ErrDeadlineExceeded
	}
}

func (f *fakeRaw) Close() error { return nil }

func fakeScan(t *testing.T, scanType, flags byte, config Config, list []int) (*fakeRaw, []string) {
	t.Helper()
	old := sourceAddress
	sourceAddress = func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	t.Cleanup(func() { sourceAddress = old })
	s := newScanner(t, config)
	s.config.ScanType = scanType
	if config.ScanDelay != nil {
		s.profile.ScanDelay = time.Duration(*config.ScanDelay * float64(time.Second)) // newScanner replaced the profile
	}
	fake := &fakeRaw{flags: flags, replies: make(chan []byte, 1000)}
	s.openRaw = func() (rawConn, error) { return fake, nil }
	estimate := timing.NewRTT(timing.Profiles[5])
	results, err := s.scanRaw(context.Background(), "127.0.0.1", list, estimate)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range results {
		got = append(got, r.State)
	}
	return fake, got
}

func TestRawReplyStates(t *testing.T) {
	for _, c := range []struct {
		scanType, flags byte
		want            string
	}{
		{'S', packet.SYN | packet.ACK, "open"}, {'S', packet.RST | packet.ACK, "closed"},
		{'F', packet.RST | packet.ACK, "closed"}, {'A', packet.RST, "unfiltered"},
		{'W', packet.RST, "open"}, {'F', packet.ACK, "open|filtered"}, {'S', packet.ACK, "filtered"},
	} {
		_, got := fakeScan(t, c.scanType, c.flags, Config{}, []int{22, 80})
		if !slices.Equal(got, []string{c.want, c.want}) {
			t.Errorf("-s%c flags %#x: got %v, want %s", c.scanType, c.flags, got, c.want)
		}
	}
}

func TestRawRepliesAreReadWhileSending(t *testing.T) {
	list := make([]int, 40)
	for i := range list {
		list[i] = i + 1
	}
	delay := 0.01
	fake, got := fakeScan(t, 'S', packet.SYN|packet.ACK, Config{ScanDelay: &delay}, list)
	if len(got) != 40 || fake.sent.Load() != 40 {
		t.Fatalf("%d results, %d sent", len(got), fake.sent.Load())
	}
	if fake.readBeforeLastSend.Load() == 0 {
		t.Error("no reply was read until every probe had been sent")
	}
}

func TestRawProbesObeyTheRateLimit(t *testing.T) {
	start := time.Now()
	fake, _ := fakeScan(t, 'S', packet.SYN|packet.ACK, Config{MaxRate: 20}, make([]int, 30))
	if took := time.Since(start); took < 350*time.Millisecond || fake.sent.Load() != 30 {
		t.Errorf("30 probes at 20/s: %d sent in %v", fake.sent.Load(), took)
	}
}

// The real thing, against this machine. CI runs it as root on Linux.
func TestRealRawScanOfManyPorts(t *testing.T) {
	if !rawSupported || !isPrivileged() {
		t.Skip("needs Linux and root")
	}
	listener := testserv.TCP(t, "http")
	list := []int{listener}
	for port := 1; port <= 5000; port++ {
		if port != listener {
			list = append(list, port)
		}
	}
	for scanType, openState := range map[byte]string{'S': "open", 'F': "open|filtered"} {
		s, err := New(Config{ScanType: scanType, Timing: 3, SkipDiscovery: true, NoDNS: true})
		if err != nil {
			t.Fatal(err)
		}
		hosts, err := s.Run(context.Background(), local("127.0.0.1"), ports.List{TCP: list})
		if err != nil || hosts[0].Status != "up" {
			t.Fatalf("%+v %v", hosts, err)
		}
		got := states(hosts[0])
		if got[listener] != openState {
			t.Errorf("-s%c: listener is %s", scanType, got[listener])
		}
		if scanType == 'S' {
			for port, state := range got {
				if state == "filtered" {
					t.Fatalf("a reply was lost: port %d", port)
				}
			}
		}
	}
}
