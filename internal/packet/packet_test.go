package packet

import (
	"encoding/hex"
	"net/netip"
	"testing"
)

func TestChecksumKnownVector(t *testing.T) {
	data, _ := hex.DecodeString("0001f203f4f5f6f7")
	if got := Checksum(data); got != 0x220d {
		t.Errorf("got %#x", got)
	}
}

func TestTCPSegmentChecksumVerifies(t *testing.T) {
	from, to := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	segment, err := TCPSegment(from, to, 40000, 80, SYN, 7)
	if err != nil || len(segment) != 24 {
		t.Fatalf("len %d, %v", len(segment), err)
	}
	if got := Checksum(append(pseudoHeader(from, to, len(segment)), segment...)); got != 0 {
		t.Errorf("checksum does not verify: %#x", got)
	}
	if segment, err = TCPSegment(from, to, 1, 2, FIN, 0); err != nil || len(segment) != 20 {
		t.Errorf("FIN: len %d, %v", len(segment), err)
	}
	if _, err = TCPSegment(netip.MustParseAddr("::1"), to, 1, 2, SYN, 0); err == nil {
		t.Error("IPv6 was accepted")
	}
}

func TestICMPEcho(t *testing.T) {
	message := ICMPEcho(0x1234, 1, []byte("zenscan-ping"))
	if message[0] != 8 || message[4] != 0x12 || message[5] != 0x34 || Checksum(message) != 0 {
		t.Errorf("got %x", message)
	}
	reply := append([]byte{0}, message[1:]...)
	if !IsEchoReply(reply, 0x1234) || IsEchoReply(message, 0x1234) || IsEchoReply(reply, 1) {
		t.Error("echo reply detection is wrong")
	}
}

func TestParseTCPReply(t *testing.T) {
	data := make([]byte, 44)
	data[0], data[8] = 0x46, 64 // header length 24 bytes
	copy(data[24:], []byte{0, 80, 0x9c, 0x40})
	data[37], data[39] = SYN|ACK, 9
	got, ok := ParseTCPReply(data)
	want := TCPReply{SourcePort: 80, TargetPort: 40000, Flags: SYN | ACK, Window: 9, TTL: 64}
	if !ok || got != want {
		t.Errorf("got %+v %v", got, ok)
	}
	for _, bad := range [][]byte{nil, data[:39], append([]byte{0x4f}, data[1:]...)} {
		if _, ok := ParseTCPReply(bad); ok {
			t.Errorf("accepted %d bytes", len(bad))
		}
	}
}
