package packet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// TCP flag bits.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
	URG = 0x20
)

const (
	protocolTCP = 6
	window      = 64240
	mss         = 1460
)

// Checksum is the Internet checksum of RFC 1071.
func Checksum(data []byte) uint16 {
	var total uint32
	for ; len(data) >= 2; data = data[2:] {
		total += uint32(binary.BigEndian.Uint16(data))
	}
	if len(data) == 1 {
		total += uint32(data[0]) << 8
	}
	for total>>16 != 0 {
		total = total&0xffff + total>>16
	}
	return ^uint16(total)
}

// TCPSegment builds an IPv4 TCP segment, checksummed over the pseudo-header.
// A SYN carries the maximum segment size option.
func TCPSegment(source, target netip.Addr, sourcePort, targetPort uint16, flags byte, sequence uint32) ([]byte, error) {
	if !source.Is4() || !target.Is4() {
		return nil, fmt.Errorf("raw packets need IPv4 addresses, got %s and %s", source, target)
	}
	length := 20
	if flags&SYN != 0 {
		length = 24
	}
	segment := make([]byte, length)
	binary.BigEndian.PutUint16(segment[0:], sourcePort)
	binary.BigEndian.PutUint16(segment[2:], targetPort)
	binary.BigEndian.PutUint32(segment[4:], sequence)
	segment[12] = byte(length/4) << 4
	segment[13] = flags
	binary.BigEndian.PutUint16(segment[14:], window)
	if flags&SYN != 0 {
		segment[20], segment[21] = 2, 4
		binary.BigEndian.PutUint16(segment[22:], mss)
	}
	binary.BigEndian.PutUint16(segment[16:], Checksum(append(pseudoHeader(source, target, length), segment...)))
	return segment, nil
}

func pseudoHeader(source, target netip.Addr, length int) []byte {
	from, to := source.As4(), target.As4()
	header := make([]byte, 12, 12+length)
	copy(header[0:], from[:])
	copy(header[4:], to[:])
	header[9] = protocolTCP
	binary.BigEndian.PutUint16(header[10:], uint16(length))
	return header
}

// ICMPEcho builds an ICMP echo request.
func ICMPEcho(identifier, sequence uint16, payload []byte) []byte {
	message := make([]byte, 8+len(payload))
	message[0] = 8
	binary.BigEndian.PutUint16(message[4:], identifier)
	binary.BigEndian.PutUint16(message[6:], sequence)
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:], Checksum(message))
	return message
}

// IsEchoReply reports whether an ICMP message answers our echo request.
func IsEchoReply(message []byte, identifier uint16) bool {
	return len(message) >= 8 && message[0] == 0 && binary.BigEndian.Uint16(message[4:]) == identifier
}

// TCPReply is what a received IPv4 packet says about one of our probes.
type TCPReply struct {
	SourcePort, TargetPort uint16 // as sent by the scanned host
	Flags                  byte
	Window                 uint16
	TTL                    int
}

// ParseTCPReply reads an IPv4 packet that includes its IP header.
func ParseTCPReply(data []byte) (TCPReply, bool) {
	if len(data) < 40 {
		return TCPReply{}, false
	}
	header := int(data[0]&0x0f) * 4
	if header < 20 || len(data) < header+20 {
		return TCPReply{}, false
	}
	tcp := data[header:]
	return TCPReply{
		SourcePort: binary.BigEndian.Uint16(tcp[0:]),
		TargetPort: binary.BigEndian.Uint16(tcp[2:]),
		Flags:      tcp[13],
		Window:     binary.BigEndian.Uint16(tcp[14:]),
		TTL:        int(data[8]),
	}, true
}
