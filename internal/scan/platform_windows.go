package scan

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

func privileged() bool { return false }

var isUserAnAdmin = syscall.NewLazyDLL("shell32.dll").NewProc("IsUserAnAdmin")

func icmpCapable() bool {
	result, _, _ := isUserAnAdmin.Call()
	return result != 0
}

func descriptorCap(wanted int) int { return wanted }

// reportUnreachable turns on SIO_UDP_CONNRESET, so that an ICMP port-unreachable is
// reported on the socket. Go switches it off for UDP sockets.
func reportUnreachable(conn net.Conn) {
	const sioUDPConnReset = 0x9800000c
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		enable := uint32(1)
		var returned uint32
		syscall.WSAIoctl(syscall.Handle(fd), sioUDPConnReset, (*byte)(unsafe.Pointer(&enable)), 4,
			nil, 0, &returned, nil, 0)
	})
}

var getNameInfo = syscall.NewLazyDLL("ws2_32.dll").NewProc("GetNameInfoW")

// lookupName asks Windows for the name of an address, as Python's gethostbyaddr does.
// Unlike net.LookupAddr it also answers from NetBIOS, mDNS and the computer's own name.
func lookupName(ip string) ([]string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	// Make sure Winsock is started
	if _, err := net.LookupPort("tcp", "http"); err != nil {
		return nil, err
	}
	var socket [28]byte // sockaddr_in or sockaddr_in6; the port stays zero
	length := 16
	if addr.Is4() {
		socket[0] = syscall.AF_INET
		raw := addr.As4()
		copy(socket[4:], raw[:])
	} else {
		socket[0] = syscall.AF_INET6
		raw := addr.As16()
		copy(socket[8:], raw[:])
		length = len(socket)
	}
	var host [1025]uint16
	const nameRequired = 0x04 // fail rather than return the address itself
	result, _, _ := getNameInfo.Call(uintptr(unsafe.Pointer(&socket[0])), uintptr(length),
		uintptr(unsafe.Pointer(&host[0])), uintptr(len(host)), 0, 0, nameRequired)
	if result != 0 {
		return nil, syscall.Errno(result)
	}
	return []string{syscall.UTF16ToString(host[:])}, nil
}
