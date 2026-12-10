package scan

import (
	"net"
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
