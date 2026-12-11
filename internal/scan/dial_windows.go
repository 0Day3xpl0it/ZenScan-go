package scan

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// sioTCPInitialRTO is the Winsock control code that sets how a connect retries its SYN.
const sioTCPInitialRTO = 0x98000011

// initialRTO is TCP_INITIAL_RTO_PARAMETERS.
type initialRTO struct {
	rtt                   uint16 // 0xFFFF: keep the default
	maxSynRetransmissions uint8  // 0xFE: send the SYN once
}

// noSynRetries tells Windows to try a connection once. Without it, Windows sends the SYN
// again after a reset and only reports "refused" about 2 seconds later, which holds every
// closed port up and distorts the round-trip estimates.
func noSynRetries(fd uintptr) error {
	params := initialRTO{rtt: 0xFFFF, maxSynRetransmissions: 0xFE}
	var returned uint32
	return syscall.WSAIoctl(syscall.Handle(fd), sioTCPInitialRTO, (*byte)(unsafe.Pointer(&params)),
		uint32(unsafe.Sizeof(params)), nil, 0, &returned, nil, 0)
}

// dialControl runs on each new TCP socket before it connects. A failure is ignored: the
// connect then behaves as before, and delayedRefusals has already said whether it will.
func dialControl(network, _ string, c syscall.RawConn) error {
	if network == "tcp" || network == "tcp4" || network == "tcp6" {
		c.Control(func(fd uintptr) { noSynRetries(fd) })
	}
	return nil
}

var errProbed = errors.New("probed")

// delayedRefusals reports whether a refused connection still takes seconds to be reported:
// true only when the system will not accept the setting above.
func delayedRefusals() bool {
	supported := false
	probe := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		c.Control(func(fd uintptr) { supported = noSynRetries(fd) == nil })
		return errProbed // stops the dial before anything is sent
	}}
	probe.Dial("tcp4", "127.0.0.1:1")
	return !supported
}
