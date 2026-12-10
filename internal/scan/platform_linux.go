package scan

import (
	"net"
	"syscall"
)

// enlargeReceiveBuffer asks for a large buffer; as root, SO_RCVBUFFORCE may exceed the
// system limit.
func enlargeReceiveBuffer(conn *net.IPConn, size int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	forced := false
	if err := raw.Control(func(fd uintptr) {
		forced = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size) == nil
	}); err != nil {
		return err
	}
	if forced {
		return nil
	}
	return conn.SetReadBuffer(size)
}
