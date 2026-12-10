//go:build !linux

package scan

import "net"

func enlargeReceiveBuffer(conn *net.IPConn, size int) error {
	return conn.SetReadBuffer(size)
}
