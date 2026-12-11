//go:build !windows

package scan

import "syscall"

// dialControl is not needed outside Windows.
var dialControl func(network, address string, c syscall.RawConn) error

// delayedRefusals: other systems report a refused connection at once.
func delayedRefusals() bool { return false }
