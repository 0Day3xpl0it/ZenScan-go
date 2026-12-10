package scan

import (
	"context"
	"errors"
	"syscall"
	"time"
)

// Windows reports socket errors with its own numbers, which Go does not map to the
// portable names. The numbers do not collide with any Unix error.
const (
	windowsRefused     = syscall.Errno(1225)  // ERROR_CONNECTION_REFUSED
	windowsPortUnreach = syscall.Errno(1234)  // ERROR_PORT_UNREACHABLE
	wsaTooManyFiles    = syscall.Errno(10024) // WSAEMFILE
	wsaMessageSize     = syscall.Errno(10040) // WSAEMSGSIZE
	wsaConnReset       = syscall.Errno(10054) // WSAECONNRESET
	wsaNoBuffers       = syscall.Errno(10055) // WSAENOBUFS
	wsaConnRefused     = syscall.Errno(10061) // WSAECONNREFUSED
)

func isAny(err error, codes ...syscall.Errno) bool {
	for _, code := range codes {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

func isRefused(err error) bool {
	return isAny(err, syscall.ECONNREFUSED, windowsRefused, wsaConnRefused)
}

// isUnreachablePort covers the ways an ICMP port-unreachable reaches a UDP socket.
func isUnreachablePort(err error) bool {
	return isRefused(err) || isAny(err, syscall.ECONNRESET, wsaConnReset, windowsPortUnreach)
}

// isLocal reports errors that say this computer ran out of something. They tell us
// nothing about the target.
func isLocal(err error) bool {
	return isAny(err, syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, wsaTooManyFiles, wsaNoBuffers)
}

const localRetries = 5

// retryLocal runs operation again, with a growing pause, while a local resource is short.
func retryLocal(ctx context.Context, operation func() error) error {
	for attempt := 1; attempt < localRetries; attempt++ {
		err := operation()
		if err == nil || !isLocal(err) {
			return err
		}
		if err := sleep(ctx, time.Duration(attempt)*100*time.Millisecond); err != nil {
			return err
		}
	}
	return operation()
}

// pythonErrno is the number Python reports for a socket error: on Windows it turns a few
// Winsock codes into the ordinary errno, and the reports should agree.
func pythonErrno(code syscall.Errno) int {
	switch code {
	case 10004, 10009, 10013, 10014, 10022, 10024:
		return int(code) - 10000
	}
	return int(code)
}
