//go:build unix

package scan

import (
	"net"
	"os"
	"syscall"
)

func privileged() bool { return os.Geteuid() == 0 }

func icmpCapable() bool { return privileged() }

// descriptorCap lowers the connection budget to what the open-file limit allows.
func descriptorCap(wanted int) int {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return wanted
	}
	return capFor(wanted, uint64(limit.Cur))
}

// Unix reports ICMP port-unreachable on a connected UDP socket without being asked.
func reportUnreachable(net.Conn) {}

func lookupName(ip string) ([]string, error) { return net.LookupAddr(ip) }
