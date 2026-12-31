package dashboard

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// tcpState returns the state of the end of KYUU of a connection.
func tcpState(c net.Conn) (state uint8) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return tcpUnknown
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return tcpClosed
	}
	if raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			state = info.State
		}
	}) != nil {
		return tcpClosed
	}
	return state
}
