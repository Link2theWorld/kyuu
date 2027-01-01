//go:build !linux

package dashboard

import "net"

func tcpState(net.Conn) uint8 { return tcpUnknown }
