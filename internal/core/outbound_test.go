package core

import (
	"net/netip"
	"testing"
)

func TestOutboundBlockNames(t *testing.T) {
	for table, want := range map[string]OutboundBlock{
		"kyuu_block_198_51_100_7":            {Addr: netip.MustParseAddr("198.51.100.7")},
		"kyuu_block_198_51_100_7_4444_tcp":   {Addr: netip.MustParseAddr("198.51.100.7"), Port: 4444, Proto: "tcp"},
		"kyuu_block_2001_db8_77__1_5":        {Addr: netip.MustParseAddr("2001:db8:77::1:5")},
		"kyuu_block_2001_db8_77__5_4444_udp": {Addr: netip.MustParseAddr("2001:db8:77::5"), Port: 4444, Proto: "udp"},
	} {
		if got, ok := ParseOutboundBlock(table); !ok || got != want {
			t.Errorf("%s = %+v, %v, want %+v", table, got, ok, want)
		}
		if got := want.Table(); got != table {
			t.Errorf("name of %+v = %s, want %s", want, got, table)
		}
	}
	for _, table := range []string{"filter", "kyuu_close_5432_tcp", "kyuu_block_", "kyuu_block_4444_tcp"} {
		if got, ok := ParseOutboundBlock(table); ok {
			t.Errorf("%s = %+v, want nothing", table, got)
		}
	}
}

func TestOutboundBlockCovers(t *testing.T) {
	port := OutboundBlock{Addr: netip.MustParseAddr("198.51.100.7"), Port: 4444, Proto: "tcp"}
	whole := OutboundBlock{Addr: port.Addr}
	for _, tc := range []struct {
		block OutboundBlock
		addr  string
		port  int
		proto string
		want  bool
	}{
		{port, "198.51.100.7", 4444, "tcp", true},
		{port, "::ffff:198.51.100.7", 4444, "tcp", true},
		{port, "198.51.100.7", 443, "tcp", false},
		{port, "198.51.100.7", 4444, "udp", false},
		{port, "198.51.100.8", 4444, "tcp", false},
		{whole, "198.51.100.7", 443, "udp", true},
		{whole, "", 443, "tcp", false},
	} {
		if got := tc.block.Covers(tc.addr, tc.port, tc.proto); got != tc.want {
			t.Errorf("%+v covers %s %d/%s = %v, want %v", tc.block, tc.addr, tc.port, tc.proto, got, tc.want)
		}
	}
}
