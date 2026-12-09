package ad

import (
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func TestLDAPMessageSizeIsCapped(t *testing.T) {
	if ber.MaxPacketLengthBytes != maxLDAPMessageBytes {
		t.Fatalf("ber.MaxPacketLengthBytes = %d, want %d", ber.MaxPacketLengthBytes, maxLDAPMessageBytes)
	}
}
