package core

// InternetRanges are the addresses of the internet as the Windows firewall writes them: every address that a packet
// can come from, without loopback, link-local and private networks (RFC 1918, and RFC 6598 as Tailscale uses it).
var InternetRanges = []string{
	"1.0.0.0-9.255.255.255", "11.0.0.0-100.63.255.255", "100.128.0.0-126.255.255.255", "128.0.0.0-169.253.255.255",
	"169.255.0.0-172.15.255.255", "172.32.0.0-192.167.255.255", "192.169.0.0-223.255.255.255", "2000::/3",
}
