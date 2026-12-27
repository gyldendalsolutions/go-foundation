package httpserver

import (
	"net/http"
	"net/netip"
	"strings"
)

// Addresses that providers share between customers (RFC 6598), and AWS
// clusters use for pods. netip does not count them as private.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// ClientAddr is the address the request came from: the last public one in
// X-Forwarded-For, or else the connection's. It is the zero Addr when that
// cannot be read.
//
// Each proxy adds the address it was called from at the end, so the last public
// one is what our load balancer saw; private ones after it are our own proxies.
// Anything before it is the client's own claim, and must not be trusted. With a
// CDN in front of the load balancer it is the CDN's address.
func ClientAddr(r *http.Request) netip.Addr {
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		if addr := parseAddr(strings.TrimSpace(forwarded[i])); addr.IsGlobalUnicast() && !addr.IsPrivate() &&
			!sharedAddresses.Contains(addr) {
			return addr
		}
	}
	return parseAddr(r.RemoteAddr)
}

func clientAddrText(r *http.Request) string {
	if addr := ClientAddr(r); addr.IsValid() {
		return addr.String()
	}
	return ""
}

// parseAddr reads an address with or without a port.
func parseAddr(text string) netip.Addr {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		withPort, err := netip.ParseAddrPort(text)
		if err != nil {
			return netip.Addr{}
		}
		addr = withPort.Addr()
	}
	return addr.Unmap().WithZone("")
}
