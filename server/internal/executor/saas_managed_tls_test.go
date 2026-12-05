package executor

import (
	"context"
	"net/netip"
	"opsview/internal/saasintegration"
	"testing"
)

type saasAddresses []netip.Addr

func (addresses saasAddresses) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if network != "ip" || host != "registered.example." {
		return nil, nil
	}
	return append([]netip.Addr(nil), addresses...), nil
}

func TestSaaSIngressDNSRequiresEveryAnswerBeOnNode(t *testing.T) {
	ipv4 := netip.MustParseAddr("192.0.2.62")
	ipv6 := netip.MustParseAddr("2001:db8::62")
	loopback := netip.MustParseAddr("127.0.0.1")
	approved := []netip.Addr{ipv4, ipv6}
	if got, err := saasintegration.VerifyIngressDNS(t.Context(), saasAddresses{ipv6, ipv4}, "registered.example", approved); err != nil || len(got) != 2 {
		t.Fatalf("valid dual-stack registration was refused: %v", err)
	}
	for _, bad := range []saasAddresses{{}, {ipv4, loopback}, {ipv4, ipv4}, {netip.MustParseAddr("198.51.100.60")}} {
		if _, err := saasintegration.VerifyIngressDNS(t.Context(), bad, "registered.example", approved); err == nil {
			t.Fatalf("changed DNS was accepted: %v", bad)
		}
	}
	for _, value := range []string{"127.0.0.1", "169.254.169.254", "100.64.1.1", "192.168.1.10", "fd00::1"} {
		ip := netip.MustParseAddr(value)
		if _, err := saasintegration.VerifyIngressDNS(t.Context(), saasAddresses{ip}, "registered.example", []netip.Addr{ip}); err == nil {
			t.Fatalf("non-public address %s was accepted for public verification", value)
		}
	}
}
