package geodata

import (
	"net/netip"
	"testing"
)

func TestPublicDownloadCannotRedirectIntoPrivateNetworks(t *testing.T) {
	for _, destination := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"} {
		p := &downloadPolicy{}
		if err := p.check([]netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
			t.Fatal(err)
		}
		if err := p.check([]netip.Addr{netip.MustParseAddr(destination)}); err == nil {
			t.Fatal("private redirect accepted", destination)
		}
	}
	private := &downloadPolicy{}
	if err := private.check([]netip.Addr{netip.MustParseAddr("127.0.0.1")}); err != nil {
		t.Fatal("explicit private source blocked", err)
	}
}
