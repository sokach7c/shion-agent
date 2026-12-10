package dispatcher

import (
	"testing"

	"github.com/xtls/xray-core/features/routing"
)

func TestPolicyDispatcherUsesRoutingFeature(t *testing.T) {
	if Type() != routing.DispatcherType() {
		t.Fatal("policy dispatcher would not receive core traffic")
	}
}
