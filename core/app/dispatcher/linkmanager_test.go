package dispatcher

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/tuic"
)

func TestUnregisterUserCancelsLinks(t *testing.T) {
	d := &DefaultDispatcher{}
	user := &protocol.MemoryUser{Email: "a", Account: &tuic.MemoryAccount{Password: "p"}}
	d.RegisterUser(user)
	writer, ok := d.trackLink(user, buf.Discard, nil)
	if !ok {
		t.Fatal("active user was refused")
	}
	manager := writer.(*ManagedWriter).manager
	if manager.ctx.Err() != nil {
		t.Fatal("canceled too early")
	}

	d.UnregisterUser(user.Email)
	if manager.ctx.Err() == nil {
		t.Fatal("link was not canceled")
	}
	if _, ok := d.trackLink(user, buf.Discard, nil); ok {
		t.Fatal("removed user was accepted")
	}

	d.RegisterUser(user)
	if _, ok := d.trackLink(user, buf.Discard, nil); !ok {
		t.Fatal("user that was added back was refused")
	}
}
