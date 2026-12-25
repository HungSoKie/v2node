package core

import (
	"context"
	"path/filepath"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
)

// Clients that stay connected while a user is suspended are still matched to
// the old user object, so adding the user back must bring that object to life.
func TestReaddedUserKeepsObject(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	writeTestCert(t, certFile, keyFile, "test")
	cert := &panel.CertInfo{CertMode: "file", CertFile: certFile, KeyFile: keyFile}

	nodes := map[string]*panel.NodeInfo{
		"shadowsocks": {Common: &panel.CommonNode{Cipher: "aes-128-gcm"}},
		"hysteria2":   {Security: panel.Tls, Common: &panel.CommonNode{CertInfo: cert}},
		"tuic":        {Security: panel.Tls, Common: &panel.CommonNode{CertInfo: cert, CongestionControl: "bbr"}},
	}
	for protocol, info := range nodes {
		t.Run(protocol, func(t *testing.T) {
			info.Id, info.Type, info.Tag = 1, protocol, "[panel]-"+protocol+":1"
			info.Common.Protocol, info.Common.ListenIP, info.Common.ServerPort = protocol, "127.0.0.1", freePort(t)
			v := startCore(t, info)
			if err := v.AddNode(info.Tag, info); err != nil {
				t.Fatal(err)
			}
			users := []panel.UserInfo{{Id: 7, Uuid: "6f6b1f2e-53a1-4d1c-9d57-6d0c1d5c1a01"}}
			params := &AddUsersParams{Tag: info.Tag, NodeInfo: info, Users: users}
			if _, err := v.AddUsers(params); err != nil {
				t.Fatal(err)
			}
			manager, err := v.GetUserManager(info.Tag)
			if err != nil {
				t.Fatal(err)
			}
			email := format.UserTag(info.Tag, users[0].Uuid)
			first := manager.GetUser(context.Background(), email)
			accountErr := func() error {
				switch a := first.Account.(type) {
				case *shadowsocks.MemoryAccount:
					return a.Ctx.Err()
				case *hyaccount.MemoryAccount:
					return a.Ctx.Err()
				}
				return nil
			}

			for range 2 {
				if err := v.DelUsers(users, info.Tag, info); err != nil {
					t.Fatal(err)
				}
				if manager.GetUser(context.Background(), email) != nil {
					t.Fatal("user was not removed")
				}
				if protocol != "tuic" && accountErr() == nil {
					t.Fatal("connections of the removed user were not canceled")
				}
				if _, err := v.AddUsers(params); err != nil {
					t.Fatal(err)
				}
				if manager.GetUser(context.Background(), email) != first {
					t.Fatal("user was added back as a new object")
				}
				if err := accountErr(); err != nil {
					t.Fatalf("user is still canceled: %v", err)
				}
			}
			if len(v.users.removed) != 0 {
				t.Fatal("active user is still listed as removed")
			}
		})
	}
}

// All nodes of a process sync at the same time. When one of them triggers a
// reload, the core is closed while the others may still apply their user lists.
func TestLateSyncAfterClose(t *testing.T) {
	info := &panel.NodeInfo{Id: 1, Type: "shadowsocks", Tag: "[panel]-shadowsocks:1", Common: &panel.CommonNode{
		Protocol: "shadowsocks", ListenIP: "127.0.0.1", ServerPort: freePort(t), Cipher: "aes-128-gcm",
	}}
	v := startCore(t, info)
	if err := v.AddNode(info.Tag, info); err != nil {
		t.Fatal(err)
	}
	users := []panel.UserInfo{{Id: 7, Uuid: "6f6b1f2e-53a1-4d1c-9d57-6d0c1d5c1a01"}}
	params := &AddUsersParams{Tag: info.Tag, NodeInfo: info, Users: users}
	if _, err := v.AddUsers(params); err != nil {
		t.Fatal(err)
	}
	if err := v.DelNode(info.Tag); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	if err := v.DelUsers(users, info.Tag, info); err == nil {
		t.Error("users were deleted from a closed core")
	}
	if _, err := v.AddUsers(params); err == nil {
		t.Error("users were added to a closed core")
	}
	if _, err := v.DrainUserTrafficSlice(info.Tag, 0); err != nil {
		t.Error(err)
	}
	v.RestoreUserTrafficSlice(info.Tag, []panel.UserTraffic{{UID: 7, Email: "a", Upload: 1}})
}
