package core

import (
	"crypto/rand"
	"encoding/base64"
	"net"
	"strconv"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestShadowsocks2022InboundStarts(t *testing.T) {
	for cipher, keyLength := range map[string]int{
		"2022-blake3-aes-128-gcm": 16,
		"2022-blake3-aes-256-gcm": 32,
	} {
		t.Run(cipher, func(t *testing.T) {
			serverKey := make([]byte, keyLength)
			if _, err := rand.Read(serverKey); err != nil {
				t.Fatal(err)
			}
			info := &panel.NodeInfo{
				Id:   1,
				Type: "shadowsocks",
				Tag:  "[panel]-shadowsocks:1",
				Common: &panel.CommonNode{
					Protocol:   "shadowsocks",
					ListenIP:   "127.0.0.1",
					ServerPort: freePort(t),
					Cipher:     cipher,
					ServerKey:  base64.StdEncoding.EncodeToString(serverKey),
				},
			}
			v := startCore(t, info)
			if err := v.AddNode(info.Tag, info); err != nil {
				t.Fatal(err)
			}
			added, err := v.AddUsers(&AddUsersParams{
				Tag:      info.Tag,
				NodeInfo: info,
				Users:    []panel.UserInfo{{Id: 1, Uuid: "6f6b1f2e-53a1-4d1c-9d57-6d0c1d5c1a01"}},
			})
			if err != nil || added != 1 {
				t.Fatalf("added %d users, err %v", added, err)
			}
			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(info.Common.ServerPort)))
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		})
	}
}
