package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

// The list from the first request applies at once, later syncs replace it, an
// omitted segment keeps it, and only accepted addresses are reported.
func TestAliveListSync(t *testing.T) {
	config := map[string]any{
		"protocol":    "shadowsocks",
		"listen_ip":   "127.0.0.1",
		"server_port": freePort(t),
		"cipher":      "aes-128-gcm",
		"base_config": map[string]any{"push_interval": 3600, "pull_interval": 3600},
	}
	var alive any = map[string]any{"alive": map[string]int{"7": 1}, "ips": map[string][]string{"7": {"1.1.1.1"}}}
	var reported []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report struct {
			Alive map[string][]string `json:"alive"`
		}
		response := map[string]any{"message": "ok"}
		if json.NewDecoder(r.Body).Decode(&report) == nil {
			reported = report.Alive["7"]
		} else {
			response["config"] = config
			response["user"] = []map[string]any{{"id": 7, "uuid": testUUID, "device_limit": 1}}
		}
		if alive != nil {
			response["alivelist"] = alive
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	limiter.Init()
	retries := 0
	nodes := []conf.NodeConfig{{APIHost: server.URL, NodeID: 1, Key: testToken, Timeout: 5, RetryCount: &retries}}
	n, err := New(nodes)
	if err != nil {
		t.Fatal(err)
	}
	c := core.New(conf.New())
	c.ReloadCh = make(chan struct{}, 1)
	if err := c.Start(n.NodeInfos); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := n.Start(nodes, c); err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	node := n.controllers[0]
	expect := func(ip string, want bool) {
		t.Helper()
		if _, reject := node.limiter.CheckLimit(format.UserTag(node.tag, testUUID), ip, true); reject == want {
			t.Fatalf("connect from %s: accepted=%t, want %t", ip, !reject, want)
		}
	}
	sync := func(next any, wantReported ...string) {
		t.Helper()
		alive = next
		if err := node.unifiedSyncTask(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(reported, wantReported) {
			t.Fatalf("reported %v, want %v", reported, wantReported)
		}
	}

	expect("2.2.2.2", false)
	sync(nil) // unchanged, and the rejected address is not reported
	expect("2.2.2.2", false)
	sync(map[string]any{"alive": map[string]int{}, "ips": map[string]any{}})
	expect("2.2.2.2", true)
	expect("1.1.1.1", false)
	sync(nil, "2.2.2.2")
	sync(nil)
	// An older panel: count only.
	sync(map[string]any{"alive": map[string]int{"7": 1}})
	expect("3.3.3.3", false)
}
