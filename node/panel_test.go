package node

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/counter"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/core/app/dispatcher"
	"github.com/wyx2685/v2node/limiter"
	"github.com/xtls/xray-core/features/routing"
)

const (
	testUUID  = "6f6b1f2e-53a1-4d1c-9d57-6d0c1d5c1a01"
	testToken = "test-node-token"
)

// fakePanel serves the unified API and nodecert the way the real panel does.
type fakePanel struct {
	*httptest.Server
	mu       sync.Mutex
	config   map[string]any
	users    []map[string]any // sent when a node starts
	newUsers []map[string]any // sent with the answer to a report, if set
	fail     bool             // answer unified reports with 500
	traffic  []map[string]any // traffic segments of all reports
	accepted int              // number of those reports answered with 200
	certs    http.HandlerFunc
}

func newFakePanel(t *testing.T, config map[string]any) *fakePanel {
	p := &fakePanel{config: config, users: []map[string]any{{"id": 7, "uuid": testUUID}}}
	p.Server = httptest.NewServer(p)
	t.Cleanup(p.Close)
	return p
}

func (p *fakePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(r.UserAgent(), "unified") {
		p.serveCerts(w, r)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		var report struct {
			Traffic map[string]any `json:"traffic"`
		}
		_ = json.Unmarshal(body, &report)
		p.traffic = append(p.traffic, report.Traffic)
		if p.fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		p.accepted++
		answer := map[string]any{"message": "ok"}
		if p.newUsers != nil {
			answer["user"] = p.newUsers
		}
		_ = json.NewEncoder(w).Encode(answer)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"config": p.config,
		"user":   p.users,
	})
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startNodes(t *testing.T, p *fakePanel, count int) (*Node, *core.V2Core) {
	t.Helper()
	n, c, err := tryStartNodes(t, p, count)
	if err != nil {
		t.Fatal(err)
	}
	return n, c
}

func tryStartNodes(t *testing.T, p *fakePanel, count int) (*Node, *core.V2Core, error) {
	t.Helper()
	limiter.Init()
	retries := 0
	nodes := make([]conf.NodeConfig, count)
	for i := range nodes {
		nodes[i] = conf.NodeConfig{APIHost: p.URL, NodeID: i + 1, Key: testToken, Timeout: 5, RetryCount: &retries}
	}
	n, err := New(nodes)
	if err != nil {
		t.Fatal(err)
	}
	c := core.New(conf.New())
	c.ReloadCh = make(chan struct{}, 1)
	if err := c.Start(n.NodeInfos); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := n.Start(nodes, c); err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { n.Close() })
	return n, c, nil
}

func TestTrafficIsRestoredAfterFailedReport(t *testing.T) {
	p := newFakePanel(t, map[string]any{
		"protocol":    "shadowsocks",
		"listen_ip":   "127.0.0.1",
		"server_port": freePort(t),
		"cipher":      "aes-128-gcm",
		"base_config": map[string]any{"push_interval": 3600, "pull_interval": 3600},
	})
	n, server := startNodes(t, p, 1)
	c := n.controllers[0]

	traffic := counter.NewTrafficCounter()
	server.Server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher).Counter.Store(c.tag, traffic)
	user := traffic.GetCounter(format.UserTag(c.tag, testUUID))
	user.UpCounter.Add(100)
	user.DownCounter.Add(2000)

	report := func(fail bool) {
		t.Helper()
		p.mu.Lock()
		p.fail = fail
		p.mu.Unlock()
		if err := c.unifiedSyncTask(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	report(true)
	if up, down := user.UpCounter.Load(), user.DownCounter.Load(); up != 100 || down != 2000 {
		t.Fatalf("after a failed report the counters are %d/%d", up, down)
	}
	report(true)
	user.UpCounter.Add(5) // used while the panel is down
	report(false)
	report(false)

	want := []string{"[100,2000]", "[100,2000]", "[105,2000]", "null"}
	if len(p.traffic) != len(want) || p.accepted != 2 {
		t.Fatalf("got %d reports, %d accepted", len(p.traffic), p.accepted)
	}
	for i := range want {
		got, _ := json.Marshal(p.traffic[i]["7"])
		if string(got) != want[i] {
			t.Errorf("report %d carried %s, want %s", i, got, want[i])
		}
	}
}

// A node whose user list is empty must start, and accept users later.
func TestNodeStartsWithoutUsers(t *testing.T) {
	ciphers := map[string]string{"aes-128-gcm": "", "2022-blake3-aes-128-gcm": "MDEyMzQ1Njc4OWFiY2RlZg=="}
	for _, config := range []map[string]any{
		{"protocol": "vmess", "network": "tcp"},
		{"protocol": "vless", "network": "tcp"},
		{"protocol": "trojan", "network": "tcp"},
		{"protocol": "shadowsocks", "cipher": "aes-128-gcm"},
		{"protocol": "shadowsocks", "cipher": "2022-blake3-aes-128-gcm"},
	} {
		t.Run(fmt.Sprint(config["protocol"], config["cipher"]), func(t *testing.T) {
			if cipher, ok := config["cipher"].(string); ok {
				config["server_key"] = ciphers[cipher]
			}
			config["listen_ip"] = "127.0.0.1"
			config["server_port"] = freePort(t)
			config["base_config"] = map[string]any{"push_interval": 3600, "pull_interval": 3600}
			p := newFakePanel(t, config)
			users := p.users
			p.users = []map[string]any{}
			n, server := startNodes(t, p, 1)
			c := n.controllers[0]

			manager, err := server.GetUserManager(c.tag)
			if err != nil {
				t.Fatal(err)
			}
			hasUser := func() bool {
				return manager.GetUser(t.Context(), format.UserTag(c.tag, testUUID)) != nil
			}
			if hasUser() {
				t.Fatal("the user exists before the panel sent it")
			}
			p.mu.Lock()
			p.newUsers = users
			p.mu.Unlock()
			if err := c.unifiedSyncTask(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(c.userList) != 1 || !hasUser() {
				t.Errorf("the user was not added: %v", c.userList)
			}
		})
	}
}

func TestUnifiedUserAgent(t *testing.T) {
	seen := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.UserAgent()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	client, err := panel.New(&conf.NodeConfig{APIHost: server.URL, NodeID: 1, Key: testToken})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen, "v2node unified") {
		t.Errorf("User-Agent = %q", seen)
	}
}
