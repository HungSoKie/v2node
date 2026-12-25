package core

import (
	"encoding/json"
	"fmt"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

func routedNode(id int, routeCase, outboundCase string) *panel.NodeInfo {
	return &panel.NodeInfo{
		Id:   id,
		Type: "vless",
		Tag:  fmt.Sprintf("[panel]-vless:%d", id),
		Common: &panel.CommonNode{
			RouteCase:    json.RawMessage(routeCase),
			OutboundCase: json.RawMessage(outboundCase),
		},
	}
}

func buildOutbounds(t *testing.T, infos ...*panel.NodeInfo) map[string]*core.OutboundHandlerConfig {
	t.Helper()
	_, outbounds, _, err := GetCustomConfig(infos)
	if err != nil {
		t.Fatal(err)
	}
	byTag := make(map[string]*core.OutboundHandlerConfig)
	for _, outbound := range outbounds {
		if outbound == nil {
			t.Fatal("nil outbound")
		}
		byTag[outbound.Tag] = outbound
	}
	return byTag
}

func startCore(t *testing.T, infos ...*panel.NodeInfo) *V2Core {
	t.Helper()
	v := New(conf.New())
	if err := v.Start(infos); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func freedomSettings(t *testing.T, outbound *core.OutboundHandlerConfig) (*freedom.Config, internet.DomainStrategy) {
	t.Helper()
	proxy, err := outbound.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	strategy := internet.DomainStrategy_AS_IS
	if stream := sender.(*proxyman.SenderConfig).StreamSettings; stream != nil && stream.SocketSettings != nil {
		strategy = stream.SocketSettings.DomainStrategy
	}
	return proxy.(*freedom.Config), strategy
}

func TestBuiltInOutbounds(t *testing.T) {
	byTag := buildOutbounds(t)
	if _, strategy := freedomSettings(t, byTag["Default"]); strategy != internet.DomainStrategy_USE_IP46 {
		t.Errorf("Default domain strategy = %v", strategy)
	}
	block, _ := freedomSettings(t, byTag["block"])
	if len(block.Firewall) != 1 || block.Firewall[0].Action != freedom.RuleAction_Block {
		t.Errorf("block outbound does not block: %v", block.Firewall)
	}
	if byTag["dns_out"] == nil {
		t.Error("dns_out is missing")
	}
}

// The panel still delivers the blackhole and freedom.domainStrategy forms that
// newer xray-core versions deprecate.
func TestOutboundCaseLegacyForms(t *testing.T) {
	info := routedNode(1, "", `[
		{"tag":"drop","protocol":"blackhole"},
		{"tag":"drop_http","protocol":"blackhole","settings":{"response":{"type":"http"}}},
		{"tag":"v4","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}
	]`)
	byTag := buildOutbounds(t, info)
	for _, tag := range []string{"drop", "drop_http"} {
		if byTag[tag] == nil {
			t.Fatalf("%s was skipped", tag)
		}
		config, _ := freedomSettings(t, byTag[tag])
		if len(config.Firewall) != 1 || config.Firewall[0].Action != freedom.RuleAction_Block {
			t.Errorf("%s does not block: %v", tag, config.Firewall)
		}
	}
	if byTag["v4"] == nil {
		t.Fatal("v4 was skipped")
	}
	if _, strategy := freedomSettings(t, byTag["v4"]); strategy != internet.DomainStrategy_USE_IP4 {
		t.Errorf("v4 domain strategy = %v", strategy)
	}
	startCore(t, info)
}

func TestOutboundCaseSkipsOnlyBadEntries(t *testing.T) {
	info := routedNode(1, "", `[
		{"tag":"first","protocol":"freedom"},
		{"tag":"unknown","protocol":"no-such-protocol"},
		{"tag":"bad_strategy","protocol":"freedom","settings":{"domainStrategy":"nope"}},
		{"tag":7},
		"not an object",
		{"tag":"first","protocol":"blackhole"},
		{"tag":"block","protocol":"freedom"},
		{"tag":"last","protocol":"blackhole"}
	]`)
	broken := routedNode(2, `{"rules": 5}`, `{"not":"a list"}`)
	byTag := buildOutbounds(t, info, broken)
	want := []string{"Default", "block", "dns_out", "first", "last"}
	for _, tag := range want {
		if byTag[tag] == nil {
			t.Errorf("%s is missing", tag)
		}
	}
	if len(byTag) != len(want) {
		t.Errorf("got %d outbounds, want %d", len(byTag), len(want))
	}
	if first, _ := freedomSettings(t, byTag["first"]); len(first.Firewall) != 0 {
		t.Error("a later entry replaced the first outbound with the same tag")
	}
	startCore(t, info, broken)
}

func TestRouteCaseIsScopedToItsNode(t *testing.T) {
	outbounds := `[{"tag":"out","protocol":"freedom"}]`
	first := routedNode(1, `{"rules":[
		{"domain":["example.com"],"outboundTag":"out"},
		{"inboundTag":["other"],"port":"25","outboundTag":"block"}
	]}`, outbounds)
	second := routedNode(2, `{"rules":[{"domain":["example.org"],"outboundTag":"out"}]}`, outbounds)
	invalid := routedNode(3, `{"rules":[{"ip":["not-an-ip/99"],"outboundTag":"block"}]}`, outbounds)

	_, _, router, err := GetCustomConfig([]*panel.NodeInfo{first, second, invalid})
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, rule := range router.Rule {
		tags = append(tags, fmt.Sprint(rule.InboundTag))
	}
	want := []string{"[]", "[" + first.Tag + "]", "[other]", "[" + second.Tag + "]"}
	if fmt.Sprint(tags) != fmt.Sprint(want) {
		t.Errorf("inbound tags = %v, want %v", tags, want)
	}
	startCore(t, first, second, invalid)
}

// Outbound plans saved in the panel use the nested form that xray-core removed.
func TestOutboundCaseNestedServers(t *testing.T) {
	const id = "6f6b1f2e-53a1-4d1c-9d57-6d0c1d5c1a01"
	nested := map[string]string{
		"socks":       `{"servers":[{"address":"192.0.2.1","port":1080,"users":[{"user":"u","pass":"p","level":0}]}]}`,
		"http":        `{"servers":[{"address":"192.0.2.1","port":8080,"users":[{"user":"u","pass":"p"}]}],"headers":{"X-A":"b"}}`,
		"shadowsocks": `{"servers":[{"address":"192.0.2.1","port":443,"method":"aes-128-gcm","password":"p"}]}`,
		"vmess":       `{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"` + id + `","security":"aes-128-gcm"}]}]}`,
		"vless":       `{"vnext":[{"address":"10.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}`,
		"trojan":      `{"servers":[{"address":"10.0.0.1","port":443,"password":"p"}]}`,
	}
	flat := map[string]string{
		"socks":       `{"address":"192.0.2.1","port":1080,"user":"u","pass":"p"}`,
		"http":        `{"address":"192.0.2.1","port":8080,"user":"u","pass":"p","headers":{"X-A":"b"}}`,
		"shadowsocks": `{"address":"192.0.2.1","port":443,"method":"aes-128-gcm","password":"p"}`,
		"vmess":       `{"address":"192.0.2.1","port":443,"id":"` + id + `","security":"aes-128-gcm"}`,
		"vless":       `{"address":"10.0.0.1","port":443,"id":"` + id + `","encryption":"none"}`,
		"trojan":      `{"address":"10.0.0.1","port":443,"password":"p"}`,
	}
	for protocol := range nested {
		t.Run(protocol, func(t *testing.T) {
			build := func(settings string) *core.OutboundHandlerConfig {
				info := routedNode(1, "", fmt.Sprintf(`[{"tag":"out","protocol":%q,"settings":%s}]`, protocol, settings))
				outbound := buildOutbounds(t, info)["out"]
				if outbound == nil {
					t.Fatal("outbound was skipped")
				}
				startCore(t, info)
				return outbound
			}
			if got, want := build(nested[protocol]), build(flat[protocol]); !proto.Equal(got, want) {
				t.Errorf("nested form built\n%v\nwant\n%v", got, want)
			}
		})
	}

	for name, settings := range map[string]string{
		"two servers": `{"servers":[{"address":"192.0.2.1","port":1},{"address":"192.0.2.2","port":2}]}`,
		"two users":   `{"servers":[{"address":"192.0.2.1","port":1,"users":[{"user":"a","pass":"a"},{"user":"b","pass":"b"}]}]}`,
		"no server":   `{"servers":[]}`,
	} {
		info := routedNode(1, "", `[{"tag":"out","protocol":"socks","settings":`+settings+`}]`)
		if buildOutbounds(t, info)["out"] != nil {
			t.Errorf("%s: outbound was accepted", name)
		}
	}
}

func TestSameRouteCaseOnSeveralNodes(t *testing.T) {
	routeCase := `{"rules":[{"ruleTag":"smtp","port":"25","outboundTag":"block"}]}`
	infos := []*panel.NodeInfo{routedNode(1, routeCase, ""), routedNode(2, routeCase, "")}
	_, _, router, err := GetCustomConfig(infos)
	if err != nil {
		t.Fatal(err)
	}
	for i, info := range infos {
		rule := router.Rule[i+1]
		if len(rule.InboundTag) != 1 || rule.InboundTag[0] != info.Tag || rule.GetTag() != "block" {
			t.Errorf("rule for node %d = %v", info.Id, rule)
		}
	}
	startCore(t, infos...)
}

func ruledNode(id int, routes ...panel.Route) *panel.NodeInfo {
	info := routedNode(id, "", "")
	info.Common.Routes = routes
	return info
}

func dnsRoute(server string, match ...string) panel.Route {
	return panel.Route{Action: "dns", ActionValue: &server, Match: match}
}

func TestBlockRoutes(t *testing.T) {
	info := ruledNode(1,
		panel.Route{Action: "block", Match: []string{`regexp:(.*\.||)(360|so)\.(cn|com)`, "regexp:(?!bad)", "domain:example.org"}},
		panel.Route{Action: "block", Match: []string{"regexp:("}},
		panel.Route{Action: "protocol", Match: []string{"bittorrent"}},
	)
	server := startCore(t, info)
	router := server.Server.GetFeature(routing.RouterType()).(routing.Router)
	outbound := func(tag, domain, protocol string) string {
		t.Helper()
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Tag: tag})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress(domain), 443)}})
		ctx = session.ContextWithContent(ctx, &session.Content{Protocol: protocol})
		route, err := router.PickRoute(routing_session.AsRoutingContext(ctx))
		if err != nil {
			return ""
		}
		return route.GetOutboundTag()
	}
	for _, test := range []struct{ tag, domain, protocol, want string }{
		{info.Tag, "www.360.cn", "tls", "block"},
		{info.Tag, "a.example.org", "tls", "block"},
		{info.Tag, "example.com", "tls", ""},
		{info.Tag, "example.com", "bittorrent", "block"},
		{"other", "www.360.cn", "bittorrent", ""},
	} {
		if got := outbound(test.tag, test.domain, test.protocol); got != test.want {
			t.Errorf("%s %s on %s goes to %q, want %q", test.protocol, test.domain, test.tag, got, test.want)
		}
	}
}

func TestDnsRoutes(t *testing.T) {
	infos := []*panel.NodeInfo{
		ruledNode(1, dnsRoute("1.1.1.1"), dnsRoute("8.8.8.8:53", "domain:example.com", "regexp:("), dnsRoute("9.9.9.9", "regexp:(")),
		ruledNode(2, dnsRoute("1.1.1.1"), dnsRoute("[2001:db8::1]:5353"), dnsRoute("udp://9.9.9.9:5353")),
	}
	config, _, _, err := GetCustomConfig(infos)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, server := range config.NameServer {
		got = append(got, fmt.Sprintf("%s:%d domains=%d", server.Address.Address.AsAddress(), server.Address.Port, len(server.Domain)))
	}
	want := []string{
		"1.1.1.1:0 domains=0",
		"8.8.8.8:53 domains=1",
		"[2001:db8::1]:5353 domains=0",
		"udp://9.9.9.9:5353:0 domains=0",
		"localhost:0 domains=0",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("name servers = %q\nwant %q", got, want)
	}
	startCore(t, infos...)
}
