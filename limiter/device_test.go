package limiter

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
)

const testTag = "node"

type clock struct{ t time.Time }

func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

// newTestLimiter has user 1 with the given limit and user 2 without one.
func newTestLimiter(limit int, counts map[int]int, ips map[int][]string) (*Limiter, *clock) {
	Init()
	l := AddLimiter("vless", testTag, []panel.UserInfo{
		{Id: 1, Uuid: "u1", DeviceLimit: limit},
		{Id: 2, Uuid: "u2"},
	}, counts, ips)
	c := &clock{t: time.Now()}
	l.devices.now = func() time.Time { return c.t }
	l.devices.refresh()
	return l, c
}

func connect(l *Limiter, uuid, ip string) bool {
	_, reject := l.CheckLimit(format.UserTag(testTag, uuid), ip, true)
	return !reject
}

func expect(t *testing.T, l *Limiter, ip string, want bool) {
	t.Helper()
	if got := connect(l, "u1", ip); got != want {
		t.Fatalf("connect from %s: accepted=%t, want %t", ip, got, want)
	}
}

func reported(t *testing.T, l *Limiter, uid int) []string {
	t.Helper()
	users, err := l.GetOnlineDevice()
	if err != nil {
		t.Fatal(err)
	}
	ips := []string{}
	for _, u := range *users {
		if u.UID == uid {
			ips = append(ips, u.IP)
		}
	}
	slices.Sort(ips)
	return ips
}

func expectReport(t *testing.T, l *Limiter, want ...string) {
	t.Helper()
	if got := reported(t, l, 1); !slices.Equal(got, want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
}

func TestOwnAddressInListIsAccepted(t *testing.T) {
	l, _ := newTestLimiter(1, map[int]int{1: 1}, map[int][]string{1: {"1.1.1.1"}})
	expect(t, l, "2.2.2.2", false)
	expect(t, l, "1.1.1.1", true)
	expect(t, l, "2.2.2.2", false)
	expectReport(t, l, "1.1.1.1")
}

func TestReconnectAfterTwoMinutes(t *testing.T) {
	l, c := newTestLimiter(1, nil, map[int][]string{})
	expect(t, l, "1.1.1.1", true)
	expectReport(t, l, "1.1.1.1")
	c.add(time.Minute)
	l.UpdateAlive(map[int]int{1: 1}, map[int][]string{1: {"1.1.1.1"}})
	expectReport(t, l) // an idle device is not reported again
	c.add(time.Minute)
	l.RefreshAlive()
	expect(t, l, "2.2.2.2", false)
	expect(t, l, "1.1.1.1", true)
}

func TestListAndLocalRecordsAreMerged(t *testing.T) {
	l, _ := newTestLimiter(2, nil, map[int][]string{1: {"1.1.1.1"}})
	expect(t, l, "1.1.1.1", true) // now known from both sources
	expect(t, l, "2.2.2.2", true)
	expect(t, l, "3.3.3.3", false)

	// One address from each source, no overlap.
	l, _ = newTestLimiter(2, nil, map[int][]string{})
	expect(t, l, "1.1.1.1", true)
	l.UpdateAlive(nil, map[int][]string{1: {"9.9.9.9"}})
	expect(t, l, "3.3.3.3", false)
}

func TestUnlimitedUser(t *testing.T) {
	l, _ := newTestLimiter(0, map[int]int{1: 9}, map[int][]string{1: {"1.1.1.1", "2.2.2.2"}})
	expect(t, l, "3.3.3.3", true)
	expect(t, l, "4.4.4.4", true)
	expectReport(t, l, "3.3.3.3", "4.4.4.4")
}

func TestEmptyListUsesLocalRecords(t *testing.T) {
	l, c := newTestLimiter(1, nil, map[int][]string{})
	expect(t, l, "1.1.1.1", true)
	expect(t, l, "2.2.2.2", false)
	c.add(onlineWindow)
	expect(t, l, "2.2.2.2", false)
	c.add(time.Second)
	expect(t, l, "2.2.2.2", true)
	expect(t, l, "1.1.1.1", false)
}

func TestExpiredListIsIgnored(t *testing.T) {
	// Failed syncs call neither UpdateAlive nor RefreshAlive.
	l, c := newTestLimiter(1, nil, map[int][]string{1: {"1.1.1.1"}})
	c.add(onlineWindow)
	expect(t, l, "2.2.2.2", false)
	c.add(time.Second)
	expect(t, l, "2.2.2.2", true)
	expect(t, l, "1.1.1.1", false)
}

func TestUnchangedListStaysValid(t *testing.T) {
	l, c := newTestLimiter(1, nil, map[int][]string{1: {"1.1.1.1"}})
	for range 10 {
		c.add(time.Minute)
		l.RefreshAlive()
	}
	expect(t, l, "2.2.2.2", false)
	expect(t, l, "1.1.1.1", true)
}

func TestConcurrentConnectionsRespectLimit(t *testing.T) {
	for range 50 {
		l, _ := newTestLimiter(3, nil, map[int][]string{1: {"9.9.9.9"}})
		var accepted atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 40 {
			wg.Go(func() {
				<-start
				if connect(l, "u1", fmt.Sprintf("10.0.0.%d", i)) {
					accepted.Add(1)
				}
			})
		}
		// Syncs run at the same time.
		wg.Go(func() {
			<-start
			l.UpdateAlive(nil, map[int][]string{1: {"9.9.9.9"}})
			l.RefreshAlive()
		})
		close(start)
		wg.Wait()
		if accepted.Load() != 2 {
			t.Fatalf("accepted %d new addresses, want 2", accepted.Load())
		}
		if got := reported(t, l, 1); len(got) != 2 {
			t.Fatalf("reported %v, want the 2 accepted addresses", got)
		}
	}
}

func TestOnlyNewConnectionsAreReported(t *testing.T) {
	l, _ := newTestLimiter(2, nil, map[int][]string{1: {"1.1.1.1", "2.2.2.2"}})
	expectReport(t, l) // listed only
	expect(t, l, "3.3.3.3", false)
	expectReport(t, l) // rejected
	expect(t, l, "1.1.1.1", true)
	expectReport(t, l, "1.1.1.1")
	expectReport(t, l) // still recorded, but no new connection
}

func TestAddressSpellings(t *testing.T) {
	for _, same := range [][]string{
		{"2001:db8::1", "[2001:db8::1]", "2001:DB8:0:0:0:0:0:1"},
		{"1.2.3.4", "::ffff:1.2.3.4", "[::ffff:1.2.3.4]", "::ffff:102:304"},
	} {
		for _, listed := range same {
			l, _ := newTestLimiter(1, nil, map[int][]string{1: {listed}})
			for _, ip := range same {
				expect(t, l, ip, true)
			}
			expect(t, l, "2001:db8::2", false)
			expectReport(t, l, same[0])
		}
	}
	// Spellings of one address in the list count once.
	l, _ := newTestLimiter(2, nil, map[int][]string{1: {"2001:db8::1", "[2001:db8::1]"}})
	expect(t, l, "2.2.2.2", true)
}

func TestUDPSourcesOnlyCountForQUICProtocols(t *testing.T) {
	for nodeType, want := range map[string]bool{"vless": false, "shadowsocks": false, "hysteria2": true, "tuic": true} {
		l, _ := newTestLimiter(1, nil, map[int][]string{1: {"1.1.1.1"}})
		l.Nodetype = nodeType
		if _, reject := l.CheckLimit(format.UserTag(testTag, "u1"), "2.2.2.2", false); reject != want {
			t.Fatalf("%s: rejected=%t, want %t", nodeType, reject, want)
		}
	}
}

func TestRemovedUserIsForgotten(t *testing.T) {
	l, _ := newTestLimiter(1, nil, map[int][]string{})
	user := panel.UserInfo{Id: 1, Uuid: "u1", DeviceLimit: 1}
	expect(t, l, "1.1.1.1", true)
	l.UpdateUser(testTag, nil, []panel.UserInfo{user}, nil)
	expect(t, l, "1.1.1.1", false)
	expectReport(t, l)
	l.UpdateUser(testTag, []panel.UserInfo{user}, nil, nil)
	expect(t, l, "2.2.2.2", true)

	// A new UUID is still the same user.
	l.UpdateUser(testTag, []panel.UserInfo{{Id: 1, Uuid: "u1-new", DeviceLimit: 1}}, []panel.UserInfo{user}, nil)
	if connect(l, "u1-new", "3.3.3.3") || !connect(l, "u1-new", "2.2.2.2") {
		t.Fatal("records were lost when the UUID changed")
	}
}

// Panels without the ips field: decide by the count, as before.
func TestCountOnlyPanel(t *testing.T) {
	l, c := newTestLimiter(1, map[int]int{}, nil)
	expect(t, l, "1.1.1.1", true)
	expect(t, l, "2.2.2.2", true) // the panel does not know about anyone yet
	expectReport(t, l, "1.1.1.1", "2.2.2.2")
	l.UpdateAlive(map[int]int{1: 2}, nil)
	expect(t, l, "1.1.1.1", true) // seen in the previous period
	expect(t, l, "3.3.3.3", false)
	expectReport(t, l, "1.1.1.1")
	expect(t, l, "2.2.2.2", false) // two periods ago
	c.add(time.Hour)               // counts do not expire
	expect(t, l, "3.3.3.3", false)

	// Upgrading and downgrading the panel switches the rule.
	l.UpdateAlive(map[int]int{1: 1}, map[int][]string{1: {"4.4.4.4"}})
	expect(t, l, "4.4.4.4", true)
	l.UpdateAlive(map[int]int{1: 0}, nil)
	expect(t, l, "5.5.5.5", true)
}

func TestOldRecordsAreDropped(t *testing.T) {
	l, c := newTestLimiter(0, nil, map[int][]string{})
	for i := range 100 {
		expect(t, l, fmt.Sprintf("10.0.0.%d", i), true)
	}
	reported(t, l, 1)
	c.add(onlineWindow + time.Second)
	reported(t, l, 1)
	if len(l.devices.devices) != 0 {
		t.Fatalf("%d users still have records", len(l.devices.devices))
	}
}
