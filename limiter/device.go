package limiter

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
)

// onlineWindow is how long the panel keeps an IP online after its last report.
// Local records and the panel list itself are trusted for the same time.
const onlineWindow = 180 * time.Second

type device struct {
	seen     time.Time // last accepted connection
	pending  bool      // connected since the last report
	reported bool      // part of the last report
}

// deviceTracker decides which source IPs a user may connect from. One lock
// covers the panel list and the local records, so checking an IP and recording
// it is a single step.
type deviceTracker struct {
	mu      sync.Mutex
	now     func() time.Time
	devices map[int]map[string]*device // Key: Uid, Ip
	online  map[int][]string           // online IPs from the panel; nil if the panel only sends counts
	counts  map[int]int                // Key: Uid, value: alive_ip
	updated time.Time                  // last successful sync of online
}

func newDeviceTracker(counts map[int]int, ips map[int][]string) *deviceTracker {
	t := &deviceTracker{now: time.Now, devices: make(map[int]map[string]*device)}
	t.setOnline(counts, ips)
	return t
}

// setOnline replaces the panel data. ips is nil when the panel does not send
// addresses, and empty when nobody is online.
func (t *deviceTracker) setOnline(counts map[int]int, ips map[int][]string) {
	var online map[int][]string
	if ips != nil {
		online = make(map[int][]string, len(ips))
		for uid, list := range ips {
			for _, ip := range list {
				if ip = normalizeIP(ip); !slices.Contains(online[uid], ip) {
					online[uid] = append(online[uid], ip)
				}
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts = counts
	t.online = online
	t.updated = t.now()
}

// refresh keeps the current list valid after a sync that reported no change.
func (t *deviceTracker) refresh() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.updated = t.now()
}

// accept reports whether the user may connect from ip, and records it if so.
func (t *deviceTracker) accept(uid, limit int, ip string) bool {
	ip = normalizeIP(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if limit > 0 && !t.allowed(uid, limit, ip, now) {
		return false
	}
	if t.devices[uid] == nil {
		t.devices[uid] = make(map[string]*device)
	}
	d := t.devices[uid][ip]
	if d == nil {
		d = &device{}
		t.devices[uid][ip] = d
	}
	d.seen = now
	d.pending = true
	return true
}

func (t *deviceTracker) allowed(uid, limit int, ip string, now time.Time) bool {
	devices := t.devices[uid]
	if t.online == nil {
		// The panel only sends counts: accept what this node saw in the current
		// or the previous report period, and new IPs while the count allows it.
		if d := devices[ip]; d != nil && (d.pending || d.reported) {
			return true
		}
		return t.counts[uid] < limit
	}

	var online []string
	if now.Sub(t.updated) <= onlineWindow {
		online = t.online[uid]
	}
	if slices.Contains(online, ip) {
		return true
	}
	total := len(online)
	for known, d := range devices {
		if now.Sub(d.seen) > onlineWindow {
			continue
		}
		if known == ip {
			return true
		}
		if !slices.Contains(online, known) {
			total++
		}
	}
	return total < limit
}

// drain returns the IPs that connected since the last call and drops records
// that are no longer needed.
func (t *deviceTracker) drain() []panel.OnlineUser {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var users []panel.OnlineUser
	for uid, devices := range t.devices {
		for ip, d := range devices {
			if d.pending {
				users = append(users, panel.OnlineUser{UID: uid, IP: ip})
			} else if now.Sub(d.seen) > onlineWindow {
				delete(devices, ip)
			}
			d.reported = d.pending
			d.pending = false
		}
		if len(devices) == 0 {
			delete(t.devices, uid)
		}
	}
	return users
}

// forget drops the local records of a removed user.
func (t *deviceTracker) forget(uid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.devices, uid)
}

// forgetCount ignores the panel count of a user until the next change.
func (t *deviceTracker) forgetCount(uid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.counts, uid)
}

// normalizeIP gives every spelling of an address the same key: no brackets,
// IPv4 instead of IPv4-mapped IPv6, and the short form of IPv6.
func normalizeIP(ip string) string {
	ip = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ip), "["), "]")
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return addr.Unmap().String()
}
