package panel

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestParseAliveList(t *testing.T) {
	for _, c := range []struct {
		raw   string
		alive map[int]int
		ips   map[int][]string
	}{
		// nil ips: a panel that only sends counts.
		{`{"alive":{"100":2}}`, map[int]int{100: 2}, nil},
		{`{"alive":{}}`, map[int]int{}, nil},
		{`{"100":2}`, map[int]int{100: 2}, nil},
		// Empty ips: nobody is online.
		{`{"alive":{},"ips":{}}`, map[int]int{}, map[int][]string{}},
		{`{"ips":{}}`, map[int]int{}, map[int][]string{}},
		{`{"alive":{"100":2},"ips":{"100":["1.2.3.4","2001:db8::1"]}}`, map[int]int{100: 2}, map[int][]string{100: {"1.2.3.4", "2001:db8::1"}}},
	} {
		alive, ips, err := parseAliveList(json.RawMessage(c.raw))
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		if !reflect.DeepEqual(alive, c.alive) || !reflect.DeepEqual(ips, c.ips) {
			t.Fatalf("%s: got %#v, %#v", c.raw, alive, ips)
		}
	}
	if _, _, err := parseAliveList(json.RawMessage(`{"alive":{},"ips":{"100":"1.2.3.4"}}`)); err == nil {
		t.Fatal("malformed ips accepted")
	}
}
