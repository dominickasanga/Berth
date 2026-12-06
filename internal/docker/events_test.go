package docker

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestEventsReadsContainerEventsOnly(t *testing.T) {
	rec := fakeDocker(t)
	var got []Event
	err := Events(context.Background(), time.Unix(1699999999, 0), func(e Event) { got = append(got, e) })
	if err != nil {
		t.Fatalf("a clean end of the stream is not an error: %v", err)
	}
	if len(got) != 2 { // the image event and the broken line are skipped
		t.Fatalf("events: %+v", got)
	}
	if got[0].Action != "create" || got[0].ID != "c9" || got[0].Name != "evil" || got[0].Image != "alpine" || got[0].Project != "x" || got[0].Nano != 1700000000123456789 {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].Action != "exec_create: sh -c id" || got[1].At.Unix() != 1700000002 {
		t.Errorf("second: %+v", got[1])
	}
	if c := rec.all(); len(c) != 1 || !strings.Contains(c[0], "since=1699999999") || !strings.Contains(c[0], "container") {
		t.Errorf("request: %v", c)
	}
	if w := rec.writes(); len(w) != 0 {
		t.Errorf("reading events changes nothing: %v", w)
	}
}

func TestPublishedPorts(t *testing.T) {
	fakeDocker(t)
	m, err := PublishedPorts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if o := m["tcp|8001"]; len(o) != 1 || o[0].Container != "berth-kite-api-1" || o[0].Project != "berth-kite" {
		t.Errorf("8001: %+v", m)
	}
	if len(m["tcp|5432"]) != 1 || len(m["udp|5432"]) != 1 || m["tcp|5432"][0].Project != "" || len(m) != 3 { // a private-only port is not published
		t.Errorf("map: %+v", m)
	}
}

func TestInspect(t *testing.T) {
	fakeDocker(t)
	raw, err := Inspect(context.Background(), "c1aaaaaaaaaaaaaaaa")
	if err != nil || !strings.Contains(string(raw), "LogConfig") {
		t.Errorf("%s %v", raw, err)
	}
}
