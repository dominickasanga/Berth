package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Event is one container event from the engine ("create", "exec_create: <command>", "start", ...).
type Event struct {
	Action  string // with the command after a colon for exec events
	ID      string
	Name    string
	Image   string
	Project string // compose project, if the container has one
	At      time.Time
	Nano    int64
}

// Events follows the engine's container events from since until ctx ends or the stream breaks, calling fn
// for each. A clean end of the stream returns nil, so the caller can reconnect with a new since.
func Events(ctx context.Context, since time.Time, fn func(Event)) error {
	a, err := newAPI()
	if err != nil {
		return err
	}
	q := url.Values{"since": {fmt.Sprint(since.Unix())}, "filters": {`{"type":["container"]}`}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/events?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach Docker: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker events: %s", resp.Status)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var raw struct {
			Type, Action string
			Actor        struct {
				ID         string
				Attributes map[string]string
			}
			Time     int64 `json:"time"`
			TimeNano int64 `json:"timeNano"`
		}
		if json.Unmarshal(sc.Bytes(), &raw) != nil || raw.Type != "container" {
			continue
		}
		at := time.Unix(raw.Time, 0)
		if raw.TimeNano > 0 {
			at = time.Unix(0, raw.TimeNano)
		}
		fn(Event{Action: raw.Action, ID: raw.Actor.ID, Name: raw.Actor.Attributes["name"], Image: raw.Actor.Attributes["image"],
			Project: raw.Actor.Attributes[composeProject], At: at, Nano: raw.TimeNano})
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sc.Err()
}

// Inspect returns the engine's JSON for one container.
func Inspect(ctx context.Context, id string) ([]byte, error) {
	a, err := newAPI()
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := a.get(cctx, "/containers/"+url.PathEscape(id)+"/json", &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// PortOwner is a running container that publishes a host port.
type PortOwner struct{ Container, Project string }

// PublishedPorts maps "tcp|8001" (protocol and host port) to the running containers publishing it.
func PublishedPorts(ctx context.Context) (map[string][]PortOwner, error) {
	a, err := newAPI()
	if err != nil {
		return nil, err
	}
	var list []struct {
		Names  []string
		Labels map[string]string
		Ports  []struct {
			PublicPort int
			Type       string
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := a.get(cctx, "/containers/json", &list); err != nil {
		return nil, err
	}
	out := map[string][]PortOwner{}
	for _, c := range list {
		for _, p := range c.Ports {
			if p.PublicPort == 0 {
				continue
			}
			k := fmt.Sprintf("%s|%d", strings.ToLower(p.Type), p.PublicPort)
			out[k] = append(out[k], PortOwner{Container: name(c.Names, ""), Project: c.Labels[composeProject]})
		}
	}
	return out, nil
}
