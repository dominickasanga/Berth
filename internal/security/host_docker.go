package security

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	engine "github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/store"
)

// This file follows Docker's container events and reports two things:
//   - a command run inside a container ("docker exec"), except the container's own healthcheck, which Docker
//     also runs this way every few seconds;
//   - a container created that does not belong to an app Berth manages (a "docker run" by hand, or an
//     intruder's), with its risky settings. Containers of Berth's own apps are ignored, and so is anything
//     created while a Berth deploy is running (the classic image builder makes throwaway containers); those
//     go to the digest instead of an email.

// healthTest is the command Docker runs for a container's healthcheck, as it appears in an exec event, or "" if it has none.
func healthTest(inspectJSON []byte) string {
	var c struct {
		Config struct {
			Healthcheck *struct{ Test []string }
			Shell       []string
		}
	}
	if json.Unmarshal(inspectJSON, &c) != nil || c.Config.Healthcheck == nil || len(c.Config.Healthcheck.Test) < 2 {
		return ""
	}
	t := c.Config.Healthcheck.Test
	switch t[0] {
	case "CMD":
		return strings.Join(t[1:], " ")
	case "CMD-SHELL":
		shell := c.Config.Shell
		if len(shell) == 0 {
			shell = []string{"/bin/sh", "-c"}
		}
		return strings.Join(shell, " ") + " " + t[1]
	}
	return ""
}

// isHealthcheck says whether an exec command is exactly the container's own healthcheck. Exactly: a command
// that merely ends with it is not.
func (h *HostWatch) isHealthcheck(ctx context.Context, id, cmd string) bool {
	h.mu.Lock()
	test, cached := h.health[id]
	h.mu.Unlock()
	if !cached {
		inspect := h.inspect
		if inspect == nil {
			inspect = engine.Inspect
		}
		raw, err := inspect(ctx, id)
		if err != nil {
			return false // cannot tell: better one email too many than a hidden command
		}
		test = healthTest(raw)
		h.mu.Lock()
		if h.health == nil || len(h.health) > 2000 {
			h.health = map[string]string{}
		}
		h.health[id] = test
		h.mu.Unlock()
	}
	return test != "" && cmd == test
}

func (h *HostWatch) onDockerEvent(ctx context.Context, ev engine.Event) {
	key := fmt.Sprintf("docker|%s|%s|%d", ev.ID, ev.Action, ev.Nano)
	name, image := tidy(ev.Name, 80), tidy(ev.Image, 100)
	switch {
	case strings.HasPrefix(ev.Action, "exec_create"):
		cmd := strings.TrimSpace(strings.TrimPrefix(ev.Action, "exec_create:"))
		if h.isHealthcheck(ctx, ev.ID, cmd) {
			return
		}
		h.emit(ctx, store.HostEvent{Key: key, At: ev.At, Kind: "docker_exec", Severity: sevAlert,
			Summary: fmt.Sprintf("Command run inside container %s: %s", name, tidy(cmd, 100)),
			Detail:  fmt.Sprintf("Container %s (image %s). Full command: %s", name, image, tidy(cmd, 500))}, false)
	case ev.Action == "create":
		managed, err := h.managedProjects(ctx)
		if err == nil && ev.Project != "" && managed[ev.Project] {
			return // an app of Berth's own; if the list cannot be read, report rather than stay silent
		}
		sev, note := sevAlert, ""
		if h.Busy != nil && h.Busy() {
			sev, note = sevDigest, " It was created while a Berth deploy was running."
		}
		risks := "Its settings could not be read."
		inspect := h.inspect
		if inspect == nil {
			inspect = engine.Inspect
		}
		if raw, err := inspect(ctx, ev.ID); err == nil {
			if issues, err := RiskNotes(raw); err == nil {
				if len(issues) == 0 {
					risks = "No risky settings found."
				} else {
					var t []string
					for _, i := range issues {
						t = append(t, i.Severity+": "+i.Title)
					}
					risks = "Risky settings: " + strings.Join(t, "; ") + "."
				}
			}
		}
		proj := "none"
		if ev.Project != "" {
			proj = tidy(ev.Project, 60)
		}
		h.emit(ctx, store.HostEvent{Key: key, At: ev.At, Kind: "docker_new_container", Severity: sev,
			Summary: fmt.Sprintf("New container not managed by Berth: %s (image %s)", name, image),
			Detail:  fmt.Sprintf("Compose project: %s. %s%s", proj, risks, note)}, false)
	}
}

// WatchDocker follows the events until ctx ends, reconnecting if the stream breaks. On a reconnect it asks for
// everything since the last event it saw, and the table's keys make a repeated event harmless.
func (h *HostWatch) WatchDocker(ctx context.Context) {
	since := time.Now().Add(-10 * time.Minute) // covers a restart of Berth itself
	wait := 5 * time.Second
	var lastErr string
	for ctx.Err() == nil {
		started := time.Now()
		h.setStatus("docker", true, "following container events", started)
		err := engine.Events(ctx, since, func(e engine.Event) {
			h.onDockerEvent(ctx, e)
			if e.At.After(since) {
				since = e.At
			}
		})
		if ctx.Err() != nil {
			return
		}
		msg := "stream ended"
		if err != nil {
			msg = err.Error()
		}
		h.setStatus("docker", false, msg+"; reconnecting", time.Now())
		if msg != lastErr {
			lastErr = msg
			log.Printf("host watch: Docker events: %s; reconnecting", msg)
		}
		if time.Since(started) > time.Minute { // it was working: try again soon
			wait = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if wait < 2*time.Minute {
			wait *= 2
		}
	}
}
