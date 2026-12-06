package security

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	engine "github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/store"
)

// This file notices a new TCP port that something started listening on. A port opened by a container of an
// app Berth manages is expected and is recorded without a word; any other new port on a non-loopback address
// is an alert (a backdoor, or a forgotten service), and a new port on loopback only is in the digest.
// UDP is left out: it is full of short-lived, random ports and would drown the few that matter.

type listener struct {
	Addr    string
	Port    int
	Exposed bool // reachable from beyond this machine: any address that is not loopback
}

// parseSS reads `ss -H -tln` output.
func parseSS(out string) []listener {
	var ls []listener
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[3]
		if len(f) >= 6 && (f[0] == "tcp" || f[0] == "udp") { // with the Netid column
			local = f[4]
		}
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil || port <= 0 {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if j := strings.Index(addr, "%"); j >= 0 {
			addr = addr[:j]
		}
		if addr == "" {
			addr = "*"
		}
		exposed := !(strings.HasPrefix(addr, "127.") || addr == "::1")
		k := fmt.Sprintf("%d|%v", port, exposed)
		if seen[k] { // the same port on IPv4 and IPv6 is one port
			continue
		}
		seen[k] = true
		ls = append(ls, listener{Addr: addr, Port: port, Exposed: exposed})
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Port < ls[j].Port })
	return ls
}

func runSS(ctx context.Context) ([]listener, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ss", "-H", "-tln").Output()
	if err != nil {
		return nil, fmt.Errorf("ss: %w", err)
	}
	return parseSS(string(out)), nil
}

// classifyPorts decides what each listening port means. published maps "tcp|8001" to the running
// containers publishing it, and managed holds the compose projects Berth runs.
func classifyPorts(ls []listener, published map[string][]engine.PortOwner, managed map[string]bool, now time.Time) []hostFinding {
	var out []hostFinding
	for _, l := range ls {
		owners := published[fmt.Sprintf("tcp|%d", l.Port)]
		ours := len(owners) > 0
		var who []string
		for _, o := range owners {
			if !managed[o.Project] {
				ours = false
			}
			if n := tidy(o.Container, 60); !slices.Contains(who, n) { // a port published on IPv4 and IPv6 lists its container twice
				who = append(who, n)
			}
		}
		scope := "local"
		if l.Exposed {
			scope = "exposed"
		}
		ev := store.HostEvent{Key: fmt.Sprintf("port|tcp|%d|%s", l.Port, scope), At: now, Kind: "port"}
		holder := "No container publishes it, so it is a program on the server itself."
		if len(who) > 0 {
			holder = "Published by container " + strings.Join(who, ", ") + "."
		}
		if l.Exposed {
			ev.Severity = sevAlert
			ev.Summary = fmt.Sprintf("New port listening beyond this machine: tcp %d", l.Port)
			ev.Detail = fmt.Sprintf("Address %s. %s", tidy(l.Addr, 45), holder)
		} else {
			ev.Severity = sevDigest
			ev.Summary = fmt.Sprintf("New port listening on this machine only: tcp %d", l.Port)
			ev.Detail = fmt.Sprintf("Address %s. %s", tidy(l.Addr, 45), holder)
		}
		out = append(out, hostFinding{Event: ev, Silent: ours})
	}
	return out
}

// CheckPorts compares the listening ports with the ones known.
func (h *HostWatch) CheckPorts(ctx context.Context, now time.Time) {
	list := h.listPorts
	if list == nil {
		list = runSS
	}
	ls, err := list(ctx)
	if err != nil {
		h.setStatus("ports", false, err.Error(), now)
		return
	}
	pub := h.publishedPorts
	if pub == nil {
		pub = engine.PublishedPorts
	}
	published, perr := pub(ctx) // without Docker, every port is a program on the server
	managed, merr := h.managedProjects(ctx)
	if merr != nil {
		h.setStatus("ports", false, merr.Error(), now)
		return
	}
	first, err := h.baseline(ctx, "ports", now)
	if err != nil {
		h.setStatus("ports", false, err.Error(), now)
		return
	}
	for _, f := range classifyPorts(ls, published, managed, now) {
		h.emit(ctx, f.Event, f.Silent || first)
	}
	note := fmt.Sprintf("%d TCP ports listening", len(ls))
	if perr != nil {
		note += " (Docker could not be asked which containers publish them)"
	}
	h.setStatus("ports", true, note, now)
}
