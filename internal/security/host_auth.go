package security

import (
	"context"
	"fmt"
	"hash/fnv"
	"regexp"
	"time"

	"github.com/dominickasanga/berth/internal/store"
)

// This file reads sudo, su and account changes from the auth log (the file the SSH checks already read).
// What a user typed after "COMMAND=" and the names in these lines come from people at a keyboard, so they
// are cut to one line and a length before they go anywhere.

// hostFinding is what a detector noticed. Silent means it is expected (already known, or Berth's own doing):
// it is recorded so it is never reported later, but nobody is told.
type hostFinding struct {
	Event  store.HostEvent
	Silent bool
}

const (
	sevAlert  = "alert"
	sevDigest = "digest"
)

// tidy makes text from a log safe to put in an email or a page: one line, bounded.
func tidy(s string, max int) string {
	s = oneLine(s)
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

var (
	anyISOLine     = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) \S+ ([A-Za-z0-9_.-]+)(?:\[\d+\])?: (.*)$`)
	anyClassicLine = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) \S+ ([A-Za-z0-9_.-]+)(?:\[\d+\])?: (.*)$`)

	sudoFailed   = regexp.MustCompile(`^\s*(\S+) : (\d+) incorrect password attempts? ; (.*)$`)
	sudoDenied   = regexp.MustCompile(`^\s*(\S+) : user NOT in sudoers ; (.*)$`)
	sudoRan      = regexp.MustCompile(`^\s*(\S+) : (.*?)USER=(\S+) ; COMMAND=(.*)$`)
	pamFailure   = regexp.MustCompile(`^pam_unix\((sudo|su)(?:-l)?:auth\): authentication failure.*?\buser=(\S*)`)
	suOpened     = regexp.MustCompile(`^\(to (\S+)\) (\S+) on (\S+)`)
	userAdded    = regexp.MustCompile(`^new user: name=([^,\s]+)`)
	userDeleted  = regexp.MustCompile(`^delete user '([^']+)'`)
	groupAdded   = regexp.MustCompile(`^add '([^']+)' to (?:shared )?group '([^']+)'`)
	passwordDone = regexp.MustCompile(`password changed for (\S+)`)
)

// privilegedGroups give a member control of the machine, or of Docker, which comes to the same.
var privilegedGroups = map[string]bool{"sudo": true, "admin": true, "wheel": true, "root": true, "adm": true, "docker": true, "lxd": true, "disk": true, "shadow": true}

// authNeedles are what a line must contain to be looked at, so a big log stays cheap to scan.
var authNeedles = []string{"sudo:", "su:", "useradd", "userdel", "usermod", "password changed"}

// authLine splits a log line into its time, the program that wrote it and its message.
func authLine(line string, now time.Time) (at time.Time, program, msg string, ok bool) {
	if m := anyISOLine.FindStringSubmatch(line); m != nil {
		if t, good := parseISOTime(m[1]); good {
			return t, m[2], m[3], true
		}
	}
	if m := anyClassicLine.FindStringSubmatch(line); m != nil {
		if t, good := parseClassicTime(m[1], now); good {
			return t, m[2], m[3], true
		}
	}
	return time.Time{}, "", "", false
}

func authKey(at time.Time, line string) string {
	h := fnv.New64a()
	h.Write([]byte(line))
	return fmt.Sprintf("auth|%d|%x", at.Unix(), h.Sum64())
}

// classifyAuth turns one auth log line into what is worth reporting: nothing, an event for the digest, or an alert.
// A user's first successful sudo makes an alert ("sudo_user", remembered for good) next to the digest line for the command.
func classifyAuth(at time.Time, program, msg, line string) []hostFinding {
	ev := func(kind, sev, summary, detail string) store.HostEvent {
		return store.HostEvent{Key: authKey(at, line) + "|" + kind, At: at, Kind: kind, Severity: sev, Summary: summary, Detail: detail}
	}
	var out []hostFinding
	add := func(kind, sev, summary, detail string) {
		out = append(out, hostFinding{Event: ev(kind, sev, summary, detail)})
	}
	switch program {
	case "sudo":
		if m := sudoFailed.FindStringSubmatch(msg); m != nil {
			add("sudo_failed", sevAlert, fmt.Sprintf("%s gave a wrong sudo password %s time(s)", tidy(m[1], 40), m[2]), tidy(m[3], 300))
		} else if m := sudoDenied.FindStringSubmatch(msg); m != nil {
			add("sudo_denied", sevAlert, fmt.Sprintf("%s tried sudo but is not allowed to", tidy(m[1], 40)), tidy(m[2], 300))
		} else if m := sudoRan.FindStringSubmatch(msg); m != nil {
			user, as, cmd := tidy(m[1], 40), tidy(m[3], 40), tidy(m[4], 300)
			out = append(out, hostFinding{Event: store.HostEvent{Key: "sudo-user|" + user, At: at, Kind: "sudo_user", Severity: sevAlert,
				Summary: fmt.Sprintf("First sudo by %s that Berth has recorded", user), Detail: fmt.Sprintf("Ran as %s: %s", as, cmd)}})
			add("sudo_cmd", sevDigest, fmt.Sprintf("%s ran as %s: %s", user, as, tidy(cmd, 120)), cmd)
		} else if m := pamFailure.FindStringSubmatch(msg); m != nil {
			add("sudo_authfail", sevDigest, fmt.Sprintf("Failed sudo password for %s", tidy(m[2], 40)), "")
		}
	case "su", "su-l":
		if m := suOpened.FindStringSubmatch(msg); m != nil {
			to, who := tidy(m[1], 40), tidy(m[2], 40)
			sev := sevDigest
			if to == "root" {
				sev = sevAlert
			}
			add("su", sev, fmt.Sprintf("%s switched to %s with su", who, to), "On "+tidy(m[3], 40))
		} else if m := pamFailure.FindStringSubmatch(msg); m != nil {
			add("su_failed", sevDigest, fmt.Sprintf("Failed su password for %s", tidy(m[2], 40)), "")
		}
	case "useradd":
		if m := userAdded.FindStringSubmatch(msg); m != nil {
			add("new_user", sevAlert, fmt.Sprintf("User account created: %s", tidy(m[1], 40)), tidy(msg, 300))
		}
	case "userdel":
		if m := userDeleted.FindStringSubmatch(msg); m != nil {
			add("user_deleted", sevAlert, fmt.Sprintf("User account deleted: %s", tidy(m[1], 40)), "")
		}
	case "usermod", "gpasswd", "adduser":
		if m := groupAdded.FindStringSubmatch(msg); m != nil {
			user, group := tidy(m[1], 40), tidy(m[2], 40)
			sev := sevDigest
			if privilegedGroups[group] {
				sev = sevAlert
			}
			add("group_add", sev, fmt.Sprintf("%s added to group %s", user, group), "")
		}
	case "passwd", "chpasswd":
		if m := passwordDone.FindStringSubmatch(msg); m != nil {
			add("password_changed", sevAlert, fmt.Sprintf("Password changed for %s", tidy(m[1], 40)), "")
		}
	}
	return out
}

// CheckAuth reads new sudo, su and account lines and reports them.
func (h *HostWatch) CheckAuth(ctx context.Context, now time.Time) {
	var found []hostFinding
	path := h.authLog()
	err := h.follow.scan(path, authNeedles, func(line string) {
		at, program, msg, ok := authLine(line, now)
		if !ok || now.Sub(at) > notifyWindow {
			return
		}
		found = append(found, classifyAuth(at, program, msg, line)...)
	})
	if err != nil {
		h.setStatus("auth", false, fmt.Sprintf("cannot read %s (%v): Berth's user needs read access, on Ubuntu the adm group", path, simplify(err)), now)
		return
	}
	first, err := h.baseline(ctx, "auth", now)
	if err != nil {
		h.setStatus("auth", false, err.Error(), now)
		return
	}
	for _, f := range found {
		h.emit(ctx, f.Event, f.Silent || first)
	}
	h.setStatus("auth", true, "reading "+path, now)
}
