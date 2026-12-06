package security

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	engine "github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/store"
)

// memHost is the host watch's store in memory, with the same rules as the SQL: one row per key, and a silent
// row counts as already emailed and digested.
type memHost struct {
	mu     sync.Mutex
	events []*store.HostEvent
}

func (m *memHost) RecordHostEvent(_ context.Context, e store.HostEvent, silent bool) (store.HostEvent, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.events {
		if x.Key == e.Key {
			return *x, false, nil
		}
	}
	e.ID = int64(len(m.events) + 1)
	if silent {
		now := time.Now()
		e.EmailedAt, e.DigestedAt = &now, &now
	}
	m.events = append(m.events, &e)
	return e, true, nil
}

func (m *memHost) PendingHostAlerts(_ context.Context, since time.Time) ([]store.HostEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.HostEvent
	for _, e := range m.events {
		if e.Severity == sevAlert && e.EmailedAt == nil && !e.At.Before(since) {
			out = append(out, *e)
		}
	}
	return out, nil
}

func (m *memHost) MarkHostEmailed(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.events[id-1].EmailedAt = &now
	return nil
}

func (m *memHost) PendingHostDigest(context.Context) ([]store.HostEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.HostEvent
	for _, e := range m.events {
		if e.Severity == sevDigest && e.DigestedAt == nil {
			out = append(out, *e)
		}
	}
	return out, nil
}

func (m *memHost) MarkHostDigested(_ context.Context, ids []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, id := range ids {
		m.events[id-1].DigestedAt = &now
	}
	return nil
}

func (m *memHost) PruneHostEvents(context.Context, time.Time) error { return nil }

func (m *memHost) kinds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, e := range m.events {
		if e.Severity != "marker" {
			out = append(out, e.Kind)
		}
	}
	return out
}

var hostNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func newWatch(t *testing.T) (*HostWatch, *memHost, *memMail) {
	t.Helper()
	st, mail := &memHost{}, &memMail{}
	return &HostWatch{Store: st, Mail: mail, Host: "erp", AuthLog: filepath.Join(t.TempDir(), "auth.log"),
		Projects: func(context.Context) (map[string]bool, error) { return map[string]bool{"shop": true}, nil }}, st, mail
}

func TestClassifyAuth(t *testing.T) {
	cases := []struct {
		name, line, kind, sev string
	}{
		{"wrong password", `Nov 24 11:00:00 erp sudo: bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls`, "sudo_failed", sevAlert},
		{"not allowed", `Nov 24 11:00:00 erp sudo: eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/id`, "sudo_denied", sevAlert},
		{"pam failure", `Nov 24 11:00:00 erp sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob`, "sudo_authfail", sevDigest},
		{"su to root", `2026-11-24T11:00:00.123456+00:00 erp su: (to root) bob on pts/1`, "su", sevAlert},
		{"su to a user", `Nov 24 11:00:00 erp su: (to app) bob on pts/1`, "su", sevDigest},
		{"new user", `Nov 24 11:00:00 erp useradd[5]: new user: name=mallory, UID=1002, GID=1002, home=/home/mallory, shell=/bin/bash`, "new_user", sevAlert},
		{"deleted user", `Nov 24 11:00:00 erp userdel[5]: delete user 'old'`, "user_deleted", sevAlert},
		{"sudo group", `Nov 24 11:00:00 erp usermod[5]: add 'mallory' to group 'sudo'`, "group_add", sevAlert},
		{"docker group", `Nov 24 11:00:00 erp usermod[5]: add 'mallory' to group 'docker'`, "group_add", sevAlert},
		{"plain group", `Nov 24 11:00:00 erp usermod[5]: add 'mallory' to group 'staff'`, "group_add", sevDigest},
		{"password", `Nov 24 11:00:00 erp passwd[5]: pam_unix(passwd:chauthtok): password changed for bob`, "password_changed", sevAlert},
	}
	for _, c := range cases {
		at, program, msg, ok := authLine(c.line, hostNow)
		if !ok {
			t.Fatalf("%s: line not understood", c.name)
		}
		got := classifyAuth(at, program, msg, c.line)
		if len(got) != 1 || got[0].Event.Kind != c.kind || got[0].Event.Severity != c.sev {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// a run of sudo makes the digest line and, for a user not seen before, the first-sudo alert
	line := `Nov 24 11:00:00 erp sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update`
	at, p, msg, _ := authLine(line, hostNow)
	got := classifyAuth(at, p, msg, line)
	if len(got) != 2 || got[0].Event.Kind != "sudo_user" || got[0].Event.Key != "sudo-user|bob" || got[1].Event.Kind != "sudo_cmd" || got[1].Event.Severity != sevDigest {
		t.Fatalf("%+v", got)
	}
	// lines that mean nothing
	for _, l := range []string{`Nov 24 11:00:00 erp CRON[9]: pam_unix(cron:session): session opened`, `Nov 24 11:00:00 erp su: pam_unix(su:session): session closed for user app`} {
		at, p, msg, ok := authLine(l, hostNow)
		if ok && len(classifyAuth(at, p, msg, l)) != 0 {
			t.Errorf("should be ignored: %s", l)
		}
	}
}

func TestClassifyAuthKeepsHostileTextToOneLine(t *testing.T) {
	line := "Nov 24 11:00:00 erp sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c 'x'\x1b[31m" + strings.Repeat("A", 5000)
	at, p, msg, _ := authLine(line, hostNow)
	for _, f := range classifyAuth(at, p, msg, line) {
		for _, s := range []string{f.Event.Summary, f.Event.Detail} {
			if strings.ContainsAny(s, "\n\r\x1b") || len([]rune(s)) > 700 {
				t.Fatalf("not tidy (%d): %q", len(s), s[:60])
			}
		}
	}
}

func TestParseSSAndClassifyPorts(t *testing.T) {
	out := `LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
LISTEN 0 4096 [::]:22 [::]:*
LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*
LISTEN 0 4096 *:8001 *:*
LISTEN 0 4096 [::1]:631 [::]:*
LISTEN 0 4096 [fe80::1%eth0]:9999 [::]:*
garbage
`
	ls := parseSS(out)
	got := map[int]bool{}
	for _, l := range ls {
		got[l.Port] = l.Exposed
	}
	if len(ls) != 5 || !got[22] || got[5432] || !got[8001] || got[631] || !got[9999] {
		t.Fatalf("%+v", ls)
	}
	published := map[string][]engine.PortOwner{"tcp|8001": {{Container: "shop-web-1", Project: "shop"}}}
	managed := map[string]bool{"shop": true}
	var exposed22, ours8001, local5432 hostFinding
	for _, f := range classifyPorts(ls, published, managed, hostNow) {
		switch f.Event.Key {
		case "port|tcp|22|exposed":
			exposed22 = f
		case "port|tcp|8001|exposed":
			ours8001 = f
		case "port|tcp|5432|local":
			local5432 = f
		}
	}
	if exposed22.Silent || exposed22.Event.Severity != sevAlert || !ours8001.Silent || local5432.Silent || local5432.Event.Severity != sevDigest {
		t.Fatalf("%+v / %+v / %+v", exposed22, ours8001, local5432)
	}
	// a port published on IPv4 and IPv6 names its container once
	dup := map[string][]engine.PortOwner{"tcp|22": {{Container: "web", Project: "x"}, {Container: "web", Project: "x"}}}
	for _, f := range classifyPorts(ls, dup, managed, hostNow) {
		if f.Event.Key == "port|tcp|22|exposed" && strings.Count(f.Event.Detail, "web") != 1 {
			t.Fatalf("container named twice: %s", f.Event.Detail)
		}
	}
	// the same port published by a container of another project is not ours
	published["tcp|8001"] = append(published["tcp|8001"], engine.PortOwner{Container: "x", Project: "other"})
	for _, f := range classifyPorts(ls, published, managed, hostNow) {
		if f.Event.Key == "port|tcp|8001|exposed" && f.Silent {
			t.Fatal("a port published by a stranger's container must not be silent")
		}
	}
}

func TestHealthTestIsExact(t *testing.T) {
	raw := []byte(`{"Config":{"Healthcheck":{"Test":["CMD-SHELL","curl -f http://localhost/ || exit 1"]}}}`)
	if got := healthTest(raw); got != "/bin/sh -c curl -f http://localhost/ || exit 1" {
		t.Fatal(got)
	}
	if got := healthTest([]byte(`{"Config":{"Healthcheck":{"Test":["CMD","pg_isready","-U","app"]}}}`)); got != "pg_isready -U app" {
		t.Fatal(got)
	}
	if healthTest([]byte(`{"Config":{"Healthcheck":{"Test":["NONE"]}}}`)) != "" || healthTest([]byte(`{}`)) != "" || healthTest([]byte(`nope`)) != "" {
		t.Fatal("no healthcheck must give an empty test")
	}
}

func TestDockerEvents(t *testing.T) {
	h, st, mail := newWatch(t)
	h.inspect = func(_ context.Context, id string) ([]byte, error) {
		return []byte(`{"Config":{"Healthcheck":{"Test":["CMD","pg_isready"]}},"HostConfig":{"Privileged":true}}`), nil
	}
	ctx := context.Background()
	ev := func(action, project string, nano int64) engine.Event {
		return engine.Event{Action: action, ID: "abc123", Name: "box", Image: "alpine", Project: project, At: hostNow, Nano: nano}
	}

	h.onDockerEvent(ctx, ev("exec_create: pg_isready", "shop", 1))       // its own healthcheck
	h.onDockerEvent(ctx, ev("exec_create: sh -c pg_isready", "shop", 2)) // ends like the healthcheck but is another command
	h.onDockerEvent(ctx, ev("exec_create: /bin/sh", "shop", 3))
	h.onDockerEvent(ctx, ev("create", "shop", 4)) // Berth's own app
	h.onDockerEvent(ctx, ev("create", "", 5))     // someone's docker run
	if got := strings.Join(st.kinds(), ","); got != "docker_exec,docker_exec,docker_new_container" {
		t.Fatalf("kinds: %s", got)
	}
	if mail.count() != 3 || !strings.Contains(mail.last(), "Runs privileged") {
		t.Fatalf("mails %d: %s", mail.count(), mail.last())
	}
	h.onDockerEvent(ctx, ev("create", "", 5)) // the same event again, as after a reconnect
	if mail.count() != 3 {
		t.Fatal("a repeated event must not be mailed twice")
	}

	// while a deploy runs, a new container goes to the digest instead of an email
	h.Busy = func() bool { return true }
	h.onDockerEvent(ctx, ev("create", "", 6))
	if mail.count() != 3 || st.events[len(st.events)-1].Severity != sevDigest {
		t.Fatal("created during a deploy: digest, no email")
	}
}

func TestDockerStrangerWithUnreadableProjectsIsReported(t *testing.T) {
	h, _, mail := newWatch(t)
	h.Projects = func(context.Context) (map[string]bool, error) { return nil, errors.New("db down") }
	h.inspect = func(context.Context, string) ([]byte, error) { return nil, errors.New("gone") }
	h.onDockerEvent(context.Background(), engine.Event{Action: "create", ID: "x", Name: "n", Project: "shop", At: hostNow, Nano: 1})
	if mail.count() != 1 || !strings.Contains(mail.last(), "could not be read") {
		t.Fatal("when the app list cannot be read, report rather than stay silent")
	}
}

func writeLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(strings.Join(lines, "\n") + "\n")
}

const (
	sudoBob   = `Nov 24 11:00:00 erp sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update`
	sudoAlice = `Nov 24 11:10:00 erp sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls`
	newUser   = `Nov 24 11:20:00 erp useradd[5]: new user: name=mallory, UID=1002, GID=1002, home=/home/mallory, shell=/bin/bash`
)

func TestAuthFirstRunIsSilentThenAlertsOnceEach(t *testing.T) {
	h, st, mail := newWatch(t)
	ctx := context.Background()
	writeLog(t, h.AuthLog, sudoBob, newUser) // already in the log when Berth starts

	h.CheckAuth(ctx, hostNow)
	if mail.count() != 0 {
		t.Fatalf("the first run must not email what was already there: %d", mail.count())
	}
	h.CheckAuth(ctx, hostNow.Add(time.Minute))
	if mail.count() != 0 {
		t.Fatal("still nothing to say")
	}

	appendLog(t, h.AuthLog, sudoAlice, `Nov 24 11:30:00 erp usermod[7]: add 'mallory' to group 'sudo'`)
	now := hostNow.Add(2 * time.Minute)
	h.CheckAuth(ctx, now)
	// alice's first sudo + mallory in sudo = 2 alerts; alice's command goes to the digest
	if mail.count() != 2 {
		t.Fatalf("want 2 emails, got %d (%v)", mail.count(), st.kinds())
	}
	h.CheckAuth(ctx, now.Add(time.Minute))
	if mail.count() != 2 {
		t.Fatal("nothing is mailed twice")
	}

	// bob's second sudo is no longer a first
	appendLog(t, h.AuthLog, `Nov 24 11:40:00 erp sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/true`)
	h.CheckAuth(ctx, now.Add(2*time.Minute))
	if mail.count() != 2 {
		t.Fatal("a known sudo user is not an alert")
	}
}

func TestAlertEmailFailureIsRetriedAndRestartRepeatsNothing(t *testing.T) {
	h, st, mail := newWatch(t)
	ctx := context.Background()
	writeLog(t, h.AuthLog, sudoBob)
	h.CheckAuth(ctx, hostNow)

	appendLog(t, h.AuthLog, newUser)
	mail.fail = errors.New("smtp down")
	h.CheckAuth(ctx, hostNow.Add(time.Minute))
	if mail.count() != 0 {
		t.Fatal("mail is down")
	}
	mail.fail = nil
	h.Flush(ctx, hostNow.Add(2*time.Minute))
	if mail.count() != 1 || !strings.Contains(mail.last(), "mallory") {
		t.Fatalf("the alert must go out when mail is back: %d", mail.count())
	}
	h.Flush(ctx, hostNow.Add(3*time.Minute))
	if mail.count() != 1 {
		t.Fatal("sent once")
	}

	// Berth restarts: a new watcher over the same database and the same log
	h2 := &HostWatch{Store: st, Mail: mail, Host: "erp", AuthLog: h.AuthLog}
	h2.CheckAuth(ctx, hostNow.Add(4*time.Minute))
	h2.Flush(ctx, hostNow.Add(5*time.Minute))
	if mail.count() != 1 {
		t.Fatalf("a restart must not repeat anything: %d", mail.count())
	}
}

func TestPortsFirstRunSilentThenNewPortAlerts(t *testing.T) {
	h, _, mail := newWatch(t)
	ctx := context.Background()
	ports := []listener{{Addr: "0.0.0.0", Port: 22, Exposed: true}}
	h.listPorts = func(context.Context) ([]listener, error) { return ports, nil }
	h.publishedPorts = func(context.Context) (map[string][]engine.PortOwner, error) {
		return map[string][]engine.PortOwner{}, nil
	}

	h.CheckPorts(ctx, hostNow)
	h.CheckPorts(ctx, hostNow.Add(time.Minute))
	if mail.count() != 0 {
		t.Fatal("known ports are not news")
	}
	ports = append(ports, listener{Addr: "0.0.0.0", Port: 4444, Exposed: true})
	h.CheckPorts(ctx, hostNow.Add(2*time.Minute))
	h.CheckPorts(ctx, hostNow.Add(3*time.Minute))
	if mail.count() != 1 || !strings.Contains(mail.last(), "tcp 4444") || !strings.Contains(mail.last(), "HOST ALERT") {
		t.Fatalf("one alert for the new port: %d", mail.count())
	}
}

func TestDigestIsSentOncePerDayAndOnlyWhenDue(t *testing.T) {
	h, st, mail := newWatch(t)
	ctx := context.Background()
	h.DigestHour = 7
	at := time.Date(2026, 11, 24, 3, 0, 0, 0, time.UTC)
	st.RecordHostEvent(ctx, store.HostEvent{Key: "a", At: at, Kind: "sudo_cmd", Severity: sevDigest, Summary: "bob ran as root: apt update"}, false)

	early := time.Date(2026, 11, 24, 6, 59, 0, 0, time.UTC)
	h.Flush(ctx, early)
	if mail.count() != 0 {
		t.Fatal("not due yet")
	}
	due := time.Date(2026, 11, 24, 7, 0, 0, 0, time.UTC)
	h.Flush(ctx, due)
	if mail.count() != 1 || !strings.Contains(mail.last(), "apt update") {
		t.Fatalf("digest due: %d", mail.count())
	}
	h.Flush(ctx, due.Add(time.Hour))
	h2 := &HostWatch{Store: st, Mail: mail, Host: "erp"} // restarted the same day
	st.RecordHostEvent(ctx, store.HostEvent{Key: "b", At: due, Kind: "sudo_cmd", Severity: sevDigest, Summary: "later"}, false)
	h2.Flush(ctx, due.Add(2*time.Hour))
	if mail.count() != 1 {
		t.Fatalf("one digest a day, even across a restart: %d", mail.count())
	}
	next := due.Add(24 * time.Hour)
	h2.Flush(ctx, next)
	if mail.count() != 2 || !strings.Contains(mail.last(), "later") {
		t.Fatalf("the next day's digest: %d", mail.count())
	}
	h2.Flush(ctx, next.Add(24*time.Hour))
	if mail.count() != 2 {
		t.Fatal("an empty day sends nothing")
	}
}

func TestDigestRetriesAfterAFailedSend(t *testing.T) {
	h, st, mail := newWatch(t)
	ctx := context.Background()
	st.RecordHostEvent(ctx, store.HostEvent{Key: "a", At: hostNow.Add(-time.Hour), Kind: "su", Severity: sevDigest, Summary: "x"}, false)
	mail.fail = errors.New("down")
	h.Flush(ctx, hostNow)
	mail.fail = nil
	h.Flush(ctx, hostNow.Add(time.Minute))
	if mail.count() != 1 {
		t.Fatalf("the digest must go out once mail is back: %d", mail.count())
	}
}

func TestNoMailerMeansRecordedButNothingSent(t *testing.T) {
	h, st, _ := newWatch(t)
	h.Mail = nil
	ctx := context.Background()
	writeLog(t, h.AuthLog, sudoBob)
	h.CheckAuth(ctx, hostNow)
	appendLog(t, h.AuthLog, newUser)
	h.CheckAuth(ctx, hostNow.Add(time.Minute))
	h.Flush(ctx, hostNow.Add(2*time.Minute))
	if got := strings.Join(st.kinds(), ","); !strings.Contains(got, "new_user") {
		t.Fatalf("still recorded for the page: %s", got)
	}
}

func TestAuthLogUnreadableIsShownNotSwallowed(t *testing.T) {
	h, _, _ := newWatch(t)
	h.AuthLog = filepath.Join(t.TempDir(), "missing.log")
	h.CheckAuth(context.Background(), hostNow)
	s := h.Status()
	if len(s) != 1 || s[0].Name != "auth" || s[0].OK || !strings.Contains(s[0].Note, "adm") {
		t.Fatalf("%+v", s)
	}
}

func TestAlertEmailText(t *testing.T) {
	e := store.HostEvent{Kind: "sudo_denied", At: hostNow, Summary: "eve\nBcc: x@evil tried sudo", Detail: "line1\r\nline2"}
	subject, body := hostAlertEmail("erp", e, "https://berth.example/")
	if strings.ContainsAny(subject, "\r\n") || !strings.HasPrefix(subject, "[Berth] HOST ALERT (sudo refused)") {
		t.Fatalf("subject: %q", subject)
	}
	if strings.Contains(body, "\nBcc:") || !strings.Contains(body, "2026-11-24 12:00:00 UTC") || !strings.Contains(body, "https://berth.example/security") || strings.Contains(body, "//security") {
		t.Fatalf("body:\n%s", body)
	}
}

func TestDigestEmailIsCapped(t *testing.T) {
	var evs []store.HostEvent
	for i := 0; i < digestLines+15; i++ {
		evs = append(evs, store.HostEvent{Kind: "sudo_cmd", At: hostNow.Add(time.Duration(i) * time.Minute), Summary: "cmd"})
	}
	subject, body := hostDigestEmail("erp", evs, "")
	if !strings.Contains(subject, "55 event(s)") || !strings.Contains(body, "and 15 more") || strings.Count(body, "\n- ") != digestLines || strings.Contains(body, "/security") {
		t.Fatalf("%s\n%s", subject, body)
	}
}
