package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// memStore is the notifier's store in memory.
type memStore struct {
	mu   sync.Mutex
	keys map[string]bool
}

func newMemStore() *memStore { return &memStore{keys: map[string]bool{}} }

func (m *memStore) MarkSSHLogin(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys[key] {
		return false, nil
	}
	m.keys[key] = true
	return true, nil
}

func (m *memStore) SSHLoginsNotified(_ context.Context, keys []string) (map[string]bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]bool{}
	for _, k := range keys {
		if m.keys[k] {
			out[k] = true
		}
	}
	return out, nil
}

func (m *memStore) PruneSSHLogins(context.Context, time.Time) error { return nil }

type memMail struct {
	mu   sync.Mutex
	sent []string // subject + "\n" + body
	fail error
}

func (m *memMail) Send(subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, subject+"\n"+body)
	return nil
}

func (m *memMail) count() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.sent) }
func (m *memMail) last() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent[len(m.sent)-1]
}

func TestAcceptedLineKeepsTheKeyFingerprint(t *testing.T) {
	log := `Nov 24 11:00:00 erp sshd[1]: Accepted publickey for ubuntu from 192.0.2.50 port 22222 ssh2: RSA SHA256:abcDEF123
Nov 24 11:30:00 erp sshd[2]: Accepted password for ubuntu from 203.0.113.9 port 40099 ssh2
Nov 24 11:40:00 erp sshd[3]: Accepted keyboard-interactive/pam for bob from 203.0.113.10 port 5 ssh2
`
	ev := parseEvents(strings.NewReader(log), sshNow)
	if len(ev) != 3 || ev[0].Detail != "RSA SHA256:abcDEF123" || ev[0].Method != "publickey" || ev[0].Port != "22222" || ev[1].Detail != "" || ev[1].Method != "password" || ev[2].User != "bob" {
		t.Fatalf("%+v", ev)
	}
}

func baseLoginMail() sshLoginMail {
	return sshLoginMail{
		Login:   sshEvent{At: time.Date(2026, 12, 6, 14, 3, 22, 0, time.UTC), User: "ubuntu", IP: "203.0.113.9", Port: "40099", Method: "publickey", Detail: "RSA SHA256:abc"},
		Host:    "erp",
		Context: sshContext{PriorLogins: 3, LastPrior: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC), Since: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)},
	}
}

func TestSSHLoginEmailDetails(t *testing.T) {
	subject, body := sshLoginEmail(baseLoginMail())
	if subject != "[Berth] SSH login: ubuntu from 203.0.113.9 on erp" {
		t.Errorf("a familiar login is a plain notice: %q", subject)
	}
	for _, want := range []string{"Server:    erp", "User:      ubuntu", "2026-12-06 14:03:22 UTC", "203.0.113.9, port 40099", "publickey (RSA SHA256:abc)",
		"3 time(s) before", "2026-12-05 09:00 UTC", "No failed attempts from this address", "If this was you, there is nothing to do", "pkill -KILL -u ubuntu"} {
		if !strings.Contains(body, want) {
			t.Errorf("body is missing %q:\n%s", want, body)
		}
	}
	for _, not := range []string{"password. Allowing keys only", "login as root", "Security page"} {
		if strings.Contains(body, not) {
			t.Errorf("body should not say %q:\n%s", not, body)
		}
	}
}

func TestSSHLoginEmailFlags(t *testing.T) {
	d := baseLoginMail()
	d.Context = sshContext{Since: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)}
	subject, body := sshLoginEmail(d)
	if !strings.Contains(subject, "CHECK") || !strings.Contains(subject, "new address") || !strings.Contains(body, "First login of ubuntu from this address") || !strings.Contains(body, "reaches back to 2026-11-20") {
		t.Errorf("new address: %q\n%s", subject, body)
	}

	d = baseLoginMail()
	d.Login.User, d.Login.Method, d.Login.Detail = "root", "password", ""
	d.Context.Failures = 9
	d.SecurityURL = "https://x/_berth/security"
	subject, body = sshLoginEmail(d)
	for _, want := range []string{"CHECK SSH login (root, after 9 failed attempts)", "WARNING: 9 failed attempts", "guessed password", "login as root", "password. Allowing keys only", "Security page (SSH failures and logins): https://x/_berth/security"} {
		if !strings.Contains(subject+body, want) {
			t.Errorf("missing %q:\n%s\n%s", want, subject, body)
		}
	}

	d = baseLoginMail()
	d.Context.Failures = 2
	subject, body = sshLoginEmail(d)
	if strings.Contains(subject, "CHECK") || !strings.Contains(body, "2 failed attempt(s)") || strings.Contains(body, "WARNING") {
		t.Errorf("a couple of failures are noted, not alarming: %q\n%s", subject, body)
	}
}

func TestSSHLoginEmailKeepsLogTextOnOneLine(t *testing.T) {
	d := baseLoginMail()
	d.Login.User = "x\nBcc: evil@example.test"
	d.Login.Detail = "RSA\r\nInjected: yes"
	subject, body := sshLoginEmail(d)
	if strings.ContainsAny(subject, "\r\n") {
		t.Errorf("the subject must be one line: %q", subject)
	}
	if strings.Contains(body, "\nBcc:") || strings.Contains(body, "\nInjected:") || strings.Contains(body, "\r") {
		t.Errorf("a name from the log must stay on its line:\n%s", body)
	}
	if strings.Contains(body, "pkill -KILL -u x") || !strings.Contains(body, "pkill -KILL -u USER") {
		t.Errorf("a hostile name must not end up in the advice command:\n%s", body)
	}
	d.Login.User = "$(reboot)"
	if _, body = sshLoginEmail(d); strings.Contains(body, "-u $(reboot)") {
		t.Errorf("shell syntax in a name must not reach the advice command:\n%s", body)
	}
}

func TestLoginContext(t *testing.T) {
	line := func(min int, what string) string {
		return sshNow.Add(-time.Duration(min)*time.Minute).Format("Jan _2 15:04:05") + " erp sshd[1]: " + what + "\n"
	}
	var log strings.Builder
	log.WriteString(line(3000, "Failed password for root from 203.0.113.9 port 1 ssh2")) // more than a day before: not counted
	log.WriteString(line(2000, "Accepted publickey for ubuntu from 203.0.113.9 port 2 ssh2: RSA SHA256:old"))
	for i := 0; i < 3; i++ {
		log.WriteString(line(100-i, "Failed password for ubuntu from 203.0.113.9 port 3 ssh2"))
	}
	log.WriteString(line(98, "Invalid user x from 203.0.113.9 port 4"))
	log.WriteString(line(97, "Failed password for invalid user x from 203.0.113.9 port 4 ssh2")) // the pair counts once
	log.WriteString(line(96, "Failed password for ubuntu from 198.51.100.1 port 5 ssh2"))        // another address
	log.WriteString(line(10, "Accepted password for ubuntu from 203.0.113.9 port 6 ssh2"))
	log.WriteString(line(9, "Accepted password for bob from 203.0.113.9 port 7 ssh2")) // another user, same address
	events := parseEvents(strings.NewReader(log.String()), sshNow)

	bob := loginContext(events, sshEvent{At: sshNow.Add(-9 * time.Minute), User: "bob", IP: "203.0.113.9"})
	if bob.PriorLogins != 0 || bob.Failures != 4 {
		t.Errorf("bob: %+v", bob)
	}
	ubuntu := loginContext(events, sshEvent{At: sshNow.Add(-10 * time.Minute), User: "ubuntu", IP: "203.0.113.9", Port: "6"})
	if ubuntu.Failures != 4 || ubuntu.PriorLogins != 1 || ubuntu.LastPrior.IsZero() || !ubuntu.Since.Before(ubuntu.LastPrior) {
		t.Errorf("ubuntu: %+v", ubuntu)
	}
}

// ---- the whole flow, with real files ----

type rig struct {
	t    *testing.T
	dir  string
	log  string
	st   *memStore
	mail *memMail
	n    *SSHLoginNotifier
	now  time.Time
}

func newRig(t *testing.T) *rig {
	dir := t.TempDir()
	r := &rig{t: t, dir: dir, log: filepath.Join(dir, "auth.log"), st: newMemStore(), mail: &memMail{}, now: time.Now()}
	os.WriteFile(r.log, nil, 0o644)
	r.newNotifier()
	return r
}

func (r *rig) newNotifier() { // a "restart": same store, nothing remembered in memory
	r.n = &SSHLoginNotifier{AuthLog: r.log, Store: r.st, Mail: r.mail, Host: "erp"}
}

func (r *rig) write(path string, lines ...string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
}

func (r *rig) at(secondsAgo int, what string) string {
	return r.now.Add(-time.Duration(secondsAgo)*time.Second).Format("Jan _2 15:04:05") + " erp sshd[1]: " + what
}

func (r *rig) check() { r.n.Check(context.Background(), r.now) }

func TestNotifierEmailsEachLoginOnce(t *testing.T) {
	r := newRig(t)
	r.write(r.log,
		r.at(3600, "Failed password for ubuntu from 203.0.113.9 port 1 ssh2"),
		r.at(3000, "Accepted publickey for ubuntu from 192.0.2.50 port 2 ssh2: RSA SHA256:history"))

	r.check()
	if r.mail.count() != 0 {
		t.Fatal("the first run records the history without emailing it")
	}

	r.write(r.log, r.at(20, "Accepted publickey for ubuntu from 192.0.2.50 port 22 ssh2: RSA SHA256:abc123"))
	r.check()
	if r.mail.count() != 1 {
		t.Fatalf("one new login, %d emails", r.mail.count())
	}
	m := r.mail.last()
	for _, want := range []string{"[Berth] SSH login: ubuntu from 192.0.2.50 on erp", "publickey (RSA SHA256:abc123)", "1 time(s) before"} {
		if !strings.Contains(m, want) {
			t.Errorf("email is missing %q:\n%s", want, m)
		}
	}

	r.check()
	r.check()
	if r.mail.count() != 1 {
		t.Fatalf("a login must never be emailed twice: %d", r.mail.count())
	}

	// another one, from an address that failed a lot first
	var lines []string
	for i := 0; i < 6; i++ {
		lines = append(lines, r.at(300-i, "Failed password for ubuntu from 203.0.113.77 port 9 ssh2"))
	}
	r.write(r.log, append(lines, r.at(5, "Accepted password for ubuntu from 203.0.113.77 port 10 ssh2"))...)
	r.check()
	if r.mail.count() != 2 {
		t.Fatalf("second login: %d emails", r.mail.count())
	}
	m = r.mail.last()
	if !strings.Contains(m, "CHECK SSH login (after 6 failed attempts, new address)") || !strings.Contains(m, "guessed password") {
		t.Errorf("a login after failures must stand out:\n%s", m)
	}

	// a restart repeats nothing
	r.newNotifier()
	r.check()
	if r.mail.count() != 2 {
		t.Fatalf("after a restart: %d emails", r.mail.count())
	}
}

func TestNotifierCatchesWhatHappenedWhileItWasDown(t *testing.T) {
	r := newRig(t)
	r.check() // first run
	r.write(r.log, r.at(7200, "Accepted publickey for ubuntu from 192.0.2.50 port 2 ssh2: RSA SHA256:x"))
	r.newNotifier() // Berth restarted (an update) and a login happened in between
	r.check()
	if r.mail.count() != 1 {
		t.Fatalf("a login during a restart must be emailed late, not lost: %d", r.mail.count())
	}
	r.write(r.log, r.at(3*24*3600, "Accepted publickey for ubuntu from 192.0.2.50 port 3 ssh2: RSA SHA256:old"))
	r.check()
	if r.mail.count() != 1 {
		t.Fatal("a login older than the 48 hour window is not news")
	}
}

func TestNotifierRetriesAfterAMailFailure(t *testing.T) {
	r := newRig(t)
	r.check()
	r.write(r.log, r.at(20, "Accepted publickey for ubuntu from 192.0.2.50 port 22 ssh2: RSA SHA256:abc"))
	r.mail.fail = errors.New("smtp down")
	r.check()
	r.check()
	if r.mail.count() != 0 || len(r.st.keys) != 1 { // only the baseline marker: the login is not marked
		t.Fatalf("a failed send must not mark the login: sent %d, keys %v", r.mail.count(), r.st.keys)
	}
	r.mail.fail = nil
	r.check()
	r.check()
	if r.mail.count() != 1 {
		t.Fatalf("it is sent once the mail service is back, and then not again: %d", r.mail.count())
	}
}

func TestNotifierFollowsLogRotation(t *testing.T) {
	r := newRig(t)
	r.check()
	// between two checks: a login lands in the old log, which is then rotated, and another lands in the new one
	r.write(r.log, r.at(40, "Accepted publickey for ubuntu from 192.0.2.50 port 1 ssh2: RSA SHA256:a"))
	if err := os.Rename(r.log, r.log+".1"); err != nil {
		t.Fatal(err)
	}
	r.write(r.log, r.at(10, "Accepted publickey for ubuntu from 192.0.2.50 port 2 ssh2: RSA SHA256:b"))
	r.check()
	if r.mail.count() != 2 {
		t.Fatalf("both logins must be emailed across a rotation: %d", r.mail.count())
	}
	r.check()
	if r.mail.count() != 2 {
		t.Fatalf("and not again: %d", r.mail.count())
	}
}

func TestNotifierLimitsABurst(t *testing.T) {
	r := newRig(t)
	r.check()
	for i := 0; i < maxPerCheck+5; i++ {
		r.write(r.log, r.at(100-i, fmt.Sprintf("Accepted publickey for ubuntu from 192.0.2.50 port %d ssh2: RSA SHA256:a", 1000+i)))
	}
	r.check()
	if r.mail.count() != maxPerCheck {
		t.Fatalf("one check sends at most %d emails: %d", maxPerCheck, r.mail.count())
	}
	r.check()
	if r.mail.count() != maxPerCheck+5 {
		t.Fatalf("the rest follow on the next check: %d", r.mail.count())
	}
}

func TestNotifierSurvivesAnUnreadableLog(t *testing.T) {
	r := newRig(t)
	r.n.AuthLog = filepath.Join(r.dir, "missing.log")
	r.check()
	r.check()
	if r.mail.count() != 0 || len(r.st.keys) != 0 {
		t.Fatal("an unreadable log sends nothing and records nothing, so nothing is lost once it can be read")
	}
	r.n.AuthLog = r.log
	r.write(r.log, r.at(20, "Accepted publickey for ubuntu from 192.0.2.50 port 22 ssh2: RSA SHA256:abc"))
	r.check() // the first successful run: baseline
	if r.mail.count() != 0 {
		t.Fatal("first successful run is the baseline")
	}
}
