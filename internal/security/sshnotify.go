package security

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

// This file emails every successful SSH login to the server. It reads the same log as the Security page,
// but on its own, every minute, so an email follows a login within about a minute.

// Mailer sends an email; monitor's mailers satisfy it.
type Mailer interface {
	Send(subject, body string) error
}

// loginStore remembers which logins were already dealt with (Store implements it).
type loginStore interface {
	MarkSSHLogin(ctx context.Context, key string) (bool, error)
	SSHLoginsNotified(ctx context.Context, keys []string) (map[string]bool, error)
	PruneSSHLogins(ctx context.Context, before time.Time) error
}

const (
	baselineKey = "~baseline"
	// notifyWindow is how far back a login still gets its email, so one that happened while Berth was down
	// or the mail server was out is sent late rather than never.
	notifyWindow = 48 * time.Hour
	// maxPerCheck bounds the emails of one check, so a burst of logins cannot flood the mail service.
	maxPerCheck = 20
)

// SSHLoginNotifier emails each successful SSH login once.
type SSHLoginNotifier struct {
	AuthLog   string // DefaultAuthLog unless set
	Store     loginStore
	Mail      Mailer
	Host      string        // the server's name for the email; the hostname unless set
	Interval  time.Duration // a minute unless set
	PublicURL string        // base URL of Berth, for the link in the email

	started  bool
	prev     os.FileInfo
	prevSize int64
	lastErr  string
}

func (n *SSHLoginNotifier) path() string {
	if n.AuthLog == "" {
		return DefaultAuthLog
	}
	return n.AuthLog
}

// Run checks now and then every Interval until ctx ends.
func (n *SSHLoginNotifier) Run(ctx context.Context) {
	every := n.Interval
	if every <= 0 {
		every = time.Minute
	}
	for {
		n.Check(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// quietly logs a problem once, not every minute.
func (n *SSHLoginNotifier) quietly(msg string) {
	if msg != n.lastErr {
		n.lastErr = msg
		log.Print(msg)
	}
}

func loginKey(e sshEvent) string {
	return fmt.Sprintf("%d|%s|%s|%s", e.At.Unix(), e.User, e.IP, e.Port)
}

// scanAccepted reads successful logins from one log file. Only lines that say "Accepted" are looked at
// closely, so scanning a big log every minute stays cheap.
func scanAccepted(path string, now time.Time) ([]sshEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []sshEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if !bytes.Contains(sc.Bytes(), []byte("Accepted ")) {
			continue
		}
		at, msg, ok := logTime(sc.Text(), now)
		if !ok {
			continue
		}
		if m := acceptedMsg.FindStringSubmatch(msg); m != nil {
			out = append(out, sshEvent{At: at, User: m[2], IP: m[3], Port: m[4], Method: m[1], Detail: strings.TrimSpace(m[5])})
		}
	}
	return out, sc.Err()
}

// recent returns the logins in the current log. The previous (rotated) log is read too on the first check
// and right after a rotation, so nothing between two checks is missed.
func (n *SSHLoginNotifier) recent(now time.Time) ([]sshEvent, error) {
	path := n.path()
	cur, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	rotated := n.prev != nil && (!os.SameFile(n.prev, cur) || cur.Size() < n.prevSize)
	var paths []string
	if !n.started || rotated {
		paths = append(paths, path+".1")
	}
	paths = append(paths, path)
	var out []sshEvent
	for _, p := range paths {
		evs, err := scanAccepted(p, now)
		if err != nil {
			if p != path && os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		out = append(out, evs...)
	}
	n.started, n.prev, n.prevSize = true, cur, cur.Size()
	var keep []sshEvent
	for _, e := range out {
		if now.Sub(e.At) <= notifyWindow {
			keep = append(keep, e)
		}
	}
	return keep, nil
}

// Check sends the emails for logins it has not dealt with yet.
func (n *SSHLoginNotifier) Check(ctx context.Context, now time.Time) {
	events, err := n.recent(now)
	if err != nil {
		n.quietly(fmt.Sprintf("SSH login emails: cannot read %s (%v). Berth's user needs read access to it: on Ubuntu, add it to the adm group", n.path(), simplify(err)))
		return
	}
	n.lastErr = ""
	first, err := n.Store.MarkSSHLogin(ctx, baselineKey)
	if err != nil {
		n.quietly("SSH login emails: " + err.Error())
		return
	}
	if first { // the very first run: what is in the log already is history, not news
		for _, e := range events {
			n.Store.MarkSSHLogin(ctx, loginKey(e))
		}
		log.Printf("SSH login emails on: %d earlier login(s) in the log are not emailed", len(events))
		return
	}
	keys := make([]string, len(events))
	for i, e := range events {
		keys[i] = loginKey(e)
	}
	done, err := n.Store.SSHLoginsNotified(ctx, keys)
	if err != nil {
		n.quietly("SSH login emails: " + err.Error())
		return
	}
	var fresh []sshEvent
	for _, e := range events {
		if !done[loginKey(e)] {
			fresh = append(fresh, e)
		}
	}
	if len(fresh) == 0 {
		return
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].At.Before(fresh[j].At) })
	if len(fresh) > maxPerCheck {
		fresh = fresh[:maxPerCheck]
	}
	all, err := ReadAuthLog(n.path(), now) // the whole picture, only now that there is something to say
	if err != nil {
		n.quietly(fmt.Sprintf("SSH login emails: cannot read %s: %v", n.path(), err))
		return
	}
	host := n.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	for _, e := range fresh {
		d := sshLoginMail{Login: e, Host: host, Context: loginContext(all, e)}
		if n.PublicURL != "" {
			d.SecurityURL = n.PublicURL + "/security"
		}
		subject, body := sshLoginEmail(d)
		if err := n.Mail.Send(subject, body); err != nil {
			log.Printf("SSH login email for %s from %s not sent (will retry): %v", e.User, e.IP, err)
			continue // not marked, so the next check tries again
		}
		n.Store.MarkSSHLogin(ctx, loginKey(e))
	}
	n.Store.PruneSSHLogins(ctx, now.Add(-30*24*time.Hour))
}

// sshContext is what the log says about a login's address.
type sshContext struct {
	Failures    int       // failed attempts from the address in the 24 hours before the login
	PriorLogins int       // earlier logins of the same user from the same address
	LastPrior   time.Time // the latest of them
	Since       time.Time // how far back the log reaches
}

func loginContext(events []sshEvent, l sshEvent) sshContext {
	var c sshContext
	fails, logins := splitEvents(events)
	for _, f := range fails {
		if f.IP == l.IP && f.At.Before(l.At) && l.At.Sub(f.At) <= 24*time.Hour {
			c.Failures++
		}
	}
	for _, p := range logins {
		if p.User == l.User && p.IP == l.IP && p.At.Before(l.At) {
			c.PriorLogins++
			if p.At.After(c.LastPrior) {
				c.LastPrior = p.At
			}
		}
	}
	for _, e := range events {
		if c.Since.IsZero() || e.At.Before(c.Since) {
			c.Since = e.At
		}
	}
	return c
}

type sshLoginMail struct {
	Login       sshEvent
	Host        string
	Context     sshContext
	SecurityURL string
}

func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s))
}

// sshLoginEmail writes the subject and body. The names and addresses come from the log, which a visitor
// influences (a user name is whatever they typed), so they are kept on one line.
func sshLoginEmail(d sshLoginMail) (subject, body string) {
	l, c := d.Login, d.Context
	user, ip := oneLine(l.User), oneLine(l.IP)
	var flags []string
	if user == "root" {
		flags = append(flags, "root")
	}
	if c.Failures >= flagThreshold {
		flags = append(flags, fmt.Sprintf("after %d failed attempts", c.Failures))
	}
	if c.PriorLogins == 0 {
		flags = append(flags, "new address")
	}
	subject = fmt.Sprintf("[Berth] SSH login: %s from %s on %s", user, ip, d.Host)
	if len(flags) > 0 {
		subject = fmt.Sprintf("[Berth] CHECK SSH login (%s): %s from %s on %s", strings.Join(flags, ", "), user, ip, d.Host)
	}

	var b strings.Builder
	b.WriteString("Someone logged in to this server over SSH.\n\n")
	fmt.Fprintf(&b, "Server:    %s\n", d.Host)
	fmt.Fprintf(&b, "User:      %s\n", user)
	fmt.Fprintf(&b, "When:      %s UTC (from the SSH log)\n", l.At.UTC().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "From:      %s, port %s\n", ip, oneLine(l.Port))
	method := oneLine(l.Method)
	if l.Detail != "" {
		method += " (" + oneLine(l.Detail) + ")"
	}
	fmt.Fprintf(&b, "Method:    %s\n", method)

	b.WriteString("\nHow it compares:\n")
	if c.PriorLogins > 0 {
		fmt.Fprintf(&b, "- %s has logged in from this address %d time(s) before in the log Berth can read; the last was %s UTC.\n", user, c.PriorLogins, c.LastPrior.UTC().Format("2006-01-02 15:04"))
	} else {
		fmt.Fprintf(&b, "- First login of %s from this address in the log Berth can read", user)
		if !c.Since.IsZero() {
			fmt.Fprintf(&b, " (it reaches back to %s UTC)", c.Since.UTC().Format("2006-01-02"))
		}
		b.WriteString(".\n")
	}
	switch {
	case c.Failures >= flagThreshold:
		fmt.Fprintf(&b, "- WARNING: %d failed attempts came from this address in the 24 hours before, then this login worked. That is what a guessed password looks like.\n", c.Failures)
	case c.Failures > 0:
		fmt.Fprintf(&b, "- %d failed attempt(s) came from this address in the 24 hours before.\n", c.Failures)
	default:
		b.WriteString("- No failed attempts from this address in the 24 hours before.\n")
	}
	if user == "root" {
		b.WriteString("- This was a login as root.\n")
	}
	if l.Method == "password" {
		b.WriteString("- This login used a password. Allowing keys only (PasswordAuthentication no) would make guessed passwords useless.\n")
	}

	b.WriteString("\nIf this was you, there is nothing to do.\n")
	b.WriteString("If it was not, treat it as a break-in. On the server: `w` shows who is logged in now; `sudo pkill -KILL -u " + shellWord(user) + "` ends that user's sessions; then change the password and remove any unknown key from ~/.ssh/authorized_keys. Check what was done with `last`, `sudo journalctl _COMM=sshd` and the shell history.\n")
	if d.SecurityURL != "" {
		fmt.Fprintf(&b, "\nSecurity page (SSH failures and logins): %s\n", d.SecurityURL)
	}
	return subject, b.String()
}

// shellWord keeps a user name from the log usable in the advice above without letting it become a command.
func shellWord(s string) string {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return "USER"
		}
	}
	if s == "" {
		return "USER"
	}
	return s
}
