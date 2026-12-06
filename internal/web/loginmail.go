package web

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/dominickasanga/berth/internal/monitor"
)

// signIn is what the email about a successful sign-in says.
type signIn struct {
	User     string
	At       time.Time
	Address  string // the visitor, as far as it can be told (see clientAddress)
	Peer     string // the address of the connection Berth itself saw: a proxy's, when there is one
	Agent    string // the browser's User-Agent
	Expires  time.Time
	Known    bool // the user signed in from Address before
	Failures int  // failed or refused attempts from Address in the last 24 hours
	NoData   bool // the history could not be read
	Host     string
	Version  string
	AuditURL string // empty when BERTH_PUBLIC_URL is not set
}

// failuresBeforeWarning is how many failed attempts from one address before a sign-in look like a
// guessed password. It is the same bar the Security page uses for SSH.
const failuresBeforeWarning = 5

func cleanAgent(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	if rs := []rune(strings.TrimSpace(s)); len(rs) > 200 {
		s = string(rs[:200]) + "…"
	}
	if s = strings.TrimSpace(s); s == "" {
		return "not sent"
	}
	return s
}

// signInEmail writes the subject and body. It never contains the password, the 2FA code or the session.
func signInEmail(d signIn) (subject, body string) {
	var flags []string
	if d.Failures >= failuresBeforeWarning {
		flags = append(flags, fmt.Sprintf("after %d failed attempts", d.Failures))
	}
	if !d.NoData && !d.Known {
		flags = append(flags, "new address")
	}
	subject = fmt.Sprintf("[Berth] Sign-in: %s from %s", d.User, d.Address)
	if len(flags) > 0 {
		subject = fmt.Sprintf("[Berth] CHECK sign-in (%s): %s from %s", strings.Join(flags, ", "), d.User, d.Address)
	}

	var b strings.Builder
	b.WriteString("Someone signed in to Berth.\n\n")
	fmt.Fprintf(&b, "User:        %s\n", d.User)
	fmt.Fprintf(&b, "When:        %s UTC\n", d.At.UTC().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "Address:     %s\n", d.Address)
	if d.Peer != "" && d.Peer != d.Address {
		fmt.Fprintf(&b, "Connection:  %s (the address Berth itself saw: a proxy's, when one is in front)\n", d.Peer)
	}
	fmt.Fprintf(&b, "Browser:     %s\n", cleanAgent(d.Agent))
	b.WriteString("Method:      password and authenticator code\n")
	fmt.Fprintf(&b, "Session:     valid for 12 hours, until %s UTC\n", d.Expires.UTC().Format("2006-01-02 15:04"))
	if d.Host != "" {
		fmt.Fprintf(&b, "Server:      %s, Berth %s\n", d.Host, d.Version)
	}

	b.WriteString("\nHow it compares:\n")
	switch {
	case d.NoData:
		b.WriteString("- Berth could not read its history, so it cannot say whether this address is new.\n")
	case d.Known:
		fmt.Fprintf(&b, "- %s has signed in from this address before.\n", d.User)
	default:
		fmt.Fprintf(&b, "- First sign-in of %s from this address that Berth has recorded. If you have just updated Berth, your usual address shows up as new once.\n", d.User)
	}
	switch {
	case d.NoData:
	case d.Failures >= failuresBeforeWarning:
		fmt.Fprintf(&b, "- WARNING: at least %d failed or refused attempts came from this address in the last 24 hours, then this sign-in worked. That is what a guessed password looks like.\n", d.Failures)
	case d.Failures > 0:
		fmt.Fprintf(&b, "- %d failed attempt(s) came from this address in the last 24 hours.\n", d.Failures)
	default:
		b.WriteString("- No failed attempts from this address in the last 24 hours.\n")
	}

	b.WriteString("\nIf this was you, there is nothing to do.\n")
	b.WriteString("If it was not, treat it as a break-in: Berth can control Docker on this server. Check what the session did on the Audit page, then change the admin password and the authenticator key.\n")
	b.WriteString("The address comes from Cloudflare's header (else the first forwarded address, else the connection). Berth does not look addresses up or send them anywhere.\n")
	if d.AuditURL != "" {
		fmt.Fprintf(&b, "\nAudit page: %s\n", d.AuditURL)
	}
	return subject, b.String()
}

// sendSignInEmail sends in the background: a slow or broken mail server must never delay or block a sign-in.
// It tries once and logs a failure; the sign-in is in the audit trail either way.
func sendSignInEmail(m monitor.Mailer, d signIn) {
	if m == nil {
		return
	}
	if d.Host == "" {
		d.Host, _ = os.Hostname()
	}
	subject, body := signInEmail(d)
	go func() {
		if err := m.Send(subject, body); err != nil {
			log.Printf("sign-in email for %s not sent: %v", d.User, err)
		}
	}()
}
