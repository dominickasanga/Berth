package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func baseSignIn() signIn {
	return signIn{User: "dominic", At: time.Date(2026, 12, 6, 14, 3, 22, 0, time.UTC), Address: "41.2.3.4", Peer: "10.0.0.5",
		Agent: "Mozilla/5.0 (Macintosh)", Expires: time.Date(2026, 12, 7, 2, 3, 22, 0, time.UTC), Known: true, Host: "erp", Version: "abc123"}
}

func TestSignInEmailDetails(t *testing.T) {
	subject, body := signInEmail(baseSignIn())
	if subject != "[Berth] Sign-in: dominic from 41.2.3.4" {
		t.Errorf("a known address is a plain notice: %q", subject)
	}
	for _, want := range []string{"User:        dominic", "2026-12-06 14:03:22 UTC", "Address:     41.2.3.4", "Connection:  10.0.0.5", "Mozilla/5.0 (Macintosh)",
		"password and authenticator code", "until 2026-12-07 02:03 UTC", "erp, Berth abc123", "has signed in from this address before",
		"No failed attempts from this address", "If this was you, there is nothing to do", "break-in"} {
		if !strings.Contains(body, want) {
			t.Errorf("body is missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Audit page:") {
		t.Error("no link without a public URL")
	}
}

func TestSignInEmailFlagsWhatNeedsAGlance(t *testing.T) {
	d := baseSignIn()
	d.Known = false
	subject, body := signInEmail(d)
	if !strings.Contains(subject, "CHECK") || !strings.Contains(subject, "new address") || !strings.Contains(body, "First sign-in of dominic from this address") {
		t.Errorf("new address: %q\n%s", subject, body)
	}

	d = baseSignIn()
	d.Failures = 7
	subject, body = signInEmail(d)
	if !strings.Contains(subject, "after 7 failed attempts") || !strings.Contains(body, "WARNING: at least 7") || !strings.Contains(body, "guessed password") {
		t.Errorf("after failures: %q\n%s", subject, body)
	}

	d = baseSignIn()
	d.Failures = 2 // a typo or two is noted, not alarming
	subject, body = signInEmail(d)
	if strings.Contains(subject, "CHECK") || !strings.Contains(body, "2 failed attempt(s)") || strings.Contains(body, "WARNING") {
		t.Errorf("a few failures: %q\n%s", subject, body)
	}

	d = baseSignIn()
	d.NoData, d.Known = true, false
	subject, body = signInEmail(d)
	if strings.Contains(subject, "new address") || !strings.Contains(body, "could not read its history") || strings.Contains(body, "No failed attempts") {
		t.Errorf("no history must not be reported as 'new' or as 'clean': %q\n%s", subject, body)
	}

	d = baseSignIn()
	d.Peer, d.AuditURL = d.Address, "https://example.com/_berth/audit"
	if _, body = signInEmail(d); strings.Contains(body, "Connection:") || !strings.Contains(body, "Audit page: https://example.com/_berth/audit") {
		t.Errorf("same peer is not repeated, link shown:\n%s", body)
	}
}

func TestSignInEmailCannotBeUsedToInjectLines(t *testing.T) {
	d := baseSignIn()
	d.Agent = "evil\r\nBcc: x@evil.test\r\n\r\nInjected"
	_, body := signInEmail(d)
	if strings.Contains(body, "\r") || strings.Contains(body, "\nBcc:") || strings.Contains(body, "\n\nInjected") {
		t.Errorf("a browser string must stay on its line:\n%s", body)
	}
	d.Agent = strings.Repeat("x", 5000)
	if _, body = signInEmail(d); len(body) > 3000 {
		t.Errorf("an enormous User-Agent was copied whole: %d bytes", len(body))
	}
	d.Agent = ""
	if _, body = signInEmail(d); !strings.Contains(body, "Browser:     not sent") {
		t.Error("an empty User-Agent says so")
	}
}

// capture is a Mailer that keeps what it was asked to send.
type capture struct {
	mu   sync.Mutex
	got  []string // subject + "\n" + body
	fail error
	sent chan struct{}
}

func newCapture() *capture { return &capture{sent: make(chan struct{}, 10)} }

func (c *capture) Send(subject, body string) error {
	c.mu.Lock()
	c.got = append(c.got, subject+"\n"+body)
	c.mu.Unlock()
	c.sent <- struct{}{}
	return c.fail
}

func (c *capture) next(t *testing.T) string {
	t.Helper()
	select {
	case <-c.sent:
	case <-time.After(3 * time.Second):
		t.Fatal("no sign-in email was sent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.got[len(c.got)-1]
}

func (c *capture) none(t *testing.T) {
	t.Helper()
	select {
	case <-c.sent:
		t.Fatal("an email was sent that must not have been")
	case <-time.After(300 * time.Millisecond):
	}
}

func signInAs(t *testing.T, tsURL, secret string, header http.Header, password string) *http.Response {
	t.Helper()
	code, _ := totp.GenerateCode(secret, time.Now())
	req, _ := http.NewRequest("POST", tsURL+"/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {password}, "code": {code}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range header {
		req.Header[k] = v
	}
	r, err := client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSuccessfulSignInSendsAnEmail(t *testing.T) {
	ts, secret, srv := setupServer(t)
	mail := newCapture()
	srv.LoginMail, srv.PublicURL, srv.Version = mail, "https://erp.example/_berth", "v-test"
	hdr := http.Header{"User-Agent": {"TestBrowser/1.0"}, "Cf-Connecting-Ip": {"41.2.3.4"}}

	// a wrong password sends nothing
	if r := signInAs(t, ts.URL, secret, hdr, "wrong password"); r.StatusCode != 401 {
		t.Fatalf("wrong password: %d", r.StatusCode)
	}
	mail.none(t)

	// the first sign-in from this address
	r := signInAs(t, ts.URL, secret, hdr, "correct horse battery")
	if r.StatusCode != 303 || len(r.Cookies()) == 0 {
		t.Fatalf("sign-in: %d", r.StatusCode)
	}
	first := mail.next(t)
	for _, want := range []string{"[Berth] CHECK sign-in (new address): admin from 41.2.3.4", "User:        admin", "Address:     41.2.3.4",
		"Connection:  127.0.0.1", "TestBrowser/1.0", "Berth v-test", "Audit page: https://erp.example/_berth/audit", "UTC"} {
		if !strings.Contains(first, want) {
			t.Errorf("first email is missing %q:\n%s", want, first)
		}
	}
	for _, secretThing := range []string{"correct horse battery", r.Cookies()[0].Value} {
		if strings.Contains(first, secretThing) {
			t.Errorf("the email must never carry a password or session token")
		}
	}

	// the same address again is no longer new
	signInAs(t, ts.URL, secret, hdr, "correct horse battery")
	second := mail.next(t)
	if line := strings.SplitN(second, "\n", 2)[0]; strings.Contains(line, "CHECK") {
		t.Errorf("a known address is a plain notice: %s", line)
	}
	if !strings.Contains(second, "has signed in from this address before") {
		t.Errorf("second email:\n%s", second)
	}

	// the sign-in is recorded with its address, which is what makes the comparison possible
	if got := strings.Join(auditActions(t, srv), "\n"); !strings.Contains(got, "login 41.2.3.4") {
		t.Errorf("the audit trail should name the address:\n%s", got)
	}
}

func TestSignInAfterManyFailuresIsFlagged(t *testing.T) {
	ts, secret, srv := setupServer(t)
	mail := newCapture()
	srv.LoginMail = mail
	hdr := http.Header{"Cf-Connecting-Ip": {"203.0.113.9"}}
	for i := 0; i < 6; i++ { // different names, so no single name is locked out
		req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"username": {"guess" + string(rune('a'+i))}, "password": {"x"}, "code": {"000000"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header["Cf-Connecting-Ip"] = hdr["Cf-Connecting-Ip"]
		if r, _ := client().Do(req); r.StatusCode != 401 {
			t.Fatalf("guess %d: %d", i, r.StatusCode)
		}
	}
	mail.none(t)
	signInAs(t, ts.URL, secret, hdr, "correct horse battery")
	got := mail.next(t)
	if !strings.Contains(strings.SplitN(got, "\n", 2)[0], "after 6 failed attempts") || !strings.Contains(got, "guessed password") {
		t.Errorf("a login that follows failures from the same address must stand out:\n%s", got)
	}
}

func TestSignInWorksWhenTheEmailCannotBeSent(t *testing.T) {
	ts, secret, srv := setupServer(t)
	mail := newCapture()
	mail.fail = errors.New("smtp down")
	srv.LoginMail = mail
	r := signInAs(t, ts.URL, secret, nil, "correct horse battery")
	if r.StatusCode != 303 || len(r.Cookies()) == 0 {
		t.Fatalf("a broken mail server must not stop anyone signing in: %d", r.StatusCode)
	}
	mail.next(t)
	// and without any mailer configured, as before
	srv.LoginMail = nil
	if r := signInAs(t, ts.URL, secret, nil, "correct horse battery"); r.StatusCode != 303 {
		t.Fatalf("no mailer: %d", r.StatusCode)
	}
}
