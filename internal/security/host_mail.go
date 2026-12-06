package security

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dominickasanga/berth/internal/store"
)

// kindLabels name each kind of event in subjects and in the digest.
var kindLabels = map[string]string{
	"sudo_user":            "first sudo by a user",
	"sudo_failed":          "wrong sudo password",
	"sudo_denied":          "sudo refused",
	"sudo_cmd":             "sudo command",
	"sudo_authfail":        "failed sudo password",
	"su":                   "su to another user",
	"su_failed":            "failed su password",
	"new_user":             "user account created",
	"user_deleted":         "user account deleted",
	"group_add":            "user added to a group",
	"password_changed":     "password changed",
	"docker_exec":          "command run in a container",
	"docker_new_container": "new container",
	"port":                 "new listening port",
}

// KindLabel names a kind of event for people (the Security page uses it too).
func KindLabel(kind string) string {
	if l, ok := kindLabels[kind]; ok {
		return l
	}
	return kind
}

// hostAdvice says what to check for each kind of alert. It is the same for every event of the kind, so it
// carries nothing from the log.
func hostAdvice(e store.HostEvent) string {
	switch e.Kind {
	case "sudo_user", "sudo_failed", "sudo_denied", "su":
		return "Was this you or a colleague? If not, someone has a shell on the server: check who is logged in (`who`, `last -n 20`) and the SSH logins Berth mailed you."
	case "new_user", "user_deleted", "group_add", "password_changed":
		return "Account changes are rare. If you did not make this one, treat the server as compromised: check `last -n 20`, `getent passwd`, and ~/.ssh/authorized_keys of every user."
	case "docker_exec":
		return "Someone ran a command inside a container (`docker exec`). If it was not you, check who is logged in (`who`) and what the container holds."
	case "docker_new_container":
		return "Berth did not start this container. If it was not you, look at it with `docker ps -a` and `docker inspect <name>`, and remove it if it is not yours: `docker rm -f <name>`."
	case "port":
		return "Something started listening on a new port. Find out what with `sudo ss -tlnp`. If the port is open to the internet and you do not expect it, close it or stop the service."
	}
	return "Check that this was expected."
}

// hostAlertEmail writes one alert. Everything from a log is already one line and bounded by the detectors; the
// link is only added when Berth knows its own address.
func hostAlertEmail(host string, e store.HostEvent, publicURL string) (subject, body string) {
	subject = fmt.Sprintf("[Berth] HOST ALERT (%s): %s", KindLabel(e.Kind), tidy(e.Summary, 120))
	var b strings.Builder
	b.WriteString("Berth noticed something on this server that you may want to look at.\n\n")
	fmt.Fprintf(&b, "Server:  %s\n", host)
	fmt.Fprintf(&b, "What:    %s\n", tidy(e.Summary, 300))
	fmt.Fprintf(&b, "When:    %s UTC\n", e.At.UTC().Format("2006-01-02 15:04:05"))
	if e.Detail != "" {
		fmt.Fprintf(&b, "Detail:  %s\n", tidy(e.Detail, 600))
	}
	fmt.Fprintf(&b, "\nWhat to check:\n%s\n", hostAdvice(e))
	if publicURL != "" {
		fmt.Fprintf(&b, "\nRecent events: %s/security\n", strings.TrimRight(publicURL, "/"))
	}
	return subject, b.String()
}

const digestLines = 40

// hostDigestEmail lists the quiet events since the last digest: counts by kind, then the newest ones.
func hostDigestEmail(host string, events []store.HostEvent, publicURL string) (subject, body string) {
	counts := map[string]int{}
	for _, e := range events {
		counts[e.Kind]++
	}
	var kinds []string
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)

	subject = fmt.Sprintf("[Berth] Host digest for %s: %d event(s)", host, len(events))
	var b strings.Builder
	fmt.Fprintf(&b, "Quiet events on %s that were not worth an email of their own.\n\n", host)
	for _, k := range kinds {
		fmt.Fprintf(&b, "%4d  %s\n", counts[k], KindLabel(k))
	}
	b.WriteString("\nNewest first (times are UTC):\n")
	sorted := append([]store.HostEvent(nil), events...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].At.After(sorted[j].At) })
	for i, e := range sorted {
		if i >= digestLines {
			fmt.Fprintf(&b, "... and %d more.\n", len(sorted)-digestLines)
			break
		}
		fmt.Fprintf(&b, "- %s  %s\n", e.At.UTC().Format("01-02 15:04"), tidy(e.Summary, 200))
	}
	if publicURL != "" {
		fmt.Fprintf(&b, "\nAll events: %s/security\n", strings.TrimRight(publicURL, "/"))
	}
	return subject, b.String()
}
