package security

import (
	"context"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	engine "github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/store"
)

// HostWatch notices what happens on the server after someone is in: sudo and account changes, containers
// started or entered, and new listening ports. It only reads. An event that matters is emailed at once, the
// rest goes into a daily digest, and everything is listed on the Security page.
//
// Berth's own doings are not events: containers and ports of the apps it manages are recorded without a word.
// The first run of each detector records what is already there without a word too, so switching this on does
// not email the state of the whole server.

// hostStore is the part of the database the host watch uses (store.Store implements it).
type hostStore interface {
	RecordHostEvent(ctx context.Context, e store.HostEvent, silent bool) (store.HostEvent, bool, error)
	PendingHostAlerts(ctx context.Context, since time.Time) ([]store.HostEvent, error)
	MarkHostEmailed(ctx context.Context, id int64) error
	PendingHostDigest(ctx context.Context) ([]store.HostEvent, error)
	MarkHostDigested(ctx context.Context, ids []int64) error
	PruneHostEvents(ctx context.Context, before time.Time) error
}

// DetectorStatus is how one detector is doing, for the Security page.
type DetectorStatus struct {
	Name string
	OK   bool
	Note string
	At   time.Time
}

type HostWatch struct {
	Store     hostStore
	Mail      Mailer // nil: events are recorded and shown, nothing is emailed
	AuthLog   string // DefaultAuthLog unless set
	Host      string // the server's name in emails; the hostname unless set
	PublicURL string // base URL of Berth, for the link in emails
	// Projects returns the compose projects of the apps Berth manages; Busy says whether a Berth deploy runs.
	Projects   func(ctx context.Context) (map[string]bool, error)
	Busy       func() bool
	DigestHour int // the hour (server time) the daily digest goes out; 7 unless set

	// replaceable in tests
	inspect        func(ctx context.Context, id string) ([]byte, error)
	listPorts      func(ctx context.Context) ([]listener, error)
	publishedPorts func(ctx context.Context) (map[string][]engine.PortOwner, error)

	follow    logFollower
	mu        sync.Mutex
	status    map[string]DetectorStatus
	health    map[string]string
	lastErrs  map[string]string
	digestDay string
	digestTry string // the day a digest is being retried for
	prunedDay string
}

func (h *HostWatch) authLog() string {
	if h.AuthLog == "" {
		return DefaultAuthLog
	}
	return h.AuthLog
}

func (h *HostWatch) hostName() string {
	if h.Host != "" {
		return h.Host
	}
	n, _ := os.Hostname()
	return n
}

func (h *HostWatch) managedProjects(ctx context.Context) (map[string]bool, error) {
	if h.Projects == nil {
		return map[string]bool{}, nil
	}
	return h.Projects(ctx)
}

// setStatus records how a detector is doing, and logs a problem once rather than every minute.
func (h *HostWatch) setStatus(name string, ok bool, note string, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status == nil {
		h.status, h.lastErrs, h.health = map[string]DetectorStatus{}, map[string]string{}, map[string]string{}
	}
	h.status[name] = DetectorStatus{Name: name, OK: ok, Note: note, At: at}
	if ok {
		delete(h.lastErrs, name)
	} else if h.lastErrs[name] != note {
		h.lastErrs[name] = note
		log.Printf("host watch (%s): %s", name, note)
	}
}

// Status lists the detectors and how each is doing.
func (h *HostWatch) Status() []DetectorStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []DetectorStatus
	for _, s := range h.status {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// baseline says whether this is the first run of a detector, and marks it as done.
func (h *HostWatch) baseline(ctx context.Context, name string, now time.Time) (bool, error) {
	_, first, err := h.Store.RecordHostEvent(ctx, store.HostEvent{Key: "~baseline|" + name, At: now, Kind: "marker", Severity: "marker", Summary: "first run of " + name}, true)
	return first, err
}

// emit records an event and, if it is new and matters, emails it. A failed email leaves it pending: Flush retries.
func (h *HostWatch) emit(ctx context.Context, e store.HostEvent, silent bool) {
	stored, isNew, err := h.Store.RecordHostEvent(ctx, e, silent)
	if err != nil {
		log.Printf("host watch: cannot record %s: %v", e.Key, err)
		return
	}
	if !isNew || silent || e.Severity != sevAlert {
		return
	}
	h.sendAlert(ctx, stored)
}

func (h *HostWatch) sendAlert(ctx context.Context, e store.HostEvent) {
	if h.Mail == nil {
		return
	}
	subject, body := hostAlertEmail(h.hostName(), e, h.PublicURL)
	if err := h.Mail.Send(subject, body); err != nil {
		log.Printf("host watch: email for %q not sent (will retry): %v", e.Summary, err)
		return
	}
	h.Store.MarkHostEmailed(ctx, e.ID)
}

// Flush sends the alerts whose email failed earlier, the daily digest when it is due, and forgets old events.
func (h *HostWatch) Flush(ctx context.Context, now time.Time) {
	if h.Mail != nil {
		pending, err := h.Store.PendingHostAlerts(ctx, now.Add(-notifyWindow))
		if err != nil {
			log.Printf("host watch: %v", err)
		}
		for i, e := range pending {
			if i >= maxPerCheck {
				break
			}
			h.sendAlert(ctx, e)
		}
		h.digest(ctx, now)
	}
	if day := now.Format("2006-01-02"); day != h.prunedDay {
		h.prunedDay = day
		h.Store.PruneHostEvents(ctx, now.Add(-30*24*time.Hour))
	}
}

// digest sends yesterday's quiet events once a day, from DigestHour on. The day's marker is written first, so
// a restart cannot send two; a failed send is retried in memory until it works.
func (h *HostWatch) digest(ctx context.Context, now time.Time) {
	hour := h.DigestHour
	if hour == 0 {
		hour = 7
	}
	day := now.Format("2006-01-02")
	if now.Hour() < hour || h.digestDay == day {
		return
	}
	if h.digestTry != day {
		_, mine, err := h.Store.RecordHostEvent(ctx, store.HostEvent{Key: "~digest|" + day, At: now, Kind: "marker", Severity: "marker", Summary: "digest of " + day}, true)
		if err != nil {
			log.Printf("host watch: %v", err)
			return
		}
		if !mine { // sent earlier today, before a restart
			h.digestDay = day
			return
		}
		h.digestTry = day
	}
	events, err := h.Store.PendingHostDigest(ctx)
	if err != nil {
		log.Printf("host watch: %v", err)
		return
	}
	if len(events) == 0 {
		h.digestDay = day
		return
	}
	subject, body := hostDigestEmail(h.hostName(), events, h.PublicURL)
	if err := h.Mail.Send(subject, body); err != nil {
		log.Printf("host watch: digest not sent (will retry): %v", err)
		return
	}
	ids := make([]int64, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	h.Store.MarkHostDigested(ctx, ids)
	h.digestDay = day
}

// Run starts the Docker watcher and checks everything else every minute until ctx ends.
func (h *HostWatch) Run(ctx context.Context) {
	go h.WatchDocker(ctx)
	for {
		now := time.Now()
		h.CheckAuth(ctx, now)
		h.CheckPorts(ctx, now)
		h.Flush(ctx, now)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
