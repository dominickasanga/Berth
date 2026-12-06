package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dominickasanga/berth/internal/deploy"
	"github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/monitor"
	"github.com/dominickasanga/berth/internal/store"
)

// freeUp sums up what the "Free up space" actions would act on, from the latest reading.
type freeUp struct {
	Untagged, Rollbacks                      int
	UntaggedBytes, RollbackBytes, CacheBytes int64
}

func freeUpFor(rep *docker.Report) freeUp {
	var f freeUp
	for _, i := range rep.Images {
		switch {
		case len(i.UsedBy) > 0:
		case len(i.Tags) == 0:
			f.Untagged++
			f.UntaggedBytes += i.Frees
		case i.Rollback:
			f.Rollbacks++
			f.RollbackBytes += i.Frees
		}
	}
	for _, t := range rep.Totals {
		if t.Name == "Build cache" {
			f.CacheBytes = t.Unused
		}
	}
	return f
}

func (s *Server) dockerPage(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	data := map[string]any{"User": a.Username, "Enabled": s.Docker != nil, "Flash": r.URL.Query().Get("msg"), "Err": r.URL.Query().Get("err")}
	if s.Docker != nil {
		rep := s.Docker.Report()
		data["Report"] = rep
		data["Reading"] = s.Docker.Busy()
		if rep != nil && rep.Error == "" {
			data["FreeUp"] = freeUpFor(rep)
			data["Keep"] = s.Deploy.KeepImages
			if s.Deploy.KeepImages <= 0 {
				data["Keep"] = 5
			}
		}
		if rep != nil && rep.Disk != nil && rep.Disk.Size > 0 {
			data["DiskPct"] = 100 * float64(rep.Total) / float64(rep.Disk.Size)
		}
	}
	s.render(w, "docker", data)
}

func (s *Server) dockerRefresh(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	if s.Docker == nil {
		http.Error(w, "not available", 404)
		return
	}
	s.Store.Audit(r.Context(), a.Username, "docker.refresh", "")
	if s.Docker.Busy() {
		s.redirect(w, r, "/docker?msg="+url.QueryEscape("a reading is already in progress"))
		return
	}
	go s.Docker.Refresh(context.Background()) // outlives this request
	s.redirect(w, r, "/docker?msg="+url.QueryEscape("reading Docker: it can take a minute on a busy server, reload to see the result"))
}

// dockerSummary is the one-line state of the engine for the Overview; nil until a good reading exists.
func (s *Server) dockerSummary() map[string]any {
	if s.Docker == nil {
		return nil
	}
	rep := s.Docker.Report()
	if rep == nil || rep.Error != "" {
		return nil
	}
	return map[string]any{"Total": rep.Total, "Unused": rep.Unused, "At": rep.At.Format(time.DateTime)}
}

const dockerActionTimeout = 10 * time.Minute

func size(n int64) string { return monitor.Format("bytes", float64(n)) }

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// dockerDone records the outcome of a removal in the audit trail, starts a new reading so the page shows
// the result, and sends the admin back to the page with a message.
func (s *Server) dockerDone(w http.ResponseWriter, r *http.Request, a *store.Admin, action, msg string, err error) {
	ctx := r.Context()
	switch {
	case errors.Is(err, deploy.ErrBusy):
		s.Store.Audit(ctx, a.Username, action+".refused", "a deploy was running")
		s.redirect(w, r, "/docker?err="+url.QueryEscape("A deploy or rollback is running. Nothing was removed: try again when it has finished."))
	case err != nil:
		s.Store.Audit(ctx, a.Username, action+".failed", err.Error())
		s.redirect(w, r, "/docker?err="+url.QueryEscape(err.Error()))
	default:
		s.Store.Audit(ctx, a.Username, action, msg)
		go s.Docker.Refresh(context.Background())
		s.redirect(w, r, "/docker?msg="+url.QueryEscape(msg+". The page updates in a moment: reload to see it."))
	}
}

// dockerRemove runs fn while no deploy or rollback of any app is running and none can start, so a build
// never loses its cache or its base image underneath it.
func (s *Server) dockerRemove(w http.ResponseWriter, r *http.Request, a *store.Admin, action string, fn func(ctx context.Context) (string, error)) {
	if s.Docker == nil {
		http.Error(w, "not available", 404)
		return
	}
	apps, err := s.Store.ListApps(r.Context())
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	ids := make([]int64, len(apps))
	for i, ap := range apps {
		ids[i] = ap.ID
	}
	ctx, cancel := context.WithTimeout(context.Background(), dockerActionTimeout) // finishes even if the browser goes away
	defer cancel()
	var msg string
	err = s.Deploy.IdleAll(ids, func() (e error) { msg, e = fn(ctx); return })
	s.dockerDone(w, r, a, action, msg, err)
}

func (s *Server) dockerPruneImages(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	s.dockerRemove(w, r, a, "docker.prune_images", func(ctx context.Context) (string, error) {
		p, err := docker.PruneUntaggedImages(ctx)
		return "Removed " + plural(p.Count, "untagged image", "untagged images") + ", freed " + size(p.Bytes), err
	})
}

func (s *Server) dockerPruneCache(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	var age time.Duration
	switch r.FormValue("age") {
	case "7d":
		age = 7 * 24 * time.Hour
	case "all":
	default:
		http.Error(w, "bad request", 400)
		return
	}
	s.dockerRemove(w, r, a, "docker.prune_cache", func(ctx context.Context) (string, error) {
		p, err := docker.PruneBuildCache(ctx, age)
		what := "unused build cache"
		if age > 0 {
			what = "build cache unused for 7 days"
		}
		return "Cleared " + what + " (" + plural(p.Count, "record", "records") + "), freed " + size(p.Bytes), err
	})
}

func (s *Server) dockerTrimRollbacks(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	if s.Docker == nil {
		http.Error(w, "not available", 404)
		return
	}
	keep, err := strconv.Atoi(strings.TrimSpace(r.FormValue("keep")))
	if err != nil || keep < 1 || keep > 20 {
		http.Error(w, "bad request", 400)
		return
	}
	apps, err := s.Store.ListApps(r.Context())
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dockerActionTimeout)
	defer cancel()
	// the deploy engine does the removal: it also marks those deploys as no longer rollbackable
	n, _, err := s.Deploy.TrimRollbackImages(ctx, apps, keep)
	s.dockerDone(w, r, a, "docker.trim_rollbacks", "Removed "+plural(n, "rollback copy", "rollback copies")+", keeping the newest "+strconv.Itoa(keep)+" of each image", err)
}

func (s *Server) dockerImageRemove(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		http.Error(w, "bad request", 400)
		return
	}
	s.dockerRemove(w, r, a, "docker.image_remove", func(ctx context.Context) (string, error) {
		img, err := docker.RemoveUnusedImage(ctx, id)
		if err != nil {
			return "", err
		}
		name := strings.Join(img.Tags, ", ")
		if name == "" {
			name = fmt.Sprintf("%.19s", img.ID)
		}
		return "Removed " + name + " (about " + size(img.Frees) + " freed)", nil
	})
}
