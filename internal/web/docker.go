package web

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/dominickasanga/berth/internal/store"
)

func (s *Server) dockerPage(w http.ResponseWriter, r *http.Request, a *store.Admin) {
	data := map[string]any{"User": a.Username, "Enabled": s.Docker != nil, "Flash": r.URL.Query().Get("msg")}
	if s.Docker != nil {
		rep := s.Docker.Report()
		data["Report"] = rep
		data["Reading"] = s.Docker.Busy()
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
