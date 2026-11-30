package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dominickasanga/berth/internal/docker"
)

// fakeEngine answers the read-only Docker endpoints on a unix socket and points DOCKER_HOST at it.
func fakeEngine(t *testing.T) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ServerVersion":"27.5.1","DockerRootDir":"/var/lib/docker","Driver":"overlay2","LoggingDriver":"json-file"}`))
	})
	mux.HandleFunc("/system/df", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"LayersSize":2000000000,
		 "Images":[{"Id":"sha256:aaa","RepoTags":["kite-api:berth-7"],"Created":1700000000,"Size":1000000000,"SharedSize":0,"Containers":0}],
		 "Containers":[{"Id":"c1","Names":["/berth-kite-api-1"],"ImageID":"sha256:bbb","Image":"kite-api","State":"running","Status":"Up","SizeRw":5,"Labels":{},"Mounts":[],"NetworkSettings":{"Networks":{}}}],
		 "Volumes":[{"Name":"pgadmin_data","Labels":null,"UsageData":{"Size":4096,"RefCount":0}}],
		 "BuildCache":[{"InUse":false,"Size":300000000}]}`))
	})
	mux.HandleFunc("/networks", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"Name":"traefik-net","Driver":"bridge"}]`))
	})
	mux.HandleFunc("/containers/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{}}}}`))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	t.Setenv("DOCKER_HOST", "unix://"+sock)
}

func TestDockerPage(t *testing.T) {
	fakeEngine(t)
	ts, _, srv, cookie := setupLoggedIn(t)
	c := client()
	get := func(path string) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.AddCookie(cookie)
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	if r, _ := c.Get(ts.URL + "/docker"); r.StatusCode != 303 {
		t.Fatalf("the Docker page needs a login, got %d", r.StatusCode)
	}
	if _, page := get("/docker"); !strings.Contains(page, "not available") {
		t.Error("without a collector the page says it is not available")
	}

	srv.Docker = &docker.Collector{}
	if _, page := get("/docker"); !strings.Contains(page, "has not been read yet") {
		t.Error("before the first reading the page says so")
	}
	srv.Docker.Refresh(context.Background())
	code, page := get("/docker")
	if code != 200 {
		t.Fatalf("page: %d", code)
	}
	for _, want := range []string{"27.5.1", "kite-api:berth-7", "rollback copy", "not in use", // images
		"pgadmin_data", "no container", "Berth never removes a volume", // volumes
		"traefik-net", "Logs without a size limit", "berth-kite-api-1", // networks and logs
		"1.9 GiB", "Build cache"} {
		if !strings.Contains(page, want) {
			t.Errorf("Docker page is missing %q", want)
		}
	}
	if strings.Contains(page, `action="/docker/prune`) || strings.Contains(page, "Remove") {
		t.Error("phase 1 only reads: no remove or prune controls")
	}
	if _, home := get("/"); !strings.Contains(home, `href="/docker"`) {
		t.Error("no Docker item in the menu")
	}
	if _, ov := get("/overview"); !strings.Contains(ov, "Docker holds") {
		t.Error("the Overview says what Docker holds")
	}

	// refreshing needs a login, is audited, and reads in the background
	if r, _ := c.Post(ts.URL+"/docker/refresh", "", nil); r.StatusCode != 303 || !strings.HasSuffix(r.Header.Get("Location"), "/login") {
		t.Errorf("refresh without a login: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	req, _ := http.NewRequest("POST", ts.URL+"/docker/refresh", nil)
	req.AddCookie(cookie)
	if r, _ := c.Do(req); r.StatusCode != 303 || !strings.Contains(r.Header.Get("Location"), "/docker?msg=") {
		t.Errorf("refresh: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestDockerPageWhenTheEngineIsUnreachable(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(t.TempDir(), "none.sock"))
	ts, _, srv, cookie := setupLoggedIn(t)
	srv.Docker = &docker.Collector{}
	srv.Docker.Refresh(context.Background())
	req, _ := http.NewRequest("GET", ts.URL+"/docker", nil)
	req.AddCookie(cookie)
	r, _ := client().Do(req)
	b, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(b), "cannot reach Docker") {
		t.Error("an unreachable engine is shown as an error, not as an empty page")
	}
	if ov := dockerOverview(t, ts.URL, cookie); strings.Contains(ov, "Docker holds") {
		t.Error("the Overview shows nothing about Docker when it could not be read")
	}
}

func dockerOverview(t *testing.T, base string, cookie *http.Cookie) string {
	req, _ := http.NewRequest("GET", base+"/overview", nil)
	req.AddCookie(cookie)
	r, err := client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	return string(b)
}
