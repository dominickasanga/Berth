package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dominickasanga/berth/internal/docker"
	"github.com/dominickasanga/berth/internal/store"
)

// engineLog keeps the requests the fake engine received, as "METHOD /path?query".
type engineLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *engineLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, r.Method+" "+r.URL.RequestURI())
}

// writes are the requests that change something.
func (l *engineLog) writes() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, c := range l.calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return out
}

// fakeEngine answers the Docker endpoints used on a unix socket and points DOCKER_HOST at it.
func fakeEngine(t *testing.T) *engineLog {
	t.Helper()
	dir, err := os.MkdirTemp("", "bd") // short: a unix socket path is limited to about 100 characters on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err) // not a skip: a skipped fake would hide that the tests using it did not run
	}
	log := &engineLog{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`{"ServerVersion":"27.5.1","DockerRootDir":"/var/lib/docker","Driver":"overlay2","LoggingDriver":"json-file"}`))
	})
	mux.HandleFunc("GET /system/df", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`{"LayersSize":2000000000,
		 "Images":[
		  {"Id":"sha256:bbb","RepoTags":["kite-api:latest"],"Created":1700000000,"Size":900000000,"SharedSize":0,"Containers":1},
		  {"Id":"sha256:aaa","RepoTags":["kite-api:berth-7"],"Created":1700000000,"Size":1000000000,"SharedSize":0,"Containers":0},
		  {"Id":"sha256:free","RepoTags":["gotenberg/gotenberg:8"],"Created":1700000000,"Size":100000000,"SharedSize":0,"Containers":0},
		  {"Id":"sha256:dang","RepoTags":null,"Created":1700000000,"Size":50000000,"SharedSize":0,"Containers":0}],
		 "Containers":[{"Id":"c1","Names":["/berth-kite-api-1"],"ImageID":"sha256:bbb","Image":"kite-api","State":"running","Status":"Up","SizeRw":5,"Labels":{},"Mounts":[],"NetworkSettings":{"Networks":{}}}],
		 "Volumes":[{"Name":"pgadmin_data","Labels":null,"UsageData":{"Size":4096,"RefCount":0}}],
		 "BuildCache":[{"InUse":false,"Size":300000000}]}`))
	})
	mux.HandleFunc("GET /networks", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`[{"Name":"traefik-net","Driver":"bridge"}]`))
	})
	mux.HandleFunc("GET /containers/", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{}}}}`))
	})
	mux.HandleFunc("POST /images/prune", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`{"ImagesDeleted":[{"Deleted":"sha256:1"},{"Deleted":"sha256:2"}],"SpaceReclaimed":123456789}`))
	})
	mux.HandleFunc("POST /build/prune", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Write([]byte(`{"CachesDeleted":["a"],"SpaceReclaimed":300000000}`))
	})
	mux.HandleFunc("DELETE /images/", func(w http.ResponseWriter, r *http.Request) { log.add(r); w.Write([]byte(`[{"Deleted":"x"}]`)) })
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	t.Setenv("DOCKER_HOST", "unix://"+sock)
	return log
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
	if strings.Contains(page, `action="/docker/volumes`) || strings.Contains(page, `action="/docker/containers`) || strings.Contains(page, `action="/docker/networks`) {
		t.Error("volumes, containers and networks are never removed from here")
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

// post sends a form as the logged-in admin and returns the status and the redirect target.
func postForm(t *testing.T, ts *httptest.Server, cookie *http.Cookie, path string, form url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	r, err := client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.QueryUnescape(r.Header.Get("Location"))
	return r.StatusCode, loc
}

func auditActions(t *testing.T, srv *Server) []string {
	rows, err := srv.Store.ListAudit(context.Background(), 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Action+" "+r.Target)
	}
	return out
}

func TestDockerActions(t *testing.T) {
	eng := fakeEngine(t)
	ts, _, srv, cookie := setupLoggedIn(t)
	srv.Docker = &docker.Collector{}
	srv.Docker.Refresh(context.Background())
	endpoints := map[string]url.Values{
		"/docker/prune-images":   nil,
		"/docker/prune-cache":    {"age": {"7d"}},
		"/docker/trim-rollbacks": {"keep": {"2"}},
		"/docker/images/remove":  {"id": {"sha256:free"}},
	}

	// nothing without a login
	for path, form := range endpoints {
		if code, loc := postForm(t, ts, nil, path, form); code != 303 || !strings.HasSuffix(loc, "/login") {
			t.Errorf("%s without a login: %d %s", path, code, loc)
		}
	}
	if w := eng.writes(); len(w) != 0 {
		t.Fatalf("nothing may reach the engine without a login: %v", w)
	}

	// the page offers the actions, and a Remove button only where it may work
	req, _ := http.NewRequest("GET", ts.URL+"/docker", nil)
	req.AddCookie(cookie)
	r, _ := client().Do(req)
	b, _ := io.ReadAll(r.Body)
	page := string(b)
	for _, want := range []string{"Free up space", `action="/docker/prune-images"`, `action="/docker/prune-cache"`, `action="/docker/trim-rollbacks"`,
		"Remove the untagged images", "Clear the unused build cache"} {
		if !strings.Contains(page, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if n := strings.Count(page, `action="/docker/images/remove"`); n != 1 || !strings.Contains(page, `value="sha256:free"`) {
		t.Errorf("only the unused, non-rollback, tagged image gets a Remove button, got %d", n)
	}
	for _, not := range []string{`value="sha256:bbb"`, `value="sha256:aaa"`, `value="sha256:dang"`} { // in use, rollback copy, untagged (has its own bulk button)
		if strings.Contains(page, not) {
			t.Errorf("no single-image Remove for %s", not)
		}
	}

	// bad input is refused before the engine is asked anything
	for path, form := range map[string]url.Values{
		"/docker/prune-cache":    {"age": {"yesterday"}},
		"/docker/trim-rollbacks": {"keep": {"0"}},
	} {
		if code, _ := postForm(t, ts, cookie, path, form); code != 400 {
			t.Errorf("%s with %v: %d, want 400", path, form, code)
		}
	}
	for _, keep := range []string{"", "x", "-1", "21"} {
		if code, _ := postForm(t, ts, cookie, "/docker/trim-rollbacks", url.Values{"keep": {keep}}); code != 400 {
			t.Errorf("keep %q: %d, want 400", keep, code)
		}
	}
	if code, _ := postForm(t, ts, cookie, "/docker/images/remove", url.Values{"id": {""}}); code != 400 {
		t.Errorf("no id: %d", code)
	}
	if w := eng.writes(); len(w) != 0 {
		t.Fatalf("bad input reached the engine: %v", w)
	}

	// the actions
	code, loc := postForm(t, ts, cookie, "/docker/prune-images", nil)
	if code != 303 || !strings.Contains(loc, "msg=Removed 2 untagged images, freed 117.7 MiB") {
		t.Errorf("prune images: %d %s", code, loc)
	}
	code, loc = postForm(t, ts, cookie, "/docker/prune-cache", url.Values{"age": {"7d"}})
	if code != 303 || !strings.Contains(loc, "build cache unused for 7 days") || !strings.Contains(loc, "286.1 MiB") {
		t.Errorf("prune cache: %d %s", code, loc)
	}
	if code, loc = postForm(t, ts, cookie, "/docker/prune-cache", url.Values{"age": {"all"}}); code != 303 || !strings.Contains(loc, "Cleared unused build cache") {
		t.Errorf("prune all cache: %d %s", code, loc)
	}
	code, loc = postForm(t, ts, cookie, "/docker/trim-rollbacks", url.Values{"keep": {"2"}}) // no apps: nothing to trim, and no error
	if code != 303 || !strings.Contains(loc, "Removed 0 rollback copies, keeping the newest 2") {
		t.Errorf("trim: %d %s", code, loc)
	}
	code, loc = postForm(t, ts, cookie, "/docker/images/remove", url.Values{"id": {"sha256:free"}})
	if code != 303 || !strings.Contains(loc, "Removed gotenberg/gotenberg:8") {
		t.Errorf("remove image: %d %s", code, loc)
	}
	w := strings.Join(eng.writes(), "\n")
	for _, want := range []string{"POST /images/prune?filters=", "POST /build/prune?all=1&filters=", "POST /build/prune?all=1\n", "DELETE /images/gotenberg/gotenberg:8?force=0"} {
		if !strings.Contains(w+"\n", want) {
			t.Errorf("the engine was not asked %q; got:\n%s", want, w)
		}
	}

	// what the engine refuses is shown, and nothing is sent
	before := len(eng.writes())
	for id, want := range map[string]string{"sha256:bbb": "uses it", "sha256:aaa": "rollback copy"} {
		code, loc := postForm(t, ts, cookie, "/docker/images/remove", url.Values{"id": {id}})
		if code != 303 || !strings.Contains(loc, "err=") || !strings.Contains(loc, want) {
			t.Errorf("%s: %d %s", id, code, loc)
		}
	}
	if n := len(eng.writes()); n != before {
		t.Errorf("a refused image caused %d changing request(s)", n-before)
	}

	// every action is in the audit trail
	got := strings.Join(auditActions(t, srv), "\n")
	for _, want := range []string{"docker.prune_images Removed 2 untagged images", "docker.prune_cache Cleared", "docker.trim_rollbacks Removed 0 rollback copies",
		"docker.image_remove Removed gotenberg/gotenberg:8", "docker.image_remove.failed"} {
		if !strings.Contains(got, want) {
			t.Errorf("audit trail is missing %q:\n%s", want, got)
		}
	}
}

func TestDockerActionsRefuseWhileADeployRuns(t *testing.T) {
	eng := fakeEngine(t)
	ts, _, srv, cookie := setupLoggedIn(t)
	srv.Docker = &docker.Collector{}
	srv.Docker.Refresh(context.Background())
	ctx := context.Background()
	if err := srv.Store.CreateApp(ctx, store.App{Name: "busyapp", RepoURL: "r", Branch: "main", ComposeFile: "c.yml"}); err != nil {
		t.Fatal(err)
	}
	apps, _ := srv.Store.ListApps(ctx)

	err := srv.Deploy.Idle(apps[0].ID, func() error { // a deploy of the app is running
		for path, form := range map[string]url.Values{
			"/docker/prune-images":   nil,
			"/docker/prune-cache":    {"age": {"all"}},
			"/docker/trim-rollbacks": {"keep": {"2"}},
			"/docker/images/remove":  {"id": {"sha256:free"}},
		} {
			code, loc := postForm(t, ts, cookie, path, form)
			if code != 303 || !strings.Contains(loc, "err=") || !strings.Contains(loc, "deploy or rollback is running") {
				t.Errorf("%s: %d %s", path, code, loc)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := eng.writes(); len(w) != 0 {
		t.Errorf("nothing may be removed while a deploy runs: %v", w)
	}
	if got := strings.Join(auditActions(t, srv), "\n"); !strings.Contains(got, "docker.prune_images.refused") {
		t.Errorf("the refusal is audited too:\n%s", got)
	}

	// and once it is over, the same request works
	if code, loc := postForm(t, ts, cookie, "/docker/prune-images", nil); code != 303 || !strings.Contains(loc, "msg=") {
		t.Errorf("after the deploy: %d %s", code, loc)
	}
}
