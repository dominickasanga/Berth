package docker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const dfFixture = `{
 "LayersSize": 3000,
 "Images": [
  {"Id":"sha256:api1","RepoTags":["kite-api:latest","kite-api:berth-12"],"Created":1700000000,"Size":1000,"SharedSize":600,"Containers":1},
  {"Id":"sha256:api0","RepoTags":["kite-api:berth-11"],"Created":1690000000,"Size":1000,"SharedSize":900,"Containers":0},
  {"Id":"sha256:dang","RepoTags":null,"Created":1680000000,"Size":700,"SharedSize":100,"Containers":0},
  {"Id":"sha256:none","RepoTags":["<none>:<none>"],"Created":1680000000,"Size":50,"SharedSize":-1,"Containers":0}
 ],
 "Containers": [
  {"Id":"c1aaaaaaaaaaaaaaaa","Names":["/berth-kite-api-1"],"Image":"kite-api","ImageID":"sha256:api1","State":"running","Status":"Up 2 hours","SizeRw":10,
   "Labels":{"com.docker.compose.project":"berth-kite"},"Mounts":[{"Type":"volume","Name":"media"},{"Type":"bind","Name":""}],
   "NetworkSettings":{"Networks":{"traefik-net":{}}}},
  {"Id":"c2bbbbbbbbbbbbbbbb","Names":["/old-tool"],"Image":"tool","ImageID":"sha256:gone","State":"exited","Status":"Exited (0) 3 days ago","SizeRw":500,
   "Labels":{},"Mounts":[],"NetworkSettings":{"Networks":{"bridge":{}}}}
 ],
 "Volumes": [
  {"Name":"media","Labels":{"com.docker.compose.project":"berth-kite"},"CreatedAt":"2026-01-01T00:00:00Z","UsageData":{"Size":400,"RefCount":1}},
  {"Name":"orphan","Labels":{"com.docker.volume.anonymous":""},"CreatedAt":"2026-01-02T00:00:00Z","UsageData":{"Size":90,"RefCount":0}},
  {"Name":"unmeasured","Labels":null,"UsageData":{"Size":-1,"RefCount":0}}
 ],
 "BuildCache": [{"InUse":true,"Size":100},{"InUse":false,"Size":250},{"InUse":false,"Size":-1},{"InUse":false,"Shared":true,"Size":999}]
}`

func fixture(t *testing.T) Report {
	t.Helper()
	var df rawDF
	if err := json.Unmarshal([]byte(dfFixture), &df); err != nil {
		t.Fatal(err)
	}
	nets := []rawNetwork{{"traefik-net", "bridge"}, {"bridge", "bridge"}, {"idle-net", "bridge"}}
	logs := map[string]logConfig{
		"c1aaaaaaaaaaaaaaaa": {"json-file", "10m"},
		"c2bbbbbbbbbbbbbbbb": {"json-file", ""},
	}
	return assemble(rawInfo{ServerVersion: "27.5.1", DockerRootDir: "/var/lib/docker"}, df, nets, logs, time.Unix(1700000000, 0))
}

func TestAssembleImages(t *testing.T) {
	r := fixture(t)
	if len(r.Images) != 4 {
		t.Fatalf("images = %d", len(r.Images))
	}
	by := map[string]Image{}
	for _, i := range r.Images {
		by[i.ID] = i
	}
	if got := by["sha256:api1"]; got.Frees != 400 || !got.Rollback || got.Project != "berth-kite" || len(got.UsedBy) != 1 {
		t.Errorf("in-use image: %+v", got)
	}
	if got := by["sha256:api0"]; got.Frees != 100 || !got.Rollback || len(got.UsedBy) != 0 {
		t.Errorf("old rollback image: %+v", got)
	}
	if got := by["sha256:dang"]; got.Frees != 600 || got.Rollback || len(got.Tags) != 0 {
		t.Errorf("dangling image: %+v", got)
	}
	if got := by["sha256:none"]; got.Frees != 50 || len(got.Tags) != 0 { // unknown shared size: assume it all frees
		t.Errorf("<none> image: %+v", got)
	}
	if r.Images[0].ID != "sha256:dang" {
		t.Errorf("largest first: got %s", r.Images[0].ID)
	}
}

func TestAssembleTotals(t *testing.T) {
	r := fixture(t)
	want := map[string]Total{
		"Images":      {"Images", 4, 1, 3000, 100 + 600 + 50},
		"Containers":  {"Containers", 2, 1, 510, 500},
		"Volumes":     {"Volumes", 3, 1, 490, 90},
		"Build cache": {"Build cache", 4, 1, 350, 250}, // the shared record adds to the count, not to the size
	}
	for _, g := range r.Totals {
		if g != want[g.Name] {
			t.Errorf("%s = %+v, want %+v", g.Name, g, want[g.Name])
		}
	}
	if r.Total != 3000+510+490+350 {
		t.Errorf("Total = %d", r.Total)
	}
	// images and build cache only: not volumes, not stopped containers
	if r.Unused != 750+250 {
		t.Errorf("Unused = %d", r.Unused)
	}
}

func TestAssembleVolumesNetworksStopped(t *testing.T) {
	r := fixture(t)
	if r.Volumes[0].Name != "media" || len(r.Volumes[0].UsedBy) != 1 || r.Volumes[0].Project != "berth-kite" {
		t.Errorf("volumes: %+v", r.Volumes)
	}
	var orphan, unmeasured Volume
	for _, v := range r.Volumes {
		switch v.Name {
		case "orphan":
			orphan = v
		case "unmeasured":
			unmeasured = v
		}
	}
	if !orphan.Anonymous || len(orphan.UsedBy) != 0 || unmeasured.Size != -1 {
		t.Errorf("orphan %+v unmeasured %+v", orphan, unmeasured)
	}
	nets := map[string]Network{}
	for _, n := range r.Networks {
		nets[n.Name] = n
	}
	if !nets["bridge"].BuiltIn || nets["traefik-net"].BuiltIn || len(nets["traefik-net"].UsedBy) != 1 || len(nets["idle-net"].UsedBy) != 0 {
		t.Errorf("networks: %+v", r.Networks)
	}
	if len(r.Stopped) != 1 || r.Stopped[0].Name != "old-tool" || r.Stopped[0].Size != 500 {
		t.Errorf("stopped: %+v", r.Stopped)
	}
	if len(r.LogRisks) != 1 || r.LogRisks[0] != "old-tool" {
		t.Errorf("log risks: %v", r.LogRisks)
	}
}

func TestIsRollbackTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"kite-api:berth-12": true, "reg:5000/app:berth-3": true,
		"kite-api:latest": false, "kite-api:berth-": false, "kite-api:berth-x1": false, "berth-1": true, "app:v1-berth-2": false,
	} {
		if got := isRollbackTag(tag); got != want {
			t.Errorf("%q = %v, want %v", tag, got, want)
		}
	}
}

func TestSocketPath(t *testing.T) {
	t.Setenv("DOCKER_HOST", "")
	if p, err := socketPath(); err != nil || p != "/var/run/docker.sock" {
		t.Errorf("default: %q %v", p, err)
	}
	t.Setenv("DOCKER_HOST", "unix:///x/d.sock")
	if p, _ := socketPath(); p != "/x/d.sock" {
		t.Errorf("unix: %q", p)
	}
	t.Setenv("DOCKER_HOST", "tcp://10.0.0.1:2375")
	if _, err := socketPath(); err == nil {
		t.Error("tcp should be refused")
	}
}

func TestMeasureDisk(t *testing.T) {
	if d := measureDisk(t.TempDir()); d == nil || d.Size == 0 || d.Free > d.Size {
		t.Errorf("temp dir: %+v", d)
	}
	if d := measureDisk(filepath.Join(t.TempDir(), "missing")); d != nil {
		t.Errorf("a folder that does not exist must not be measured: %+v", d)
	}
	if d := measureDisk(""); d != nil {
		t.Errorf("empty: %+v", d)
	}
}

// recorder keeps every request the fake engine received, as "METHOD /path?query".
type recorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *recorder) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, req.Method+" "+req.URL.RequestURI())
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// writes are the requests that change something.
func (r *recorder) writes() []string {
	var out []string
	for _, c := range r.all() {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	return out
}

// shortSocket is a socket path short enough for macOS (about 100 characters at most), which a test
// name's temp folder is not.
func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "d.sock")
}

// fakeDocker answers the Engine API on a unix socket, with df as the /system/df answer, and fails the
// test on anything it does not know.
func fakeDocker(t *testing.T) *recorder { return fakeDockerDF(t, dfFixture) }

func fakeDockerDF(t *testing.T, df string) *recorder {
	t.Helper()
	sock := shortSocket(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err) // not a skip: a skipped fake would hide that the tests using it did not run
	}
	rec := &recorder{}
	root := t.TempDir()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`{"ServerVersion":"27.5.1","DockerRootDir":"` + root + `","Driver":"overlay2","LoggingDriver":"json-file","Containers":2,"ContainersRunning":1,"Images":4}`))
	})
	mux.HandleFunc("GET /system/df", func(w http.ResponseWriter, r *http.Request) { rec.add(r); w.Write([]byte(df)) })
	mux.HandleFunc("GET /networks", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`[{"Name":"bridge","Driver":"bridge"}]`))
	})
	mux.HandleFunc("GET /containers/", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{}}}}`))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`{"Type":"container","Action":"create","Actor":{"ID":"c9","Attributes":{"name":"evil","image":"alpine","com.docker.compose.project":"x"}},"time":1700000000,"timeNano":1700000000123456789}
{"Type":"image","Action":"pull","Actor":{"ID":"i1","Attributes":{}},"time":1700000001}
not json
{"Type":"container","Action":"exec_create: sh -c id","Actor":{"ID":"c9","Attributes":{"name":"evil","image":"alpine"}},"time":1700000002}
`))
	})
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`[{"Names":["/berth-kite-api-1"],"Labels":{"com.docker.compose.project":"berth-kite"},"Ports":[{"PublicPort":8001,"Type":"tcp"},{"PrivatePort":9,"Type":"tcp"}]},
		 {"Names":["/pg"],"Labels":null,"Ports":[{"PublicPort":5432,"Type":"tcp"},{"PublicPort":5432,"Type":"udp"}]}]`))
	})
	mux.HandleFunc("POST /images/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`{"ImagesDeleted":[{"Untagged":"x:1"},{"Deleted":"sha256:1"},{"Deleted":"sha256:2"}],"SpaceReclaimed":1234}`))
	})
	mux.HandleFunc("POST /build/prune", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		w.Write([]byte(`{"CachesDeleted":["a","b","c"],"SpaceReclaimed":999}`))
	})
	mux.HandleFunc("DELETE /images/", func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		if strings.Contains(r.URL.Path, "busy") {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"message":"conflict: unable to delete, image is being used by a container"}`))
			return
		}
		w.Write([]byte(`[{"Untagged":"x"}]`))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	t.Setenv("DOCKER_HOST", "unix://"+sock)
	return rec
}

func TestRefreshReadsTheEngine(t *testing.T) {
	fakeDocker(t)
	c := &Collector{}
	if c.Report() != nil {
		t.Fatal("no report before the first reading")
	}
	c.Refresh(context.Background())
	r := c.Report()
	if r == nil || r.Error != "" {
		t.Fatalf("report: %+v", r)
	}
	if r.Engine.Version != "27.5.1" || len(r.Images) != 4 || len(r.LogRisks) != 2 || r.Disk == nil {
		t.Errorf("report: %+v", r)
	}
	if c.Busy() {
		t.Error("still busy after Refresh")
	}
}

func TestRefreshReportsAnUnreachableEngine(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(t.TempDir(), "nothing.sock"))
	c := &Collector{}
	c.Refresh(context.Background())
	if r := c.Report(); r == nil || !strings.Contains(r.Error, "cannot reach Docker") {
		t.Errorf("report: %+v", r)
	}
}
