package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Collector reads the engine in the background and keeps the latest report. Reading sizes can take a
// while on a busy host, so pages show the last report and its age instead of waiting.
type Collector struct {
	// Interval between readings (default 10 minutes).
	Interval time.Duration

	mu   sync.Mutex
	last *Report
	busy bool
}

// Report returns the latest reading, or nil before the first one finishes.
func (c *Collector) Report() *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// Busy says whether a reading is in progress.
func (c *Collector) Busy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.busy
}

// Refresh reads the engine now. It does nothing if a reading is already in progress.
func (c *Collector) Refresh(ctx context.Context) {
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		return
	}
	c.busy = true
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	rep, err := collect(ctx)
	if err != nil {
		rep = Report{At: time.Now(), Error: err.Error()}
	}
	c.mu.Lock()
	c.last, c.busy = &rep, false
	c.mu.Unlock()
}

// Run reads shortly after start, then every Interval.
func (c *Collector) Run(ctx context.Context) {
	every := c.Interval
	if every <= 0 {
		every = 10 * time.Minute
	}
	wait := 10 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		c.Refresh(ctx)
		wait = every
	}
}

// socketPath is the engine's local socket: DOCKER_HOST when it names one, else the default.
func socketPath() (string, error) {
	h := os.Getenv("DOCKER_HOST")
	if h == "" {
		return "/var/run/docker.sock", nil
	}
	if p, ok := strings.CutPrefix(h, "unix://"); ok && p != "" {
		return p, nil
	}
	return "", fmt.Errorf("DOCKER_HOST is %q: only a local unix socket is supported", h)
}

type api struct{ hc *http.Client }

func newAPI() (*api, error) {
	sock, err := socketPath()
	if err != nil {
		return nil, err
	}
	return &api{hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}}, nil
}

func (a *api) get(ctx context.Context, path string, v any) error {
	return a.send(ctx, http.MethodGet, path, v)
}

// send makes one request. A 2xx answer is decoded into v (when v is not nil); anything else becomes an
// error carrying the engine's own message.
func (a *api) send(ctx context.Context, method, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach Docker: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct{ Message string }
		if json.Unmarshal(body, &e) == nil && e.Message != "" {
			return errors.New(e.Message)
		}
		return fmt.Errorf("docker %s: %s", path, strings.TrimSpace(string(body)))
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(body, v)
}

func collect(ctx context.Context) (Report, error) {
	a, err := newAPI()
	if err != nil {
		return Report{}, err
	}
	var info rawInfo
	if err := a.get(ctx, "/info", &info); err != nil {
		return Report{}, err
	}
	var df rawDF
	if err := a.get(ctx, "/system/df", &df); err != nil {
		return Report{}, err
	}
	var nets []rawNetwork
	if err := a.get(ctx, "/networks", &nets); err != nil {
		return Report{}, err
	}
	logs := map[string]logConfig{}
	for _, c := range df.Containers {
		var in struct {
			HostConfig struct {
				LogConfig struct {
					Type   string
					Config map[string]string
				}
			}
		}
		if a.get(ctx, "/containers/"+url.PathEscape(c.ID)+"/json", &in) != nil {
			continue // gone since the listing, or not readable: no warning rather than a wrong one
		}
		lc := in.HostConfig.LogConfig
		logs[c.ID] = logConfig{Driver: lc.Type, MaxSize: lc.Config["max-size"]}
	}
	rep := assemble(info, df, nets, logs, time.Now())
	rep.Disk = measureDisk(info.DockerRootDir)
	return rep, nil
}

// measureDisk reports the filesystem under the engine's data folder. That folder is usually closed to
// Berth's user (mode 710), so on a permission error it measures the nearest folder above that it may
// read, which is on the same disk unless the data folder is a mount of its own. It returns nil when
// the folder does not exist here, for example when the engine runs in a virtual machine.
func measureDisk(root string) *Disk {
	if root == "" {
		return nil
	}
	for p := root; ; p = parent(p) {
		var st syscall.Statfs_t
		err := syscall.Statfs(p, &st)
		if err == nil {
			bs := int64(st.Bsize)
			return &Disk{Path: p, Size: int64(st.Blocks) * bs, Free: int64(st.Bavail) * bs}
		}
		if !errors.Is(err, os.ErrPermission) || p == "/" {
			return nil
		}
	}
}

func parent(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}
