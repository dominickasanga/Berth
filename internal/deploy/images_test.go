package deploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dominickasanga/berth/internal/store"
)

func TestStaleRollbackIDs(t *testing.T) {
	tags := []string{"latest", "berth-3", "berth-12", "berth-x", "berth-", "v2", "berth-7", "berth-9"}
	for keep, want := range map[int][]int64{
		1:  {9, 7, 3},
		2:  {7, 3},
		4:  nil,
		10: nil,
	} {
		got := staleRollbackIDs(tags, keep)
		if len(got) == 0 && len(want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("keep %d: %v, want %v", keep, got, want)
		}
	}
	if got := staleRollbackIDs([]string{"latest", "v1"}, 1); len(got) != 0 {
		t.Errorf("tags that are not rollback copies are never removed: %v", got)
	}
}

func TestIdleAllHoldsEveryLockWhileItRuns(t *testing.T) {
	e := &Engine{}
	ran := false
	err := e.IdleAll([]int64{3, 1, 2, 2}, func() error {
		ran = true
		for _, id := range []int64{1, 2, 3} {
			if _, err := e.launch(context.Background(), store.App{ID: id, RepoURL: "https://x/y", Branch: "main", ComposeFile: "c.yml"}, "deploy", nil); !errors.Is(err, ErrBusy) {
				t.Errorf("a deploy of app %d must be refused while the action runs, got %v", id, err)
			}
		}
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	for _, id := range []int64{1, 2, 3} {
		if lk := e.lockFor(id); !lk.TryLock() {
			t.Errorf("app %d is still locked afterwards", id)
		} else {
			lk.Unlock()
		}
	}
}

func TestIdleAllRefusesWhenAnyDeployRunsAndReleasesWhatItTook(t *testing.T) {
	e := &Engine{}
	busy := e.lockFor(2)
	busy.Lock() // a deploy of app 2 is running
	ran := false
	if err := e.IdleAll([]int64{1, 2, 3}, func() error { ran = true; return nil }); !errors.Is(err, ErrBusy) || ran {
		t.Fatalf("err=%v ran=%v", err, ran)
	}
	for _, id := range []int64{1, 3} {
		if lk := e.lockFor(id); !lk.TryLock() {
			t.Errorf("app %d stayed locked after the refusal", id)
		} else {
			lk.Unlock()
		}
	}
	busy.Unlock()
	if err := e.IdleAll(nil, func() error { return nil }); err != nil {
		t.Errorf("no apps: %v", err)
	}
}

func TestTrimRollbackImagesNeedsAtLeastOne(t *testing.T) {
	if _, _, err := (&Engine{}).TrimRollbackImages(context.Background(), nil, 0); !errors.Is(err, ErrBadInput) {
		t.Errorf("keep 0 would remove the running version's copy: %v", err)
	}
}

// TestTrimRollbackImagesLive runs the real thing against the local Docker, touching only images
// under a repository name made up for the test. It also needs a scratch database:
//
//	BERTH_TEST_DOCKER=1 BERTH_TEST_DATABASE_URL=postgres:///berth_test?host=/tmp go test ./internal/deploy -run Live
func TestTrimRollbackImagesLive(t *testing.T) {
	dsn := os.Getenv("BERTH_TEST_DATABASE_URL")
	if os.Getenv("BERTH_TEST_DOCKER") == "" || dsn == "" {
		t.Skip("set BERTH_TEST_DOCKER=1 and BERTH_TEST_DATABASE_URL to run against a real Docker")
	}
	ctx := context.Background()
	out, err := exec.Command("docker", "image", "ls", "-q").Output()
	base := strings.Fields(string(out))
	if err != nil || len(base) == 0 {
		t.Skip("no local image to tag")
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("trimtest%d", os.Getpid())
	repo := "berthtest/" + name
	if err := st.CreateApp(ctx, store.App{Name: name, RepoURL: "https://x/y", Branch: "main", ComposeFile: "docker-compose.yml"}); err != nil {
		t.Fatal(err)
	}
	apps, _ := st.ListApps(ctx)
	var app store.App
	for _, a := range apps {
		if a.Name == name {
			app = a
		}
	}
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "checkouts", name), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "compose.sh") // stands in for `docker compose config --images`
	os.WriteFile(script, []byte("#!/bin/sh\necho "+repo+":latest\n"), 0o755)
	e := &Engine{Store: st, DataDir: data, ComposeCmd: []string{script}}

	tag := func(label string) {
		if o, err := exec.Command("docker", "tag", base[0], repo+":"+label).CombinedOutput(); err != nil {
			t.Fatalf("tag: %s", o)
		}
	}
	t.Cleanup(func() {
		o, _ := exec.Command("docker", "image", "ls", repo, "--format", "{{.Repository}}:{{.Tag}}").Output()
		for _, ref := range strings.Fields(string(o)) {
			exec.Command("docker", "rmi", ref).Run()
		}
	})
	tag("latest")
	var ids []int64
	for i := 0; i < 4; i++ {
		id, err := st.StartDeploy(ctx, app.ID, "deploy")
		if err != nil {
			t.Fatal(err)
		}
		st.FinishDeploy(ctx, id, "success", "0123456789abcdef0123456789abcdef01234567")
		st.MarkImagesTagged(ctx, id)
		tag(rollbackTag(id))
		ids = append(ids, id)
	}

	if err := e.Idle(app.ID, func() error {
		_, _, err := e.TrimRollbackImages(ctx, []store.App{app}, 2)
		if !errors.Is(err, ErrBusy) {
			t.Errorf("a deploy of the app is running: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	n, log, err := e.TrimRollbackImages(ctx, []store.App{app}, 2)
	if err != nil || n != 2 {
		t.Fatalf("removed %d, err %v\n%s", n, err, log)
	}
	o, _ := exec.Command("docker", "image", "ls", repo, "--format", "{{.Tag}}").Output()
	have := " " + strings.Join(strings.Fields(string(o)), " ") + " "
	for i, id := range ids {
		want := i >= 2
		if got := strings.Contains(have, " "+rollbackTag(id)+" "); got != want {
			t.Errorf("deploy %d: tag present=%v, want %v (have %q)", id, got, want, have)
		}
		d, _ := st.DeployByID(ctx, id)
		if d.ImagesTagged != want {
			t.Errorf("deploy %d: images_tagged=%v, want %v: the Rollback button must follow the tags", id, d.ImagesTagged, want)
		}
	}
	if !strings.Contains(have, " latest ") {
		t.Error("the current tag must stay")
	}
}
