package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPruneUntaggedImagesAsksForDanglingOnly(t *testing.T) {
	rec := fakeDocker(t)
	p, err := PruneUntaggedImages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Count != 2 || p.Bytes != 1234 { // the untagged line is a tag, not an image removed
		t.Errorf("pruned: %+v", p)
	}
	w := rec.writes()
	if len(w) != 1 || !strings.HasPrefix(w[0], "POST /images/prune?") || !strings.Contains(w[0], "filters=%7B%22dangling%22%3A%5B%22true%22%5D%7D") {
		t.Errorf("writes: %v", w)
	}
}

func TestPruneBuildCache(t *testing.T) {
	rec := fakeDocker(t)
	p, err := PruneBuildCache(context.Background(), 7*24*time.Hour)
	if err != nil || p.Count != 3 || p.Bytes != 999 {
		t.Fatalf("pruned: %+v %v", p, err)
	}
	if _, err := PruneBuildCache(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	w := rec.writes()
	if len(w) != 2 || !strings.Contains(w[0], "all=1") || !strings.Contains(w[0], "until") || !strings.Contains(w[0], "168h") {
		t.Errorf("with an age: %v", w)
	}
	if strings.Contains(w[1], "until") || !strings.Contains(w[1], "all=1") {
		t.Errorf("without an age it removes all unused cache: %v", w[1])
	}
}

const removeDF = `{"LayersSize":1,
 "Images":[
  {"Id":"sha256:inuse","RepoTags":["kite-api:latest"],"Created":1,"Size":10,"SharedSize":0,"Containers":1},
  {"Id":"sha256:rb","RepoTags":["kite-web:latest","kite-web:berth-4"],"Created":1,"Size":10,"SharedSize":0,"Containers":0},
  {"Id":"sha256:free","RepoTags":["gotenberg/gotenberg:8","gotenberg/gotenberg:latest"],"Created":1,"Size":10,"SharedSize":0,"Containers":0},
  {"Id":"sha256:dang","RepoTags":null,"Created":1,"Size":10,"SharedSize":0,"Containers":0},
  {"Id":"sha256:busy","RepoTags":["busy:1"],"Created":1,"Size":10,"SharedSize":0,"Containers":0}
 ],
 "Containers":[{"Id":"c1","Names":["/berth-kite-api-1"],"ImageID":"sha256:inuse","Image":"kite-api","State":"running","Labels":{},"Mounts":[],"NetworkSettings":{"Networks":{}}}],
 "Volumes":[],"BuildCache":[]}`

func TestRemoveUnusedImageRefusesWhatItMustNotRemove(t *testing.T) {
	rec := fakeDockerDF(t, removeDF)
	for id, want := range map[string]string{
		"sha256:inuse":   "berth-kite-api-1 uses it",
		"sha256:rb":      "rollback copy",
		"sha256:missing": "gone already",
	} {
		_, err := RemoveUnusedImage(context.Background(), id)
		if !errors.Is(err, ErrNotRemovable) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal mentioning %q", id, err, want)
		}
	}
	if w := rec.writes(); len(w) != 0 {
		t.Errorf("a refused image must cause no request that changes anything, got %v", w)
	}
}

func TestRemoveUnusedImage(t *testing.T) {
	rec := fakeDockerDF(t, removeDF)
	img, err := RemoveUnusedImage(context.Background(), "sha256:free")
	if err != nil || len(img.Tags) != 2 {
		t.Fatalf("%+v %v", img, err)
	}
	if _, err := RemoveUnusedImage(context.Background(), "sha256:dang"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DELETE /images/gotenberg/gotenberg:8?force=0", // every tag goes, the last one deletes the image
		"DELETE /images/gotenberg/gotenberg:latest?force=0",
		"DELETE /images/sha256:dang?force=0", // untagged: by id
	}
	got := rec.writes()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, w := range got {
		if strings.Contains(w, "force=1") || strings.Contains(w, "force=true") {
			t.Errorf("never force: %s", w)
		}
	}
}

func TestRemoveUnusedImageShowsDockersRefusal(t *testing.T) {
	fakeDockerDF(t, removeDF)
	_, err := RemoveUnusedImage(context.Background(), "sha256:busy")
	if err == nil || !strings.Contains(err.Error(), "image is being used by a container") || errors.Is(err, ErrNotRemovable) {
		t.Errorf("the engine's own message is passed on: %v", err)
	}
}

// TestRemoveUnusedImageLive checks the removal against a real engine, with an image and a container made
// up for the test (nothing else is touched):
//
//	BERTH_TEST_DOCKER=1 DOCKER_HOST=unix:///path/to/docker.sock go test ./internal/docker -run Live
func TestRemoveUnusedImageLive(t *testing.T) {
	if os.Getenv("BERTH_TEST_DOCKER") == "" {
		t.Skip("set BERTH_TEST_DOCKER=1 to run against a real Docker")
	}
	ctx := context.Background()
	repo := fmt.Sprintf("berthtest/live%d", os.Getpid())
	run := func(stdin []byte, args ...string) (string, error) {
		cmd := exec.Command("docker", args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	t.Cleanup(func() {
		run(nil, "rm", "-f", "berthtest-live-"+fmt.Sprint(os.Getpid()))
		run(nil, "rmi", "-f", repo+":a", repo+":b")
	})
	if out, err := run(make([]byte, 1024), "import", "-", repo+":a"); err != nil { // an empty image from an empty tar
		t.Skipf("cannot make a test image: %s", out)
	}
	run(nil, "tag", repo+":a", repo+":b")
	id, err := run(nil, "image", "inspect", "-f", "{{.Id}}", repo+":a")
	if err != nil {
		t.Fatal(id)
	}
	cname := "berthtest-live-" + fmt.Sprint(os.Getpid())
	if out, err := run(nil, "create", "--name", cname, repo+":a", "/none"); err != nil {
		t.Fatalf("create: %s", out)
	}

	// in use (by a container that is not even running): refused, and still there
	if _, err := RemoveUnusedImage(ctx, id); !errors.Is(err, ErrNotRemovable) || !strings.Contains(err.Error(), cname) {
		t.Fatalf("an image a container uses must be refused: %v", err)
	}
	if _, err := run(nil, "image", "inspect", repo+":a"); err != nil {
		t.Fatal("the image in use was removed")
	}

	// unused: both tags go, and the image with them
	run(nil, "rm", cname)
	img, err := RemoveUnusedImage(ctx, id)
	if err != nil || len(img.Tags) != 2 {
		t.Fatalf("%+v %v", img, err)
	}
	if out, err := run(nil, "image", "ls", repo, "-q"); err != nil || out != "" {
		t.Errorf("image still listed: %q %v", out, err)
	}
	if _, err := RemoveUnusedImage(ctx, id); !errors.Is(err, ErrNotRemovable) {
		t.Errorf("removing it twice is refused politely: %v", err)
	}
}
