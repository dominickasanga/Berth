package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// What can be removed, and what never is.
//
// Only three things: untagged images no container uses, build cache, and one unused image at a time.
// Volumes, networks and containers are never removed, and nothing is ever forced: Docker itself refuses
// to remove an image a container uses. Images with a berth-<deploy id> tag are rollback copies and are
// trimmed by the deploy engine, which also tells the database a deploy can no longer be rolled back to.

// Pruned is what a removal gave back.
type Pruned struct {
	Count int   // images or cache records removed
	Bytes int64 // space the engine says it freed
}

// PruneUntaggedImages removes images that have no tag and that no container uses.
func PruneUntaggedImages(ctx context.Context) (Pruned, error) {
	a, err := newAPI()
	if err != nil {
		return Pruned{}, err
	}
	q := url.Values{"filters": {`{"dangling":["true"]}`}}
	var out struct {
		ImagesDeleted  []map[string]string
		SpaceReclaimed int64
	}
	if err := a.send(ctx, http.MethodPost, "/images/prune?"+q.Encode(), &out); err != nil {
		return Pruned{}, err
	}
	p := Pruned{Bytes: out.SpaceReclaimed}
	for _, d := range out.ImagesDeleted {
		if d["Deleted"] != "" { // a layer or image deleted, as opposed to a tag removed
			p.Count++
		}
	}
	return p, nil
}

// PruneBuildCache removes build cache that is not in use. A positive olderThan keeps what was used more recently.
func PruneBuildCache(ctx context.Context, olderThan time.Duration) (Pruned, error) {
	a, err := newAPI()
	if err != nil {
		return Pruned{}, err
	}
	q := url.Values{"all": {"1"}}
	if olderThan > 0 {
		q.Set("filters", fmt.Sprintf(`{"until":["%s"]}`, olderThan))
	}
	var out struct {
		CachesDeleted  []string
		SpaceReclaimed int64
	}
	if err := a.send(ctx, http.MethodPost, "/build/prune?"+q.Encode(), &out); err != nil {
		return Pruned{}, err
	}
	return Pruned{Count: len(out.CachesDeleted), Bytes: out.SpaceReclaimed}, nil
}

// ErrNotRemovable means the image is not one that may be removed from here.
var ErrNotRemovable = errors.New("not removable")

// RemoveUnusedImage removes one image by id, after checking against the engine's current state (not the
// page the click came from) that no container uses it and that it is not a rollback copy. Docker is never
// asked to force. It returns what was removed.
func RemoveUnusedImage(ctx context.Context, id string) (Image, error) {
	a, err := newAPI()
	if err != nil {
		return Image{}, err
	}
	var df rawDF
	if err := a.get(ctx, "/system/df", &df); err != nil {
		return Image{}, err
	}
	var img *Image
	rep := assemble(rawInfo{}, df, nil, nil, time.Now())
	for i := range rep.Images {
		if rep.Images[i].ID == id {
			img = &rep.Images[i]
		}
	}
	switch {
	case img == nil:
		return Image{}, fmt.Errorf("%w: that image is gone already", ErrNotRemovable)
	case len(img.UsedBy) > 0:
		return Image{}, fmt.Errorf("%w: %s uses it", ErrNotRemovable, strings.Join(img.UsedBy, ", "))
	case img.Rollback:
		return Image{}, fmt.Errorf("%w: it is a rollback copy, trim those instead", ErrNotRemovable)
	}
	refs := img.Tags
	if len(refs) == 0 {
		refs = []string{img.ID}
	}
	for _, ref := range refs { // removing the last tag deletes the image; Docker refuses if a container appeared meanwhile
		path := (&url.URL{Path: "/images/" + ref}).EscapedPath() + "?force=0"
		if err := a.send(ctx, http.MethodDelete, path, nil); err != nil {
			return Image{}, err
		}
	}
	return *img, nil
}
