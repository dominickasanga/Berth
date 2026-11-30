// Package docker reads what the Docker engine holds on disk (images, volumes, build cache, networks)
// so the Docker page can show where the space went. It only reads: nothing is removed or changed.
package docker

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Report is one reading of the engine.
type Report struct {
	At       time.Time
	Error    string // set when the engine could not be read; the rest is empty then
	Engine   Engine
	Disk     *Disk // the disk holding the engine's data; nil when it cannot be measured from here
	Totals   []Total
	Total    int64 // bytes Docker holds: image layers, container writable layers, volumes, build cache
	Unused   int64 // of which not used by any container (volumes are not counted: see Total rows)
	Images   []Image
	Volumes  []Volume
	Networks []Network
	Stopped  []Container
	LogRisks []string // containers whose logs can grow without limit
}

type Engine struct {
	Version, RootDir, StorageDriver, LogDriver string
	Containers, Running, Images                int
}

// Disk is the filesystem under the engine's data folder.
type Disk struct {
	Path       string // the folder that was measured
	Size, Free int64
}

// Total is one line of the summary, like `docker system df`.
type Total struct {
	Name          string
	Count, Active int
	Bytes         int64
	Unused        int64 // bytes of the items no container uses
}

type Image struct {
	ID       string
	Tags     []string // empty for an untagged ("dangling") image
	Size     int64    // including layers shared with other images
	Frees    int64    // what removing it would free: its size without the layers other images share
	Created  time.Time
	UsedBy   []string // container names
	Project  string   // compose project of the containers using it
	Rollback bool     // carries a berth-<deploy id> tag: kept so an app can be rolled back
}

type Volume struct {
	Name      string
	Size      int64 // -1 when the engine did not measure it
	UsedBy    []string
	Project   string
	Anonymous bool
	Created   string
}

type Network struct {
	Name, Driver string
	BuiltIn      bool
	UsedBy       []string
}

type Container struct {
	Name, Image, Status, Project string
	Size                         int64 // writable layer
}

// The shapes below are the parts of the Engine API answers that are used.

type rawInfo struct {
	ServerVersion     string
	DockerRootDir     string
	Driver            string
	LoggingDriver     string
	Containers        int
	ContainersRunning int
	Images            int
}

type rawDF struct {
	LayersSize int64
	Images     []struct {
		ID         string `json:"Id"`
		RepoTags   []string
		Created    int64
		Size       int64
		SharedSize int64
		Containers int64
	}
	Containers []struct {
		ID              string `json:"Id"`
		Names           []string
		Image           string
		ImageID         string
		State           string
		Status          string
		SizeRw          int64
		Labels          map[string]string
		Mounts          []struct{ Type, Name string }
		NetworkSettings struct {
			Networks map[string]json.RawMessage
		}
	}
	Volumes []struct {
		Name      string
		Labels    map[string]string
		CreatedAt string
		UsageData *struct{ Size, RefCount int64 }
	}
	BuildCache []struct {
		InUse  bool
		Shared bool
		Size   int64
	}
}

type rawNetwork struct {
	Name, Driver string
}

// logConfig is a container's log driver and its size limit, from `inspect`.
type logConfig struct {
	Driver  string
	MaxSize string
}

const composeProject = "com.docker.compose.project"

func name(names []string, id string) string {
	if len(names) > 0 {
		return strings.TrimPrefix(names[0], "/")
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// isRollbackTag reports whether a tag is "repo:berth-<number>", the copy Berth keeps for rollback.
func isRollbackTag(tag string) bool {
	i := strings.LastIndex(tag, ":")
	n, ok := strings.CutPrefix(tag[i+1:], "berth-")
	if !ok || n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

var builtInNetworks = map[string]bool{"bridge": true, "host": true, "none": true}

// assemble turns the engine's answers into a report. logs is keyed by container id.
func assemble(info rawInfo, df rawDF, networks []rawNetwork, logs map[string]logConfig, now time.Time) Report {
	r := Report{At: now, Engine: Engine{Version: info.ServerVersion, RootDir: info.DockerRootDir, StorageDriver: info.Driver,
		LogDriver: info.LoggingDriver, Containers: info.Containers, Running: info.ContainersRunning, Images: info.Images}}

	usedByImage := map[string][]string{}   // image id -> container names
	projectByImage := map[string]string{}  // image id -> compose project
	usedByVolume := map[string][]string{}  // volume name -> container names
	usedByNetwork := map[string][]string{} // network name -> container names
	var cSize, cStopped int64
	running := 0
	for _, c := range df.Containers {
		n := name(c.Names, c.ID)
		usedByImage[c.ImageID] = append(usedByImage[c.ImageID], n)
		if p := c.Labels[composeProject]; p != "" {
			projectByImage[c.ImageID] = p
		}
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" {
				usedByVolume[m.Name] = append(usedByVolume[m.Name], n)
			}
		}
		for nw := range c.NetworkSettings.Networks {
			usedByNetwork[nw] = append(usedByNetwork[nw], n)
		}
		cSize += nonNeg(c.SizeRw)
		if c.State == "running" {
			running++
			continue
		}
		cStopped += nonNeg(c.SizeRw)
		r.Stopped = append(r.Stopped, Container{Name: n, Image: c.Image, Status: c.Status, Project: c.Labels[composeProject], Size: c.SizeRw})
	}

	var imgActive int
	var imgUnused int64
	for _, i := range df.Images {
		img := Image{ID: i.ID, Size: nonNeg(i.Size), Created: time.Unix(i.Created, 0), UsedBy: usedByImage[i.ID], Project: projectByImage[i.ID]}
		img.Frees = img.Size
		if i.SharedSize >= 0 {
			img.Frees = nonNeg(i.Size - i.SharedSize)
		}
		for _, t := range i.RepoTags {
			if t == "<none>:<none>" {
				continue
			}
			img.Tags = append(img.Tags, t)
			if isRollbackTag(t) {
				img.Rollback = true
			}
		}
		if i.Containers > 0 || len(img.UsedBy) > 0 {
			imgActive++
		} else {
			imgUnused += img.Frees
		}
		r.Images = append(r.Images, img)
	}
	sort.SliceStable(r.Images, func(a, b int) bool { return r.Images[a].Frees > r.Images[b].Frees })

	var volBytes, volUnused int64
	var volActive int
	for _, v := range df.Volumes {
		vol := Volume{Name: v.Name, Size: -1, UsedBy: usedByVolume[v.Name], Project: v.Labels[composeProject], Created: v.CreatedAt}
		_, vol.Anonymous = v.Labels["com.docker.volume.anonymous"]
		used := len(vol.UsedBy) > 0
		if v.UsageData != nil {
			vol.Size = v.UsageData.Size
			used = used || v.UsageData.RefCount > 0
		}
		if used {
			volActive++
		} else {
			volUnused += nonNeg(vol.Size)
		}
		volBytes += nonNeg(vol.Size)
		r.Volumes = append(r.Volumes, vol)
	}
	sort.SliceStable(r.Volumes, func(a, b int) bool { return r.Volumes[a].Size > r.Volumes[b].Size })

	var cacheBytes, cacheUnused int64
	var cacheActive int
	for _, b := range df.BuildCache {
		if b.InUse {
			cacheActive++
		}
		if b.Shared { // its space is already counted in the record it shares with, as `docker system df` does
			continue
		}
		cacheBytes += nonNeg(b.Size)
		if !b.InUse {
			cacheUnused += nonNeg(b.Size)
		}
	}

	for _, n := range networks {
		r.Networks = append(r.Networks, Network{Name: n.Name, Driver: n.Driver, BuiltIn: builtInNetworks[n.Name], UsedBy: usedByNetwork[n.Name]})
	}
	sort.SliceStable(r.Networks, func(a, b int) bool { return r.Networks[a].Name < r.Networks[b].Name })
	sort.SliceStable(r.Stopped, func(a, b int) bool { return r.Stopped[a].Size > r.Stopped[b].Size })

	for _, c := range df.Containers {
		if l, ok := logs[c.ID]; ok && l.Driver == "json-file" && l.MaxSize == "" {
			r.LogRisks = append(r.LogRisks, name(c.Names, c.ID))
		}
	}
	sort.Strings(r.LogRisks)

	r.Totals = []Total{
		{Name: "Images", Count: len(df.Images), Active: imgActive, Bytes: nonNeg(df.LayersSize), Unused: imgUnused},
		{Name: "Containers", Count: len(df.Containers), Active: running, Bytes: cSize, Unused: cStopped},
		{Name: "Volumes", Count: len(df.Volumes), Active: volActive, Bytes: volBytes, Unused: volUnused},
		{Name: "Build cache", Count: len(df.BuildCache), Active: cacheActive, Bytes: cacheBytes, Unused: cacheUnused},
	}
	for _, t := range r.Totals {
		r.Total += t.Bytes
	}
	// Only images and build cache count as space to win back: volumes hold data, and a stopped container
	// is what Berth's Start button brings back.
	r.Unused = imgUnused + cacheUnused
	return r
}
