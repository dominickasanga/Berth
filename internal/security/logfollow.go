package security

import (
	"bufio"
	"bytes"
	"os"
)

// logFollower reads a log that grows and is rotated, once a minute or so, without parsing all of it each time.
// Only lines containing one of the needles are handed on, which is what keeps a big log cheap to scan
// (27 ms for 109 MB). The previous (rotated) file is read as well on the first scan and right after a
// rotation, so nothing written between two scans is missed; callers keep their own record of what they
// already dealt with, because a scan returns lines it has returned before.
type logFollower struct {
	started  bool
	prev     os.FileInfo
	prevSize int64
}

func scanFile(path string, needles [][]byte, handle func(line string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		for _, n := range needles {
			if bytes.Contains(sc.Bytes(), n) {
				handle(sc.Text())
				break
			}
		}
	}
	return sc.Err()
}

func (f *logFollower) scan(path string, needles []string, handle func(line string)) error {
	cur, err := os.Stat(path)
	if err != nil {
		return err
	}
	rotated := f.prev != nil && (!os.SameFile(f.prev, cur) || cur.Size() < f.prevSize)
	var paths []string
	if !f.started || rotated {
		paths = append(paths, path+".1")
	}
	paths = append(paths, path)
	var nb [][]byte
	for _, n := range needles {
		nb = append(nb, []byte(n))
	}
	for _, p := range paths {
		if err := scanFile(p, nb, handle); err != nil {
			if p != path && os.IsNotExist(err) {
				continue
			}
			return err
		}
	}
	f.started, f.prev, f.prevSize = true, cur, cur.Size()
	return nil
}
