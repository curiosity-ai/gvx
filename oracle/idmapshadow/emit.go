//go:build ignore

// This file is not part of the oracle build. oracle/golden_idmapmount.go
// copies it next to the sources of .references/runsc/container in a nested
// module (see runschostShadow), so it reaches openIDMappedMount: the gofer
// to host RPC that opens ID-mapped mounts through a helper process in a new
// user namespace. Each case opens a mount of a directory whose files have
// fixed owners and prints the owners that the ID-mapped mount shows.
//
// Lines:
//
//	file NAME UID GID       the setup under $TMP (directories end in "/")
//	case NAME FLAGS ARGS    the OpenMountArgs as JSON
//	stat NAME UID GID       an owner seen through the returned descriptor
//	err TEXT                the error of openIDMappedMount

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
)

type idmFile struct {
	name     string
	uid, gid int
}

var idmFiles = []idmFile{
	{"a", 0, 0},
	{"b", 1000, 1000},
	{"c", 2000, 3000},
	{"d/", 1001, 1001},
	{"d/e", 0, 1},
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	defer func() {
		w.Flush()
		f.Close()
	}()
	tmp, err := os.MkdirTemp("", "gvx-idmap-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	os.Chmod(tmp, 0o755)
	for _, fl := range idmFiles {
		p := filepath.Join(tmp, fl.name)
		if strings.HasSuffix(fl.name, "/") {
			err = os.Mkdir(p, 0o755)
		} else {
			err = os.WriteFile(p, nil, 0o644)
		}
		if err != nil {
			panic(err)
		}
		if err := os.Lchown(p, fl.uid, fl.gid); err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "file %s %d %d\n", fl.name, fl.uid, fl.gid)
	}
	m := func(c, h, n uint32) []specs.LinuxIDMapping {
		return []specs.LinuxIDMapping{{ContainerID: c, HostID: h, Size: n}}
	}
	for _, c := range []struct {
		name string
		args OpenMountArgs
	}{
		{"shift-1000", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP", UIDMappings: m(0, 1000, 2), GIDMappings: m(0, 1000, 2), Options: []string{"bind", "idmap"}}}},
		{"to-root", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP", UIDMappings: m(1000, 0, 1), GIDMappings: m(1000, 0, 2), Options: []string{"bind", "idmap"}}}},
		{"recursive", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP", UIDMappings: m(0, 2000, 1), GIDMappings: m(5, 3000, 1), Options: []string{"rbind", "ridmap"}}, Flags: unix.MS_BIND | unix.MS_REC}},
		{"two-ranges", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP", UIDMappings: append(m(0, 1000, 1), m(10, 0, 1)...), GIDMappings: m(0, 0, 4000), Options: []string{"bind", "idmap"}}}},
		{"missing-source", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP/nosuch", UIDMappings: m(0, 1000, 1), GIDMappings: m(0, 1000, 1)}}},
		{"file-source", OpenMountArgs{Mount: &specs.Mount{Source: "$TMP/a", UIDMappings: m(0, 1000, 1), GIDMappings: m(0, 1000, 1)}}},
	} {
		b, _ := json.Marshal(c.args)
		fmt.Fprintf(w, "case %s %s\n", c.name, b)
		args := c.args
		mnt := *args.Mount
		mnt.Source = strings.ReplaceAll(mnt.Source, "$TMP", tmp)
		args.Mount = &mnt
		fd, err := openIDMappedMount(&args)
		if err != nil {
			fmt.Fprintf(w, "err %s\n", strings.ReplaceAll(err.Error(), tmp, "$TMP"))
			continue
		}
		for _, fl := range idmFiles {
			name := strings.TrimSuffix(fl.name, "/")
			if strings.HasSuffix(mnt.Source, "/a") {
				if fl.name != "a" {
					continue
				}
				name = ""
			}
			var st unix.Stat_t
			flags := unix.AT_SYMLINK_NOFOLLOW
			if name == "" {
				flags |= unix.AT_EMPTY_PATH
			}
			if err := unix.Fstatat(int(fd.Fd()), name, &st, flags); err != nil {
				fmt.Fprintf(w, "stat %s errno %d\n", fl.name, err.(unix.Errno))
				continue
			}
			fmt.Fprintf(w, "stat %s %d %d\n", fl.name, st.Uid, st.Gid)
		}
		fd.Close()
	}
}
