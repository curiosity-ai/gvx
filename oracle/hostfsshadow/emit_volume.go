//go:build ignore

// This file is not part of the oracle build. See emit.go. It writes
// volume.txt: scripts over workspaces whose capabilities model APFS and NTFS
// volumes. The volumeHost of volume_test.go, which golden_hostfsshadow.go
// copies next to the sources, resolves names against the stored entries as a
// folding volume does. The output pins the name codec at every host boundary:
// lookups, listings, creates, renames, links, removals, and .gvx_meta keys.
// Arguments spell bytes as \xHH; names print quoted.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// volumeKinds are the volumes that the scripts model: the capabilities and
// the volumeHost flags fold, verified, and win, with the host clutter rules.
var volumeKinds = map[string]struct {
	caps                WorkspaceCaps
	fold, verified, win bool
	hostOS              string
}{
	"apfs":   {WorkspaceCaps{UnicodeNormalized: true}, true, false, false, "darwin"},
	"apfscs": {WorkspaceCaps{CaseSensitive: true, UnicodeNormalized: true}, false, false, false, "darwin"},
	"ntfs":   {WorkspaceCaps{RestrictsWinNames: true}, true, true, true, "windows"},
	"ntfscs": {WorkspaceCaps{CaseSensitive: true, RestrictsWinNames: true}, false, false, true, "windows"},
	"plain":  {WorkspaceCaps{CaseSensitive: true}, false, false, false, "linux"},
}

var volumeTree = []string{"a.txt", "Readme.MD", "sub/", "sub/x", "sub/Deep/", "sub/Deep/y"}

type volState struct {
	base string
	w    *Workspace
	fds  map[string]*hostHandle
}

// volFlags decodes the access mode of a handle command.
func volFlags(s string) int {
	switch s {
	case "r":
		return os.O_RDONLY
	case "w":
		return os.O_WRONLY
	}
	return os.O_RDWR
}

// volArg decodes the \xHH escapes of a script argument.
func volArg(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			v, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err != nil {
				panic(s)
			}
			b = append(b, byte(v))
			i += 3
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

func (s *volState) host(rel string) string {
	return filepath.Join(s.base, "ws", rel)
}

func (s *volState) open(f []string) string {
	k, ok := volumeKinds[f[1]]
	if !ok {
		panic(f[1])
	}
	caps := k.caps
	opts := workspaceOptions{
		noOrphanGC: true,
		caps:       &caps,
		hostOS:     k.hostOS,
		wrapHost:   func(b hostBackend) hostBackend { return newVolumeHost(b, k.fold, k.verified, k.win) },
	}
	for _, o := range f[2:] {
		switch o {
		case "ids":
			opts.caps.StableIDs = true
		case "pathkeys":
			opts.pathKeys = true
		case "lock":
			opts.caps.LocksOpenDirMove = true
		}
	}
	if s.w != nil {
		s.w.Close()
	}
	w, err := openWorkspace(filepath.Join(s.base, "ws"), false, opts)
	if err != nil {
		return "error " + err.Error()
	}
	s.w = w
	return "ok"
}

func (s *volState) run(line string) string {
	f := strings.Fields(line)
	for i := 1; i < len(f); i++ {
		f[i] = volArg(f[i])
	}
	w := s.w
	switch f[0] {
	case "open":
		base, err := os.MkdirTemp("", "hostfs-volume-")
		if err != nil {
			panic(err)
		}
		s.base = base
		for _, e := range append([]string{""}, volumeTree...) {
			p := s.host(e)
			if e == "" || strings.HasSuffix(e, "/") {
				if err := os.Mkdir(p, 0o755); err != nil {
					panic(err)
				}
				continue
			}
			if err := os.WriteFile(p, []byte(e), 0o644); err != nil {
				panic(err)
			}
		}
		return s.open(f)
	case "reopen":
		return s.open(f)
	case "close":
		err := s.w.Close()
		s.w = nil
		os.RemoveAll(s.base)
		return errText(err)
	case "create":
		fl, _, err := w.createFile(f[1], 0o644, 0, 0)
		if err == nil {
			fl.Close()
		}
		return errText(err)
	case "mkdir":
		return errText(w.Mkdir(f[1], 0o750))
	case "mknod":
		return errText(w.mknod(f[1], 0o10644, 0, 0, 0))
	case "chmod":
		m, _ := strconv.ParseUint(f[2], 8, 32)
		return errText(w.Chmod(f[1], uint32(m)))
	case "symlink":
		return errText(w.Symlink(f[1], f[2]))
	case "readlink":
		t, err := w.Readlink(f[1])
		if err != nil {
			return errText(err)
		}
		return strconv.Quote(t)
	case "link":
		return errText(w.link(f[1], f[2]))
	case "unlink":
		return errText(w.Unlink(f[1]))
	case "rmdir":
		return errText(w.Rmdir(f[1]))
	case "rename":
		return errText(w.Rename(f[1], f[2]))
	case "stat":
		a, size, err := w.Stat(f[1])
		if err != nil {
			return errText(err)
		}
		return fmt.Sprintf("mode=%o size=%d", a.Mode, size)
	case "ls":
		ls, err := w.listDir(f[1])
		if err != nil {
			return errText(err)
		}
		var out []string
		for _, l := range ls {
			out = append(out, fmt.Sprintf("%q:%d:%t", l.name, l.kind, l.virtual))
		}
		return "[" + strings.Join(out, " ") + "]"
	case "hostls":
		entries, err := os.ReadDir(s.host(f[1]))
		if err != nil {
			return "error"
		}
		var out []string
		for _, e := range entries {
			if e.Name() == MetaFileName || e.Name() == MetaLockFileName {
				continue
			}
			out = append(out, strconv.Quote(e.Name()))
		}
		sort.Strings(out)
		return "[" + strings.Join(out, " ") + "]"
	case "hostcreate":
		return errText(os.WriteFile(s.host(f[1]), []byte(f[1]), 0o644))
	case "hostwrite":
		return errText(os.WriteFile(s.host(f[1]), []byte(f[2]), 0o644))
	case "hostmkdir":
		return errText(os.Mkdir(s.host(f[1]), 0o755))
	case "hostrm":
		return errText(os.Remove(s.host(f[1])))
	case "hostmv":
		return errText(os.Rename(s.host(f[1]), s.host(f[2])))
	case "paths":
		p := w.meta.paths()
		for i := range p {
			p[i] = strconv.Quote(p[i])
		}
		sort.Strings(p)
		return "[" + strings.Join(p, " ") + "]"
	case "count":
		return strconv.Itoa(w.meta.size())
	case "alts":
		w.nameMu.Lock()
		var out []string
		for k, v := range w.altNames {
			out = append(out, fmt.Sprintf("%q/%q=%q", k.dir, k.name, v))
		}
		w.nameMu.Unlock()
		sort.Strings(out)
		return "[" + strings.Join(out, " ") + "]"
	case "orphanpass":
		w.orphanPass()
		return "ok"
	case "fopen":
		h, err := w.openHandle(f[2], volFlags(f[3]))
		if err != nil {
			return errText(err)
		}
		if s.fds == nil {
			s.fds = map[string]*hostHandle{}
		}
		s.fds[f[1]] = h
		return "ok"
	case "fcreate":
		h, _, err := w.createHandle(f[2], 0o644, 0, 0)
		if err != nil {
			return errText(err)
		}
		if s.fds == nil {
			s.fds = map[string]*hostHandle{}
		}
		s.fds[f[1]] = h
		return "ok"
	case "fwrite":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		off, _ := strconv.ParseInt(f[2], 10, 64)
		n, err := s.fds[f[1]].writeAt([]byte(f[3]), off)
		return fmt.Sprintf("n=%d %s", n, errText(err))
	case "fread":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		off, _ := strconv.ParseInt(f[2], 10, 64)
		ln, _ := strconv.Atoi(f[3])
		b := make([]byte, ln)
		n, err := s.fds[f[1]].readAt(b, off)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return fmt.Sprintf("%q %s", b[:n], errText(err))
	case "fsize":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		info, err := s.fds[f[1]].fstat(w.host)
		if err != nil {
			return errText(err)
		}
		return strconv.FormatInt(info.size, 10)
	case "fsync":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		return errText(s.fds[f[1]].sync())
	case "fclose":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		h := s.fds[f[1]]
		delete(s.fds, f[1])
		return errText(h.decRef())
	case "freg":
		if s.fds[f[1]] == nil {
			return "nofd"
		}
		h := s.fds[f[1]]
		if w.handles == nil {
			return "none"
		}
		w.handles.mu.Lock()
		_, ok := w.handles.handles[h]
		w.handles.mu.Unlock()
		return fmt.Sprintf("%q %t", w.handles.pathOf(h), ok)
	case "nreg":
		if w.handles == nil {
			return "none"
		}
		w.handles.mu.Lock()
		n := len(w.handles.handles)
		w.handles.mu.Unlock()
		return strconv.Itoa(n)
	case "flush":
		if err := w.flushMeta(); err != nil {
			return "error"
		}
		return "ok"
	}
	panic("unknown command " + f[0])
}

// volumeScripts drive each volume kind. Names with bytes above 0x7f appear as
// \xHH escapes: \xc3\xa9 is U+00E9 (NFC), e\xcc\x81 is its NFD form.
var volumeScripts = []string{
	// APFS: case folds, Unicode normalizes, the backend resolves silently.
	`open apfs
stat a.txt
stat A.TXT
stat readme.md
stat Readme.MD
create A.txt
create b.txt
create B.txt
stat B.txt
ls .
hostls .
mkdir Sub
mkdir dir
stat Dir
stat sub/x
stat SUB/x
rename b.txt B.txt
ls .
hostls .
alts
rename a.txt A.TXT
hostls .
stat a.txt
stat A.TXT
create caf\xc3\xa9
stat cafe\xcc\x81
stat caf\xc3\xa9
hostcreate na\xcc\x88ive
ls .
stat na\xc3\xafve
stat na\xcc\x88ive
chmod na\xcc\x88ive 600
paths
ls .
hostcreate .DS_Store
hostcreate ._x
hostwrite ._y \x00\x05\x16\x07
ls .
create .DS_Store
ls .
hostls .
unlink b.txt
unlink B.txt
ls .
symlink a.txt ln
readlink LN
readlink ln
link A.TXT a2
ls .
rmdir dir
rmdir sub
hostls .
alts
close`,
	// APFS with identity keys and a reopen.
	`open apfs ids
chmod Readme.MD 640
chmod sub/Deep/y 600
hostmv Readme.MD README.md
stat Readme.MD
stat README.md
rename sub SUB2
stat SUB2/Deep/y
stat sub2/deep/y
ls sub2
flush
reopen apfs ids
stat SUB2/Deep/y
ls .
orphanpass
count
close`,
	// NTFS: case folds, the backend verifies the case, Windows names escape.
	`open ntfs
stat a.txt
stat A.TXT
create CON
create a:b
create trail.
create tab\x09x
create q?
ls .
hostls .
stat CON
stat con
stat a:b
mkdir aux
mkdir AUX
create aux/x
ls aux
hostls .
create A.TXT
rename a.txt A.TXT
hostls .
stat a.txt
stat A.TXT
rename CON con
ls .
hostls .
alts
hostcreate ~gvx~bogus
hostcreate ~gvx~a%3Ab
hostcreate Thumbs.db
ls .
paths
unlink a:b
unlink q?
rename trail. lpt1
ls .
hostls .
alts
rmdir aux
create aux/y
close`,
	// NTFS directories with the case-sensitive flag.
	`open ntfscs
create A.txt
create b<c
stat a.txt
stat A.txt
ls .
hostls .
symlink b<c ln
readlink ln
mknod NUL.x
stat NUL.x
ls .
hostls .
close`,
	// A case-sensitive APFS volume normalizes Unicode only.
	`open apfscs
create caf\xc3\xa9
create Caf\xc3\xa9
stat cafe\xcc\x81
hostcreate x\xcc\x81
ls .
stat x\xcc\x81
stat \xe1\xba\x8b
rename caf\xc3\xa9 cafe\xcc\x81
hostls .
ls .
alts
close`,
	// The Linux codec is inactive.
	`open plain
create CON
create a:b
stat A.TXT
hostcreate ~gvx~x
ls .
hostls .
close`,
	// The open-handle registry of a host that locks an open directory
	// against a move: a directory rename closes and reopens the handles
	// below it; file renames, unlinks, and replaced targets move or detach
	// them; a handle whose file vanished stays broken.
	`open plain lock
nreg
fopen h1 sub/x rw
fopen h2 sub/Deep/y r
fcreate h3 sub/Deep/new
fopen h4 a.txt w
nreg
freg h1
freg h3
fwrite h1 0 hello
rename sub moved
freg h1
freg h2
freg h3
fread h1 0 16
fread h2 0 16
fwrite h3 0 data
fsize h3
rename moved/Deep moved/Deep2
freg h2
freg h3
rename a.txt b.txt
freg h4
fwrite h4 0 zz
fread h4 0 4
create c.txt
fopen h5 c.txt r
rename b.txt c.txt
freg h4
freg h5
fread h5 0 4
fopen h6 moved/x r
unlink moved/x
freg h6
freg h1
fread h6 0 16
hostrm moved/Deep2/new
rename moved/Deep2 moved/Deep3
freg h3
fread h3 0 4
fwrite h3 0 x
fsize h3
fsync h3
fread h2 0 16
mkdir other
fcreate h7 other/in
mkdir dst
rename other dst
freg h7
fwrite h7 0 ok
fsync h7
fsync h2
nreg
fclose h1
fclose h2
fclose h3
fclose h4
fclose h5
fclose h6
fclose h7
nreg
stat dst/in
ls moved
close`,
	// An NTFS model with the registry: host names differ from guest names.
	`open ntfs lock
mkdir A
create A/f:x
fopen h1 A/f:x rw
fwrite h1 0 abc
freg h1
rename A B
freg h1
fread h1 0 8
hostls B
fclose h1
nreg
close`,
}

func emitVolume(w *bufio.Writer) {
	for _, script := range volumeScripts {
		s := &volState{}
		for _, line := range strings.Split(script, "\n") {
			fmt.Fprintf(w, "%s => %s\n", line, s.run(line))
		}
	}
}
