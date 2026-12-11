//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/hostfs.go
// copies it next to the sources of pkg/sentry/fsimpl/hostfs (renamed to
// package main) and runs it on the host, so the workspace uses the host's
// own backend: hostRoot on Linux and macOS, the handle backend on Windows,
// with the capabilities that the host probes. The script is the command
// language of oracle/hostfsshadow/emit_volume.go over a fixed tree; the
// output depends on the host volume, and tests/Gvx.Tests/HostfsNativeTests.cs
// replays it on the same machine. Arguments spell bytes as \xHH.

package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	gerrors "z.gfire.dev/gvx/pkg/errors"
)

var nativeTree = []string{"a.txt", "Readme.MD", "sub/", "sub/x", "sub/Deep/", "sub/Deep/y"}

type nativeState struct {
	base string
	w    *Workspace
}

func nativeArg(s string) string {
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

func nativeErr(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := TranslateError(err).(*gerrors.Error); ok {
		return fmt.Sprintf("e%d", e.Errno())
	}
	return "eio"
}

func (s *nativeState) host(rel string) string {
	return filepath.Join(s.base, "ws", filepath.FromSlash(rel))
}

func (s *nativeState) open() string {
	if s.w != nil {
		s.w.Close()
	}
	w, err := openWorkspace(filepath.Join(s.base, "ws"), false, workspaceOptions{noOrphanGC: true})
	if err != nil {
		return "error " + err.Error()
	}
	s.w = w
	return "ok"
}

func (s *nativeState) run(line string) string {
	f := strings.Fields(line)
	for i := 1; i < len(f); i++ {
		f[i] = nativeArg(f[i])
	}
	w := s.w
	switch f[0] {
	case "open":
		base, err := os.MkdirTemp("", "hostfs-native-")
		if err != nil {
			panic(err)
		}
		s.base = base
		for _, e := range append([]string{""}, nativeTree...) {
			p := s.host(strings.TrimSuffix(e, "/"))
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
		return s.open()
	case "reopen":
		return s.open()
	case "close":
		err := s.w.Close()
		s.w = nil
		os.RemoveAll(s.base)
		return nativeErr(err)
	case "caps":
		c := w.Caps()
		return fmt.Sprintf("cs=%t norm=%t win=%t lockdir=%t xattr=%t swap=%t falloc=%t ids=%t byid=%t",
			c.CaseSensitive, c.UnicodeNormalized, c.RestrictsWinNames, c.LocksOpenDirMove, c.NativeXattr,
			c.NativeRenameSwap, c.NativeFallocate, c.StableIDs, c.ExistsByID)
	case "create":
		fl, _, err := w.createFile(f[1], 0o644, 0, 0)
		if err == nil {
			fl.Close()
		}
		return nativeErr(err)
	case "write":
		fl, err := w.OpenFile(f[1], os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return nativeErr(err)
		}
		_, err = fl.Write([]byte(f[2]))
		cerr := fl.Close()
		if err == nil {
			err = cerr
		}
		return nativeErr(err)
	case "read":
		b, err := w.ReadFile(f[1])
		if err != nil {
			return nativeErr(err)
		}
		return strconv.Quote(string(b))
	case "truncate":
		n, _ := strconv.ParseInt(f[2], 10, 64)
		return nativeErr(w.Truncate(f[1], n))
	case "mkdir":
		return nativeErr(w.Mkdir(f[1], 0o750))
	case "chmod":
		m, _ := strconv.ParseUint(f[2], 8, 32)
		return nativeErr(w.Chmod(f[1], uint32(m)))
	case "symlink":
		return nativeErr(w.Symlink(f[1], f[2]))
	case "readlink":
		t, err := w.Readlink(f[1])
		if err != nil {
			return nativeErr(err)
		}
		return strconv.Quote(t)
	case "link":
		return nativeErr(w.link(f[1], f[2]))
	case "unlink":
		return nativeErr(w.Unlink(f[1]))
	case "rmdir":
		return nativeErr(w.Rmdir(f[1]))
	case "rename":
		return nativeErr(w.Rename(f[1], f[2]))
	case "stat":
		a, size, err := w.Stat(f[1])
		if err != nil {
			return nativeErr(err)
		}
		return fmt.Sprintf("mode=%o size=%d", a.Mode, size)
	case "ls":
		ls, err := w.listDir(f[1])
		if err != nil {
			return nativeErr(err)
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
		return nativeErr(os.WriteFile(s.host(f[1]), []byte(f[1]), 0o644))
	case "hostwrite":
		return nativeErr(os.WriteFile(s.host(f[1]), []byte(f[2]), 0o644))
	case "hostmkdir":
		return nativeErr(os.Mkdir(s.host(f[1]), 0o755))
	case "hostrm":
		return nativeErr(os.Remove(s.host(f[1])))
	case "hostmv":
		return nativeErr(os.Rename(s.host(f[1]), s.host(f[2])))
	case "paths":
		p := w.meta.paths()
		for i := range p {
			p[i] = strconv.Quote(p[i])
		}
		sort.Strings(p)
		return "[" + strings.Join(p, " ") + "]"
	case "flush":
		if err := w.flushMeta(); err != nil {
			return "error"
		}
		return "ok"
	}
	panic("unknown command " + f[0])
}

// nativeScripts run on every host. The output records what the host volume
// does: whether it folds case or normalizes Unicode, and which names it keeps.
var nativeScripts = []string{
	`open
caps
stat a.txt
stat A.TXT
stat readme.md
create b.txt
stat B.txt
create B.txt
mkdir dir
stat Dir
ls .
hostls .
write b.txt hello
read b.txt
read B.txt
truncate b.txt 2
read b.txt
stat b.txt
rename b.txt c.txt
rename c.txt C.txt
ls .
hostls .
symlink a.txt ln
readlink ln
stat ln
link a.txt a2
stat a2
chmod a.txt 600
stat a.txt
create caf\xc3\xa9
stat cafe\xcc\x81
stat caf\xc3\xa9
hostcreate .DS_Store
hostwrite ._x \x00\x05\x16\x07
ls .
rename sub sub2
stat sub2/Deep/y
ls sub2
unlink C.txt
unlink c.txt
rmdir dir
rmdir sub2
hostls .
paths
flush
reopen
stat a.txt
stat sub2/x
ls .
close`,
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	for _, script := range nativeScripts {
		s := &nativeState{}
		for _, line := range strings.Split(script, "\n") {
			fmt.Fprintf(w, "%s => %s\n", line, s.run(line))
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
