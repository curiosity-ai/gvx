//go:build ignore

// This file is not part of the oracle build. oracle/golden_statefileout.go
// copies it next to the sources of .references/runsc/cmd/sentry/forwardcmd in
// a nested module (see runschostShadow), so it reaches writeOutputFile, the
// output path handling of "runsc statefile --output".
//
// Each case runs in a fresh directory ($D) that holds the input file "in".
// The golden lists the setup operations, so the C# test repeats them:
//
//	case NAME
//	file REL MODE TEXT    a regular file (mode in octal)
//	dir REL MODE          a directory
//	link TARGET REL       a symbolic link
//	chown REL UID         lchown to UID (gid 0)
//	write OUT ok|fail     writeOutputFile; fail writes "partial" and fails
//	err TEXT | ok         the result
//	ls REL TYPE MODE DATA the case directory afterwards, sorted
//	end
//
// Paths without a leading '/' are relative to $D. The process runs as root
// with umask 022.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

var sfoCases = []struct {
	name string
	ops  []string
}{
	{"new", []string{"write out ok"}},
	{"new-fail", []string{"write out fail"}},
	{"existing", []string{"file out 0640 old", "write out ok"}},
	{"existing-fail", []string{"file out 0640 old", "write out fail"}},
	{"readonly", []string{"file out 0444 old", "write out ok"}},
	{"same", []string{"write in ok"}},
	{"same-link", []string{"link in l", "write l ok"}},
	{"same-abs-link", []string{"link $D/in l", "write l ok"}},
	{"link-new", []string{"dir sub 0755", "link sub/target l", "write l ok"}},
	{"link-abs-existing", []string{"file t 0600 old", "link $D/t l", "write l ok"}},
	{"link-chain", []string{"link l2 l1", "link t l2", "write l1 ok"}},
	{"link-dotdot", []string{"dir sub 0755", "link ../t sub/l", "write sub/l ok"}},
	{"loop", []string{"link b a", "link a b", "write a ok"}},
	{"link-dir", []string{"dir d 0755", "link d l", "write l ok"}},
	{"link-missing-parent", []string{"link nope/t l", "write l ok"}},
	{"dir", []string{"dir d 0755", "write d ok"}},
	{"trailing", []string{"dir d 0755", "write d/ ok"}},
	{"trailing-missing", []string{"write nope/ ok"}},
	{"dot", []string{"write . ok"}},
	{"dotdot", []string{"dir sub 0755", "write sub/.. ok"}},
	{"missing-parent", []string{"write nope/out ok"}},
	{"parent-is-file", []string{"file f 0644 x", "write f/out ok"}},
	{"parent-via-link", []string{"dir sub 0755", "link sub s", "write s/out ok"}},
	{"devnull", []string{"write /dev/null ok"}},
	{"devnull-fail", []string{"write /dev/null fail"}},
	{"devnull-link", []string{"link /dev/null l", "write l ok"}},
	{"sticky-foreign", []string{"dir st 01777", "file st/f 0644 old", "chown st/f 1000", "write st/f ok"}},
	{"sticky-dirowner", []string{"dir st 01777", "chown st 1000", "file st/f 0644 old", "chown st/f 1000", "write st/f ok"}},
	{"sticky-own", []string{"dir st 01777", "file st/f 0644 old", "write st/f ok"}},
	{"sticky-link", []string{"dir st 01777", "link ../t st/l", "chown st/l 1000", "write st/l ok"}},
	{"sticky-new", []string{"dir st 01777", "write st/new ok"}},
}

func sfoAbs(d, p string) string {
	p = strings.ReplaceAll(p, "$D", d)
	if strings.HasPrefix(p, "/") {
		return p
	}
	return d + "/" + p
}

func sfoMode(s string) os.FileMode {
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		panic(err)
	}
	return os.FileMode(m)
}

func sfoChmod(p string, m os.FileMode) {
	// os.Chmod spells the sticky bit as os.ModeSticky.
	perm := m & 0o777
	if m&0o1000 != 0 {
		perm |= os.ModeSticky
	}
	if err := os.Chmod(p, perm); err != nil {
		panic(err)
	}
}

func sfoCase(w *bufio.Writer, root string, i int, name string, ops []string) {
	d := filepath.Join(root, strconv.Itoa(i))
	if err := os.Mkdir(d, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(d+"/in", []byte("input\n"), 0o644); err != nil {
		panic(err)
	}
	sfoChmod(d+"/in", 0o644)
	fmt.Fprintf(w, "case %s\n", name)
	for _, op := range ops {
		fmt.Fprintf(w, "%s\n", op)
		f := strings.SplitN(op, " ", 4)
		switch f[0] {
		case "file":
			p := sfoAbs(d, f[1])
			if err := os.WriteFile(p, []byte(f[3]), 0o600); err != nil {
				panic(err)
			}
			sfoChmod(p, sfoMode(f[2]))
		case "dir":
			p := sfoAbs(d, f[1])
			if err := os.Mkdir(p, 0o700); err != nil {
				panic(err)
			}
			sfoChmod(p, sfoMode(f[2]))
		case "link":
			if err := os.Symlink(strings.ReplaceAll(f[1], "$D", d), sfoAbs(d, f[2])); err != nil {
				panic(err)
			}
		case "chown":
			uid, _ := strconv.Atoi(f[2])
			if err := os.Lchown(sfoAbs(d, f[1]), uid, 0); err != nil {
				panic(err)
			}
		case "write":
			in, err := os.Open(d + "/in")
			if err != nil {
				panic(err)
			}
			var inStat unix.Stat_t
			if err := unix.Fstat(int(in.Fd()), &inStat); err != nil {
				panic(err)
			}
			fail := f[2] == "fail"
			err = writeOutputFile(sfoAbs(d, f[1]), &inStat, func(out *os.File) error {
				if fail {
					if _, err := out.WriteString("partial"); err != nil {
						return err
					}
					return errors.New("boom")
				}
				_, err := out.WriteString("new-data\n")
				return err
			})
			in.Close()
			if err != nil {
				fmt.Fprintf(w, "err %s\n", strings.ReplaceAll(err.Error(), d, "$D"))
			} else {
				fmt.Fprintf(w, "ok\n")
			}
		default:
			panic(op)
		}
	}
	var lines []string
	filepath.Walk(d, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			panic(err)
		}
		if p == d {
			return nil
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			panic(err)
		}
		rel := strings.TrimPrefix(p, d+"/")
		mode := st.Mode & 0o7777
		var typ, data string
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			b, _ := os.ReadFile(p)
			typ, data = "file", strconv.Quote(string(b))
		case unix.S_IFDIR:
			typ, data = "dir", "-"
		case unix.S_IFLNK:
			t, _ := os.Readlink(p)
			typ, data, mode = "link", strconv.Quote(strings.ReplaceAll(t, d, "$D")), 0o777
		}
		lines = append(lines, fmt.Sprintf("ls %s %s %04o %d %s", rel, typ, mode, st.Uid, data))
		return nil
	})
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintf(w, "%s\n", l)
	}
	fmt.Fprintf(w, "end\n")
}

func main() {
	// The C# test checks that its process umask is 022 too.
	syscall.Umask(0o022)
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	defer func() {
		w.Flush()
		f.Close()
	}()
	root, err := os.MkdirTemp("", "gvx-sfo-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o755); err != nil {
		panic(err)
	}
	for i, c := range sfoCases {
		sfoCase(w, root, i, c.name, c.ops)
	}
}
