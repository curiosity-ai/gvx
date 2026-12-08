//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschost.go
// copies it next to the sources of .references/runsc/cmd/sandboxsetup in a
// nested module (see runschostShadow), so it reaches unexported helpers.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/flag"
	"z.gfire.dev/gvx/runsc/specutils"
)

type ssLine struct {
	Op    string     `json:"op"`
	Args  []string   `json:"args,omitempty"`
	Setup [][]string `json:"setup,omitempty"`
	Out   string     `json:"out"`
	Err   string     `json:"err,omitempty"`
}

func ssErr(err error, tmp string) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), tmp, "$T")
}

func ssJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// ssFixture creates {"d", path}, {"f", path, content}, and {"l", path, target}.
func ssFixture(root string, fx [][]string) {
	for _, e := range fx {
		p := filepath.Join(root, e[1])
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			panic(err)
		}
		var err error
		switch e[0] {
		case "d":
			err = os.MkdirAll(p, 0o755)
		case "f":
			err = os.WriteFile(p, []byte(e[2]), 0o644)
		case "l":
			err = os.Symlink(e[2], p)
		}
		if err != nil {
			panic(err)
		}
	}
}

var ssTree = [][]string{
	{"d", "root/a/b"},
	{"f", "root/a/file", "x"},
	{"l", "root/abs", "/a"},
	{"l", "root/rel", "a/b"},
	{"l", "root/up", "../../.."},
	{"l", "root/a/dot", "."},
	{"l", "root/loop1", "loop2"},
	{"l", "root/loop2", "loop1"},
	{"l", "root/tofile", "/a/file"},
	{"l", "root/a/b/back", "../file"},
	{"l", "root/dangling", "/missing/x"},
	{"d", "root/mnt/data/sub"},
	{"l", "root/mnt/link", "/mnt/data"},
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(v ssLine) {
		w.WriteString(ssJSON(v))
		w.WriteByte('\n')
	}
	tmp, err := os.MkdirTemp("", "gvx-sandboxsetup-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	tmp, _ = filepath.EvalSymlinks(tmp)
	ssFixture(tmp, ssTree)
	root := filepath.Join(tmp, "root")

	// Mount flag helpers.
	msFlags := []uint32{0, unix.MS_RDONLY, unix.MS_NOSUID | unix.MS_NODEV, unix.MS_NOEXEC | unix.MS_NOATIME, unix.MS_RELATIME, unix.MS_STRICTATIME | unix.MS_NODIRATIME, unix.MS_RDONLY | unix.MS_NOATIME | unix.MS_RELATIME, unix.MS_BIND | unix.MS_REC}
	stFlags := []int64{0, unix.ST_RDONLY, unix.ST_NOEXEC | unix.ST_NODEV, unix.ST_NOATIME, unix.ST_RELATIME, unix.ST_NODIRATIME | unix.ST_RDONLY, unix.ST_NOATIME | unix.ST_RELATIME, unix.ST_NOSUID}
	for _, fl := range msFlags {
		for _, st := range stFlags {
			line(ssLine{Op: "lockedMountFlags", Args: []string{fmt.Sprint(fl), fmt.Sprint(st)}, Out: fmt.Sprint(lockedMountFlags(fl, st))})
		}
		s, c := msFlagsToMountAttr(fl)
		line(ssLine{Op: "msFlagsToMountAttr", Args: []string{fmt.Sprint(fl)}, Out: fmt.Sprintf("%d %d", s, c)})
	}

	// Capabilities.
	var names []string
	for n, c := range CapFromName {
		names = append(names, fmt.Sprintf("%s=%d", n, c))
	}
	sort.Strings(names)
	line(ssLine{Op: "CapFromName", Out: strings.Join(names, " ")})
	for _, in := range [][]string{nil, {"CAP_CHOWN", "CAP_SYS_ADMIN", "CAP_CHECKPOINT_RESTORE"}, {"CAP_KILL", "CAP_BOGUS"}, {"cap_chown"}} {
		caps, err := CapsFromNames(in)
		line(ssLine{Op: "CapsFromNames", Args: in, Out: fmt.Sprint(caps), Err: ssErr(err, tmp)})
	}
	setter, err := capability.NewPid2(0)
	if err != nil {
		panic(err)
	}
	setter.Set(capability.PERMITTED, capability.CAP_CHOWN, capability.CAP_NET_ADMIN, capability.CAP_BPF)
	for _, in := range [][]string{{"CAP_CHOWN", "CAP_SYS_ADMIN", "CAP_BPF", "CAP_NET_ADMIN"}, {"CAP_X"}, nil} {
		caps, err := TrimCaps(in, setter)
		line(ssLine{Op: "TrimCaps", Args: in, Out: fmt.Sprint(caps), Err: ssErr(err, tmp)})
	}
	lc := &specs.LinuxCapabilities{Bounding: []string{"b"}, Effective: []string{"e"}, Permitted: []string{"p"}, Inheritable: []string{"i"}, Ambient: []string{"a"}}
	var got []string
	for _, t := range AllCapTypes {
		got = append(got, strings.Join(GetCaps(t, lc), ","))
	}
	line(ssLine{Op: "GetCaps", Out: strings.Join(got, " ")})

	// Flag values.
	for _, in := range [][]string{{"1,2,-1"}, {"3", "4,5"}, {"-2"}, {"x"}, {""}, {"1,,2"}} {
		var v IntFlags
		var errs []string
		for _, s := range in {
			if err := v.Set(s); err != nil {
				errs = append(errs, err.Error())
			}
		}
		line(ssLine{Op: "IntFlags", Args: in, Out: v.String() + " " + fmt.Sprint(v.GetArray()), Err: strings.Join(errs, "; ")})
	}
	for _, in := range [][]string{{"1:2,3:4"}, {"5"}, {"5,6:7"}, {"7", "8:9"}, {"-1:2"}, {"1:-2"}, {"a:1"}, {"1:b"}, {"x"}, {"1:2:3"}, {""}} {
		var v FDMappings
		var errs []string
		for _, s := range in {
			if err := v.Set(s); err != nil {
				errs = append(errs, err.Error())
			}
		}
		line(ssLine{Op: "FDMappings", Args: in, Out: v.String() + " " + fmt.Sprintf("%+v", v.GetArray()), Err: strings.Join(errs, "; ")})
	}

	// Symlink resolution inside a root.
	for _, rel := range []string{"", "/", "a", "/a/b", "abs", "abs/b", "rel", "rel/c/d", "up", "up/a", "a/dot/dot/b", "loop1", "tofile", "a/b/back", "dangling", "dangling/y", "../../etc", "a/../../a", "mnt/link", "mnt/link/../x"} {
		p, fi, err := resolveSymlinks(root, rel)
		desc := "nil"
		if fi != nil {
			desc = fmt.Sprintf("dir=%v", fi.IsDir())
		}
		line(ssLine{Op: "resolveSymlinks", Args: []string{rel}, Out: strings.ReplaceAll(p, tmp, "$T") + " " + desc, Err: ssErr(err, tmp)})
	}

	// Mount resolution.
	confs := specutils.GoferMountConfFlags{}
	if err := confs.Set("lisafs:none,lisafs:self,erofs:none,none:memory,lisafs:anon"); err != nil {
		panic(err)
	}
	mounts := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/mnt/link/sub", Type: "bind", Source: "/src1", Options: []string{"rbind", "ro"}},
		{Destination: "/img", Type: "erofs", Source: "/img.erofs"},
		{Destination: "/tmpd", Type: "none", Source: "/src2", Options: []string{"bind"}},
		{Destination: "rel/back", Type: "bind", Source: "/src3", Options: []string{"overlayfs_stale_read"}},
	}
	resolved, err := ResolveMounts(&config.Config{}, mounts, root, confs)
	line(ssLine{Op: "ResolveMounts", Out: ssJSON(resolved), Err: ssErr(err, tmp)})
	mfile := filepath.Join(tmp, "mounts.json")
	mf, err := os.Create(mfile)
	if err != nil {
		panic(err)
	}
	fd, err := unix.Dup(int(mf.Fd()))
	if err != nil {
		panic(err)
	}
	mf.Close()
	werr := WriteMounts(fd, resolved)
	b, _ := os.ReadFile(mfile)
	line(ssLine{Op: "WriteMounts", Out: string(b), Err: ssErr(werr, tmp)})
	_, err = ResolveMounts(&config.Config{}, []specs.Mount{{Destination: "loop1/x", Type: "bind", Source: "/s"}}, root, confs)
	line(ssLine{Op: "ResolveMounts.loop", Err: ssErr(err, tmp)})
	opts, err := AdjustMountOptions(&config.Config{}, filepath.Join(tmp, "missing"), []string{"a"})
	line(ssLine{Op: "AdjustMountOptions.missing", Out: fmt.Sprint(opts), Err: ssErr(err, tmp)})
	opts, err = AdjustMountOptions(&config.Config{}, root, nil)
	line(ssLine{Op: "AdjustMountOptions.nil", Out: ssJSON(opts), Err: ssErr(err, tmp)})

	// Device exposure.
	for _, p := range []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia0", "/dev/nvidia12", "/dev/nvidia", "/dev/nvidia0x", "/dev/nvidia-modeset", "/dev/vfio/0", "/dev/vfio", "/dev/accel0", "/dev/accel99999", "/dev/infiniband/uverbs0", "/dev/infiniband/rdma_cm", "/dev/null"} {
		var bits []string
		for _, c := range [][3]bool{{true, false, false}, {false, true, false}, {false, false, true}, {true, true, true}} {
			bits = append(bits, fmt.Sprint(ShouldExposeDevice(p, c[0], c[1], c[2])))
		}
		line(ssLine{Op: "ShouldExposeDevice", Args: []string{p}, Out: strings.Join(bits, " ")})
	}

	// Argument forwarding.
	os.Args = []string{"runsc", "--root=/r", "gofer", "--extra", "x"}
	for _, ov := range []map[string]string{nil, {"b": "over"}, {"c": "new"}, {"a": "1"}} {
		fs := flag.NewFlagSet("gofer", flag.ContinueOnError)
		fs.String("b", "", "")
		fs.String("a", "", "")
		fs.Bool("z", false, "")
		if err := fs.Parse([]string{"--z", "--b=val", "--a", "q", "pos1", "pos2"}); err != nil {
			panic(err)
		}
		var keys []string
		for k, v := range ov {
			keys = append(keys, k+"="+v)
		}
		line(ssLine{Op: "PrepareArgs", Args: keys, Out: ssJSON(PrepareArgs("gofer", fs, ov))})
	}
	os.Args = []string{"runsc", "--root=/r"}
	line(ssLine{Op: "PrepareArgs.nosub", Out: ssJSON(PrepareArgs("gofer", flag.NewFlagSet("gofer", flag.ContinueOnError), map[string]string{}))})

	// Files.
	src := filepath.Join(tmp, "copy-src")
	if err := os.WriteFile(src, []byte("payload\n"), 0o600); err != nil {
		panic(err)
	}
	err = CopyFile(filepath.Join(tmp, "copy-dst"), src)
	b, _ = os.ReadFile(filepath.Join(tmp, "copy-dst"))
	line(ssLine{Op: "CopyFile", Out: string(b), Err: ssErr(err, tmp)})
	err = CopyFile(filepath.Join(tmp, "copy-dst2"), filepath.Join(tmp, "nope"))
	line(ssLine{Op: "CopyFile.missing", Err: ssErr(err, tmp)})
	err = CopyFile(filepath.Join(tmp, "nodir/dst"), src)
	line(ssLine{Op: "CopyFile.nodir", Err: ssErr(err, tmp)})
	for _, data := range []string{"", "x"} {
		r, wp, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		if data != "" {
			wp.WriteString(data)
		}
		wp.Close()
		rfd, err := unix.Dup(int(r.Fd()))
		if err != nil {
			panic(err)
		}
		r.Close()
		err = WaitForFD(rfd, "sync FD")
		line(ssLine{Op: "WaitForFD", Args: []string{data}, Err: ssErr(err, tmp)})
	}

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
