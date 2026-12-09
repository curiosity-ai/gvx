//go:build ignore

// This file is not part of the oracle build. oracle/golden_bwrap.go copies it
// next to the sources of .references/runsc/cmd/alias/bwrap in a nested module
// (see runschostShadow), so it reaches the unexported bubblewrap argument
// parser and the sandbox preparation of runsc's bwrap personality.
//
// The process runs in a fresh scratch directory ($TMP) with a fixed
// environment. Lines:
//
//	parse ARGS        then the parsed configuration as JSON, or err TEXT
//	prepare ARGS      then err TEXT or ok, and the directories made under $TMP
//	cap OPS           then the capability sets after the operations, sorted
//	euid N            the effective uid, which the specs depend on
//	spec ARGS         then " JSON" lines of the spec of the prepared
//	                  sandbox options (sandbox.DebugSpec), or err TEXT

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
	"z.gfire.dev/gvx/sandboxexec/sandbox"
)

var bwTmp string

func bwNorm(s string) string { return strings.ReplaceAll(s, bwTmp, "$TMP") }

func bwArgs(args []string) string {
	b, _ := json.Marshal(args)
	return bwNorm(string(b))
}

func bwExpand(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, "$TMP", bwTmp)
	}
	return out
}

// bwDirs lists the directories under $TMP/host with their modes and owners.
func bwDirs() string {
	var out []string
	filepath.WalkDir(filepath.Join(bwTmp, "host"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		out = append(out, fmt.Sprintf("%s:%o:%d:%d", bwNorm(p), st.Mode&07777, st.Uid, st.Gid))
		return nil
	})
	return strings.Join(out, " ")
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
	bwTmp, err = os.MkdirTemp("", "gvx-bwrap-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(bwTmp)
	for _, d := range []string{"host/usr", "host/data", "ro", "cwd/sub"} {
		if err := os.MkdirAll(filepath.Join(bwTmp, d), 0o755); err != nil {
			panic(err)
		}
	}
	os.WriteFile(filepath.Join(bwTmp, "host", "file"), nil, 0o644)
	if err := os.Chdir(filepath.Join(bwTmp, "cwd", "sub")); err != nil {
		panic(err)
	}
	os.Clearenv()
	for _, kv := range [][2]string{{"A", "1"}, {"B", "two=2"}, {"HOME", "/home/u"}, {"PATH", "/usr/bin:/bin"}} {
		os.Setenv(kv[0], kv[1])
	}

	parses := [][]string{
		{"/bin/true"},
		{"--", "-x", "y"},
		{},
		{""},
		{"-x"},
		{"--nope", "a"},
		{"--version", "--nope"},
		{"--bind", "$TMP/host", "/", "--ro-bind", "$TMP/ro", "/ro", "sh", "-c", "x"},
		{"--bind", "/", "/", "true"},
		{"--bind", "../..", "/mnt", "true"},
		{"--bind", "missing", "/m", "true"},
		{"--bind", "$TMP/host", "", "true"},
		{"--bind", "$TMP/host"},
		{"--ro-bind", "$TMP/ro"},
		{"--tmpfs"},
		{"--tmpfs", "/t//x/", "--perms", "0700", "--tmpfs", "/p", "--dir", "/d", "true"},
		{"--perms", "0700", "--bind", "$TMP/ro", "/x", "true"},
		{"--perms", "0700", "true"},
		{"--perms", "0700", "--perms", "0600", "--dir", "/d", "true"},
		{"--perms", "9", "--dir", "/d", "true"},
		{"--perms", "10000", "--dir", "/d", "true"},
		{"--perms"},
		{"--bind", "$TMP/host", "/h", "--perms", "0750", "--dir", "/h/new/deeper", "--dir", "/h/usr", "true"},
		{"--ro-bind", "$TMP/host", "/h", "--dir", "/h/new", "true"},
		{"--tmpfs", "/t", "--dir", "/t/x", "--dir", "/other", "true"},
		{"--dir", "/", "true"},
		{"--unshare-net", "--unshare-all", "--share-net", "true"},
		{"--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup", "--new-session", "--die-with-parent", "--as-pid-1", "true"},
		{"--chdir", "/w", "--chdir"},
		{"--setenv", "C", "3", "--unsetenv", "A", "--unsetenv", "Z", "env"},
		{"--setenv", "C"},
		{"--clearenv", "--setenv", "D", "4", "env"},
		{"--bind", "$TMP/cwd", "/c", "--clearenv", "env"},
		{"--chdir", "/w", "--clearenv", "env"},
		{"--unsetenv", "A", "--clearenv", "env"},
		{"--uid", "12", "--gid", "34", "true"},
		{"--uid", "-1", "true"},
		{"--uid", "4294967296", "true"},
		{"--gid", "x", "true"},
		{"--uid"},
		{"--userns", "3", "true"},
		{"--hostname", "h", "--hostname"},
		{"--proc", "/proc", "--proc", "/proc/", "--proc", "/p2", "--proc"},
		{"--dev", "/dev", "--dev", "/d2", "--dev"},
		{"--cap-add", "net_admin", "--cap-drop", "ALL", "--cap-add"},
		{"--cap-drop"},
		{"--argv0", "x", "--argv0", "y", "true"},
		{"--argv0", "", "true"},
		{"--argv0"},
		{"--argv0", "name", "/bin/sh"},
	}
	for _, a := range parses {
		fmt.Fprintf(w, "parse %s\n", bwArgs(a))
		cfg, err := parseBwrapArgs(bwExpand(a))
		if err != nil {
			fmt.Fprintf(w, "err %s\n", bwNorm(err.Error()))
			continue
		}
		fmt.Fprintf(w, "%s\n", strings.ReplaceAll(bwNorm(cfg.String()), "\n", "\n "))
	}

	conf := &config.Config{}
	conf.RootDir = filepath.Join(bwTmp, "root")
	prepares := [][]string{
		{"true"},
		{"--uid", "5", "true"},
		{"--gid", "5", "true"},
		{"--unshare-user", "--uid", "5", "--gid", "6", "true"},
		{"--cap-add", "bogus", "true"},
		{"--cap-drop", "cap_net_raw", "--cap-add", "ALL", "true"},
		{"--bind", "$TMP/host", "/h", "--perms", "0750", "--dir", "/h/new/deeper", "--perms", "0705", "--dir", "/h/x/y", "--perms", "0777", "--dir", "/h/data", "true"},
		{"--bind", "$TMP/host", "/h", "--dir", "/h/file/sub", "true"},
		{"--bind", "$TMP/host", "/h", "--dir", "/h/file", "true"},
		{"--ro-bind", "$TMP/host", "/h", "--dir", "/h/rodir", "true"},
		{"--ro-bind", "$TMP/host", "/h", "--dir", "/h/usr", "true"},
	}
	for _, a := range prepares {
		fmt.Fprintf(w, "prepare %s\n", bwArgs(a))
		cfg, err := parseBwrapArgs(bwExpand(a))
		if err == nil {
			cfg.runscConfig = conf
			_, err = cfg.prepareSandbox()
		}
		if err != nil {
			fmt.Fprintf(w, "err %s\n", bwNorm(err.Error()))
		} else {
			fmt.Fprintf(w, "ok\n")
		}
		fmt.Fprintf(w, "dirs %s\n", bwDirs())
	}

	for _, ops := range [][]string{
		{},
		{"drop", "CAP_NET_RAW"},
		{"drop", "ALL"},
		{"drop", "ALL", "add", "CAP_KILL", "add", "CAP_KILL"},
		{"drop", "CAP_KILL", "add", "ALL"},
		{"add", "CAP_CHOWN"},
	} {
		fmt.Fprintf(w, "cap %s\n", bwArgs(ops))
		caps := specutils.AllCapabilities()
		for i := 0; i+1 < len(ops); i += 2 {
			if ops[i] == "add" {
				addCapability(caps, ops[i+1])
			} else {
				dropCapability(caps, ops[i+1])
			}
		}
		for _, set := range [][]string{caps.Bounding, caps.Effective, caps.Inheritable, caps.Permitted, caps.Ambient} {
			s := append([]string(nil), set...)
			sort.Strings(s)
			fmt.Fprintf(w, " %d %s\n", len(s), strings.Join(s, ","))
		}
	}
	for _, n := range []string{"net_admin", " cap_kill ", "CAP_SYS_ADMIN", "all", "ALL", "bogus", "cap_", ""} {
		normCap, err := normalizeCap(n)
		if err != nil {
			fmt.Fprintf(w, "norm %q err %s\n", n, err)
		} else {
			fmt.Fprintf(w, "norm %q %s\n", n, normCap)
		}
	}

	fmt.Fprintf(w, "euid %d\n", os.Geteuid())
	for _, a := range [][]string{
		{"true"},
		{"--bind", "$TMP/host", "/", "--ro-bind", "$TMP/ro", "/ro", "--tmpfs", "/t", "--perms", "0700", "--tmpfs", "/p",
			"--proc", "/proc", "--dev", "/dev", "--chdir", "/ro", "--setenv", "X", "1", "--unsetenv", "A", "--hostname", "hh",
			"--unshare-net", "--cap-drop", "ALL", "--cap-add", "CAP_KILL", "sh"},
		{"--ro-bind", "/", "/", "--unshare-all", "--die-with-parent", "--new-session", "--as-pid-1", "true"},
		{"--unshare-user", "--uid", "5", "--gid", "6", "--bind", "$TMP/cwd", "/c", "true"},
		{"--unshare-user", "true"},
		{"--clearenv", "--argv0", "x", "/bin/sh"},
		{"--uid", "1", "true"},
	} {
		fmt.Fprintf(w, "spec %s\n", bwArgs(a))
		cfg, err := parseBwrapArgs(bwExpand(a))
		var opts []sandbox.Option
		if err == nil {
			cfg.runscConfig = conf
			opts, err = cfg.prepareSandbox()
		}
		var b []byte
		if err == nil {
			spec, serr := sandbox.DebugSpec(opts...)
			err = serr
			if err == nil {
				// specutils.AllCapabilities lists names in map order.
				if c := spec.Process.Capabilities; c != nil {
					for _, set := range [][]string{c.Bounding, c.Effective, c.Inheritable, c.Permitted, c.Ambient} {
						sort.Strings(set)
					}
				}
				b, err = json.MarshalIndent(spec, "", "  ")
			}
		}
		if err != nil {
			fmt.Fprintf(w, "err %s\n", bwNorm(err.Error()))
			continue
		}
		for _, l := range strings.Split(bwNorm(string(b)), "\n") {
			fmt.Fprintf(w, " %s\n", l)
		}
	}
}
