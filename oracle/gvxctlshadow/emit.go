//go:build ignore

package main

// Emitter for the pkg/gvx/control shadow build (oracle/golden_gvxctl.go).
// It runs the unexported runtimeSocketDirFor for every host OS over a
// matrix of environments, and supportsControlFDs.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	envs := []map[string]string{
		{},
		{"XDG_RUNTIME_DIR": "/run/user/1000"},
		{"XDG_RUNTIME_DIR": "  /run/user/7  "},
		{"XDG_RUNTIME_DIR": "/" + string(make([]byte, 0)) + "very/long/runtime/directory/path/that/does/not/fit/in/sun/path/x"},
		{"TMPDIR": "/data/user/0/app/cache"},
		{"TMPDIR": "/tmp"},
		{"TMPDIR": "/tmp/"},
		{"TMPDIR": "relative/tmp"},
		{"TMPDIR": "/data/user/0/com.example.with.a.very.long.package.name.indeed/cache/x"},
		{"XDG_RUNTIME_DIR": "/run/user/5", "TMPDIR": "/data/t"},
	}
	caches := []struct {
		dir string
		err bool
	}{{"", true}, {"", false}, {"/home/u/.cache", false}, {"  /data/cache  ", false}, {"relative", false}}
	temps := []string{"/tmp", "/data/local/tmp", "relative", "/tmp/", "  /var/tmp  "}
	for _, goos := range []string{"linux", "android", "darwin", "windows", "freebsd"} {
		for ei, env := range envs {
			for ci, c := range caches {
				for ti, t := range temps {
					getenv := func(k string) string { return env[k] }
					ucd := func() (string, error) {
						if c.err {
							return "", errors.New("no cache")
						}
						return c.dir, nil
					}
					td := func() string { return t }
					dir, err := runtimeSocketDirFor(goos, getenv, ucd, td, func() int { return 501 })
					fmt.Fprintf(w, "dir %s %d %d %d %q %v\n", goos, ei, ci, ti, dir, err)
				}
			}
		}
	}
	for _, goos := range []string{"linux", "android", "darwin", "windows", "freebsd"} {
		fmt.Fprintf(w, "fds %s %v\n", goos, supportsControlFDs(goos))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
