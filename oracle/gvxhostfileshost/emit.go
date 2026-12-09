//go:build ignore

package main

// Emitter of the hostgolden step gvxhostfiles (oracle/hostgolden/gvxhostfiles.go).
// It stands in for the portable pkg/gvx declarations that the host files use
// and drives them on this host. Every line is host-independent in form; the
// values come from the host.
//
//	tty pty=<bool>
//	tty isterm slave=<bool> pipe=<bool> nil=<bool>
//	tty size <rows> <cols> <ok>
//	tty path matches=<bool> empty=<bool>
//	tty <before|after|restored> <termios state>
//	tty raw active=<bool>
//	tty rawpipe active=<bool>
//	link err=<bool> resolves=<bool> entries=<a,b>
//	alloc empty=<n> mib=<n>
//	eph ... (stage_GOOS.go)

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

const (
	ephemeralStagingPrefix = "ephemeral-"
	ephemeralStagingSuffix = ".ext4.staging"
	ephemeralLockFileName  = ".lock"
	ext4VolumeSuffix       = ".ext4"
)

var forceEphemeralStagingFallback atomic.Bool

func randomEphemeralToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("gvx: generate ephemeral volume name: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

func isEphemeralStagingName(name string) bool {
	return len(name) > len(ephemeralStagingPrefix)+len(ephemeralStagingSuffix) &&
		name[:len(ephemeralStagingPrefix)] == ephemeralStagingPrefix &&
		name[len(name)-len(ephemeralStagingSuffix):] == ephemeralStagingSuffix
}

var tokenRE = regexp.MustCompile(`[0-9a-f]{32}`)

// entries lists dir sorted, with random tokens replaced by TOKEN.
func entries(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "error"
	}
	var names []string
	for _, e := range ents {
		names = append(names, tokenRE.ReplaceAllString(e.Name(), "TOKEN"))
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	tmp, err := os.MkdirTemp("", "gvxhostfiles_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)

	pr, pw, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	master, slave, name, err := openPTY()
	fmt.Fprintf(w, "tty pty=%t\n", err == nil)
	if err == nil {
		fmt.Fprintf(w, "tty isterm slave=%t pipe=%t nil=%t\n", isHostTerminal(slave), isHostTerminal(pr), isHostTerminal(nil))
		if err := setWinsize(slave, 33, 101); err != nil {
			panic(err)
		}
		rows, cols, ok := hostTerminalSize(pr, slave)
		fmt.Fprintf(w, "tty size %d %d %t\n", rows, cols, ok)
		p := hostTerminalPath(slave, pw)
		fmt.Fprintf(w, "tty path matches=%t empty=%t\n", p == name, p == "")
		fmt.Fprintf(w, "tty before %s\n", termState(slave))
		restore, active := enterHostRawMode(slave, slave)
		fmt.Fprintf(w, "tty raw active=%t\n", active)
		fmt.Fprintf(w, "tty after %s\n", termState(slave))
		restore()
		fmt.Fprintf(w, "tty restored %s\n", termState(slave))
		slave.Close()
		master.Close()
	} else {
		fmt.Fprintf(w, "tty isterm pipe=%t nil=%t\n", isHostTerminal(pr), isHostTerminal(nil))
		rows, cols, ok := hostTerminalSize(pr, pw)
		fmt.Fprintf(w, "tty size %d %d %t\n", rows, cols, ok)
	}
	_, active := enterHostRawMode(pr, pw)
	fmt.Fprintf(w, "tty rawpipe active=%t\n", active)
	pr.Close()
	pw.Close()

	base := filepath.Join(tmp, "link")
	root := filepath.Join(base, "volumes")
	legacy := filepath.Join(base, "legacy")
	if err := os.MkdirAll(root, 0o700); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(root, "marker"), []byte("gvx"), 0o600); err != nil {
		panic(err)
	}
	lerr := createLegacyVolumeLink(legacy, root)
	b, rerr := os.ReadFile(filepath.Join(legacy, "marker"))
	fmt.Fprintf(w, "link err=%t resolves=%t entries=%s\n", lerr != nil, rerr == nil && string(b) == "gvx", entries(base))

	alloc := func(n int) int64 {
		p := filepath.Join(tmp, fmt.Sprintf("alloc%d", n))
		af, err := os.Create(p)
		if err != nil {
			panic(err)
		}
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i*7 + 1)
		}
		if _, err := af.Write(data); err != nil {
			panic(err)
		}
		if err := af.Sync(); err != nil {
			panic(err)
		}
		af.Close()
		info, err := os.Stat(p)
		if err != nil {
			panic(err)
		}
		return fileAllocatedBytes(p, info)
	}
	fmt.Fprintf(w, "alloc empty=%d mib=%d\n", alloc(0), alloc(1<<20))

	stagingLines(w, tmp)

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
