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
//	helper <case> name=<q> pid=<bool> wait=<q> close=<q>
//	helper <case> err=<bool> invalid=<bool>

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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

// The declarations of extension.go and config.go that helper_proc_GOOS.go uses.
var (
	ErrLockdownActive = errors.New("gvx: host lockdown already active in this process")
	ErrInvalidConfig  = errors.New("gvx: invalid configuration")
)

type HelperSpec struct {
	Name       string
	Path       string
	Args       []string
	Env        []string
	Dir        string
	ExtraFiles []*os.File
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// helperLines spawns helpers that exit, that Close kills, and that cannot start.
func helperLines(w *bufio.Writer) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		path string
		args []string
	}{
		{"exit3", helperExitPath, helperExitArgs},
		{"sleep", helperSleepPath, helperSleepArgs},
	} {
		hp, err := spawnHelperProcess(ctx, HelperSpec{Name: c.name, Path: c.path, Args: c.args})
		if err != nil {
			fmt.Fprintf(w, "helper %s spawn %v\n", c.name, err)
			continue
		}
		var closeErr error
		if c.name == "exit3" {
			<-hp.Done()
		} else {
			closeErr = hp.Close()
		}
		fmt.Fprintf(w, "helper %s name=%q pid=%t wait=%q close=%q\n", c.name, hp.Name(), hp.PID() > 0, errText(hp.Wait()), errText(closeErr))
		_ = hp.Close()
	}
	_, err := spawnHelperProcess(ctx, HelperSpec{Name: "empty"})
	fmt.Fprintf(w, "helper empty err=%t invalid=%t\n", err != nil, errors.Is(err, ErrInvalidConfig))
	_, err = spawnHelperProcess(ctx, HelperSpec{Name: "missing", Path: helperMissingPath})
	fmt.Fprintf(w, "helper missing err=%t invalid=%t\n", err != nil, errors.Is(err, ErrInvalidConfig))
}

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
	helperLines(w)

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
