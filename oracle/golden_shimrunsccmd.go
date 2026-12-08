package main

// Golden data for pkg/shim/v1/runsccmd (tests/golden/shimrunsccmd). The real
// runsccmd.Runsc client runs each case against fake-runsc.sh, a shell script
// that records its arguments, its standard input, and the --process file,
// then prints a canned reply. Both sides run the same script.
//
// cases.jsonl holds one case per line: the client settings, the method and
// its inputs, the reply the script gives, and what the call produced. The
// case directory becomes $DIR and the oracle's working directory $CWD.
// Runsc.Config holds at most one key, because Go walks it in map order.
//
// Runsc.Events reads a stdout pipe that runc.Monitor's Wait closes when the
// process exits, so a fast process can cut the stream short with "file
// already closed". The script holds its process until the driver has read
// the whole stream, which fixes the outcome to the full stream.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	runc "github.com/containerd/go-runc"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/shim/v1/runsccmd"
)

func init() { registerGolden("shimrunsccmd", goldenShimRunsccmd) }

const shimRunsccmdScript = `#!/bin/sh
# Fake runsc for the runsccmd golden: records the call and prints a reply.
d=$(dirname "$0")
printf '%s\n' "$#" >> "$d/calls"
for a in "$@"; do printf '%s\n' "$a" >> "$d/calls"; done
prev=
for a in "$@"; do
	if [ "$prev" = --process ]; then cat "$a" > "$d/process"; fi
	prev=$a
done
cat > "$d/stdin"
# Field 5 of /proc/self/stat is the process group; Setpgid makes it the pid.
set -- $(cat /proc/$$/stat)
if [ "$5" = $$ ]; then echo leader >> "$d/pgroup"; else echo member >> "$d/pgroup"; fi
cat "$d/resp.out"
cat "$d/resp.err" >&2
if [ -e "$d/hold" ]; then
	# Close the output and stay alive until the driver has read it, so the
	# monitor's Wait cannot close the read end of a stdout pipe early.
	exec >&- 2>&-
	while [ ! -e "$d/release" ]; do sleep 0.01; done
fi
exit $(cat "$d/resp.code")
`

type shimRunscSettings struct {
	Command    string            `json:"command"`
	Root       string            `json:"root,omitempty"`
	Log        string            `json:"log,omitempty"`
	LogFormat  string            `json:"logFormat,omitempty"`
	PanicLog   string            `json:"panicLog,omitempty"`
	Config     map[string]string `json:"config,omitempty"`
	Debug      bool              `json:"debug,omitempty"`
	DebugLog   string            `json:"debugLog,omitempty"`
	DebugLogFD *int              `json:"debugLogFD,omitempty"`
	Setpgid    bool              `json:"setpgid,omitempty"`
	Pdeathsig  int               `json:"pdeathsig,omitempty"`
}

type shimRunsccmdCase struct {
	Name   string            `json:"name"`
	Runsc  shimRunscSettings `json:"runsc"`
	Method string            `json:"method"`
	ID     string            `json:"id,omitempty"`
	Bundle string            `json:"bundle,omitempty"`
	// Opts holds the method's options struct, by Go field name. Nil means
	// a nil options pointer.
	Opts     map[string]any `json:"opts"`
	Console  string         `json:"console,omitempty"`
	IO       bool           `json:"io,omitempty"`
	IOIn     string         `json:"ioIn,omitempty"`
	CloseErr string         `json:"closeErr,omitempty"`
	Sig      int            `json:"sig,omitempty"`
	Interval int64          `json:"interval,omitempty"`
	Input    string         `json:"input,omitempty"` // a spec JSON or a function input
	RespOut  string         `json:"respOut"`
	RespErr  string         `json:"respErr"`
	RespCode int            `json:"respCode"`

	Calls   [][]string `json:"calls"`
	Stdin   string     `json:"stdin"`
	Process string     `json:"process"`
	Result  string     `json:"result"`
	Err     string     `json:"err"`
	IOOut   string     `json:"ioOut"`
	IOErr   string     `json:"ioErr"`
	Temps   []string   `json:"temps"`
	Pgroup  string     `json:"pgroup"`
}

// shimTestIO is a runc.IO that feeds a fixed input and captures the output.
type shimTestIO struct {
	in       string
	out, err bytes.Buffer
	closeErr string
}

func (t *shimTestIO) Close() error          { return nil }
func (t *shimTestIO) Stdin() io.WriteCloser { return nil }
func (t *shimTestIO) Stdout() io.ReadCloser { return nil }
func (t *shimTestIO) Stderr() io.ReadCloser { return nil }
func (t *shimTestIO) Set(cmd *exec.Cmd) {
	cmd.Stdin = strings.NewReader(t.in)
	cmd.Stdout = &t.out
	cmd.Stderr = &t.err
}
func (t *shimTestIO) CloseAfterStart() error {
	if t.closeErr != "" {
		return errors.New(t.closeErr)
	}
	return nil
}

type shimConsole string

func (c shimConsole) Path() string { return string(c) }

// shimDrainMonitor forwards to runc.Monitor and lets the driver wait for
// every started process, including ones a failed call never waits for.
type shimDrainMonitor struct{ wg sync.WaitGroup }

func (m *shimDrainMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	ec, err := runc.Monitor.Start(cmd)
	if err != nil {
		return ec, err
	}
	m.wg.Add(1)
	out := make(chan runc.Exit, 1)
	go func() {
		defer m.wg.Done()
		e, ok := <-ec
		if ok {
			out <- e
		}
		close(out)
	}()
	return out, nil
}

func (m *shimDrainMonitor) Wait(cmd *exec.Cmd, ec chan runc.Exit) (int, error) {
	return runc.Monitor.Wait(cmd, ec)
}

func shimRunsccmdCases() []shimRunsccmdCase {
	fd := 7
	base := shimRunscSettings{Command: "fake"}
	full := shimRunscSettings{Command: "fake", Root: "/run/gvx-root", Log: "/tmp/gvx log", LogFormat: "json",
		PanicLog: "/tmp/panic.log", Config: map[string]string{"platform": "systrap"}, Debug: true,
		DebugLog: "/tmp/debug/", DebugLogFD: &fd, Setpgid: true}
	pdeath := shimRunscSettings{Command: "fake", Pdeathsig: 9}
	missing := shimRunscSettings{Command: "gvx-no-such-runsc"}
	absent := shimRunscSettings{Command: "/gvx-no-such-dir/runsc"}
	containers := `[{"id":"a","pid":12,"status":"running","bundle":"/b","rootfs":"/b/rootfs","created":"2024-02-03T04:05:06.123456789Z","annotations":{"z":"1","a":"2"}},{"id":"b","pid":0,"status":"stopped","bundle":"","rootfs":"","created":"0001-01-01T00:00:00Z","annotations":null}]`
	stats := `{"type":"stats","id":"c","data":{"cpu":{"usage":{"total":10,"percpu":[4,6],"kernel":1,"user":2},"throttling":{"periods":3}},"memory":{"cache":5,"usage":{"limit":100,"usage":50,"max":60,"failcnt":0},"raw":{"rss":7,"anon":8}},"pids":{"current":3,"limit":10},"blkio":{"ioServiceBytesRecursive":[{"major":8,"minor":0,"op":"Read","value":4096}]},"hugetlb":{"2MB":{"usage":1,"max":2,"failcnt":0}}}}`
	ps := "UID PID PPID C STIME TTY TIME CMD\nroot 1 0 0 10:00 ? 00:00:00 sleep 100 now\nroot - 0 0 10:00 ? 00:00:00 skipped\n\nroot\t7 1 0 10:01 ? 00:00:01 sh\n"
	return []shimRunsccmdCase{
		{Name: "list", Runsc: base, Method: "list", RespOut: containers},
		{Name: "list-full-flags", Runsc: full, Method: "list", RespOut: "[]"},
		{Name: "list-null", Runsc: base, Method: "list", RespOut: "null"},
		{Name: "list-bad-json", Runsc: base, Method: "list", RespOut: "[{"},
		{Name: "list-fail", Runsc: base, Method: "list", RespOut: "partial", RespErr: "boom\n", RespCode: 3},
		{Name: "list-type-error", Runsc: base, Method: "list", RespOut: `[{"pid":"x"}]`},
		{Name: "list-missing", Runsc: missing, Method: "list"},
		{Name: "list-absent", Runsc: absent, Method: "list"},
		{Name: "state", Runsc: base, Method: "state", ID: "c1", RespOut: `{"id":"c1","pid":5,"status":"created","created":"2024-01-01T00:00:00+02:00"}`},
		{Name: "state-fail", Runsc: base, Method: "state", ID: "c1", RespErr: "no such container", RespCode: 1},
		{Name: "create-nil", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle"},
		{Name: "create-opts", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle", Console: "/run/console.sock",
			Opts: map[string]any{"PidFile": "rel/pid", "UserLog": "/u.log", "FSRestoreImagePath": "/img", "FSRestoreDirect": true}},
		{Name: "create-fail", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle", Opts: map[string]any{"PidFile": "/abs/pid"}, RespOut: "out\n", RespErr: "err\n", RespCode: 2},
		{Name: "create-io", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle", Opts: map[string]any{}, IO: true, IOIn: "hello", RespOut: "o", RespErr: "e"},
		{Name: "create-io-fail", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle", Opts: map[string]any{}, IO: true, RespCode: 4},
		{Name: "create-io-closeerr", Runsc: base, Method: "create", ID: "c1", Bundle: "/bundle", Opts: map[string]any{}, IO: true, CloseErr: "close failed"},
		{Name: "pause", Runsc: base, Method: "pause", ID: "c1"},
		{Name: "pause-fail", Runsc: base, Method: "pause", ID: "c1", RespOut: "o", RespErr: "e", RespCode: 1},
		{Name: "resume-fail", Runsc: pdeath, Method: "resume", ID: "c1", RespErr: "e", RespCode: 1},
		{Name: "update", Runsc: base, Method: "update", ID: "c1", Input: `{"memory":{"limit":1048576,"swap":-1},"cpu":{"shares":512,"cpus":"0-1"},"pids":{"limit":<&>}}`},
		{Name: "update-nil", Runsc: base, Method: "update", ID: "c1", Input: `null`, RespCode: 1, RespErr: "bad"},
		{Name: "start", Runsc: base, Method: "start", ID: "c1"},
		{Name: "start-io", Runsc: base, Method: "start", ID: "c1", IO: true, IOIn: "in", RespOut: "o", RespErr: "e", RespCode: 1},
		{Name: "restore", Runsc: base, Method: "restore", ID: "c1", Opts: map[string]any{"ImagePath": "/img", "Detach": true, "Direct": true, "Background": true}},
		{Name: "restore-nil", Runsc: base, Method: "restore", ID: "c1", RespErr: "x", RespCode: 5},
		{Name: "checkpoint", Runsc: base, Method: "checkpoint", ID: "c1", Opts: map[string]any{"ImagePath": "/img", "LeaveRunning": true, "Direct": true,
			"Compression": "flate-best-speed", "ExcludeCommittedZeroPages": true, "SaveRestoreExecArgv": "a b", "SaveRestoreExecTimeout": "5s",
			"CudaCheckpointPath": "/cuda", "CudaCheckpointSequential": true, "WorkPath": "/work", "FSPath": "/fs"}},
		{Name: "checkpoint-fail", Runsc: base, Method: "checkpoint", ID: "c1", RespOut: "x", RespCode: 1},
		{Name: "fscheckpoint", Runsc: base, Method: "fscheckpoint", ID: "c1", Opts: map[string]any{"ImagePath": "/img", "LeaveRunning": true, "Direct": true, "Compression": "none", "FSPath": "/fs"}},
		{Name: "fscheckpoint-fail", Runsc: base, Method: "fscheckpoint", ID: "c1", RespOut: "x", RespCode: 1},
		{Name: "wait", Runsc: base, Method: "wait", ID: "c1", RespOut: `{"id":"c1","exitStatus":3}`},
		{Name: "wait-bad", Runsc: base, Method: "wait", ID: "c1", RespOut: `{"exitStatus":"x"}`},
		{Name: "wait-fail", Runsc: base, Method: "wait", ID: "c1", RespOut: "o", RespErr: "e", RespCode: 1},
		{Name: "waitopts-pid", Runsc: base, Method: "waitopts", ID: "c1", Opts: map[string]any{"PID": 7, "RootPID": -1}, RespOut: `{"exitStatus":9}`},
		{Name: "waitopts-custom", Runsc: base, Method: "waitopts", ID: "c1", Opts: map[string]any{"Checkpoint": true, "Restore": true, "FSCheckpoint": true, "FSRestore": true, "RootPID": 3}, RespOut: "not json"},
		{Name: "waitopts-nil", Runsc: base, Method: "waitopts", ID: "c1", RespOut: "bad"},
		{Name: "exec", Runsc: base, Method: "exec", ID: "c1", Console: "/con", Input: `{"terminal":true,"user":{"uid":1,"gid":2},"args":["sh","-c","echo <hi>"],"env":["A=1"],"cwd":"/"}`,
			Opts: map[string]any{"PidFile": "/p", "InternalPidFile": "ipid", "Detach": true}},
		{Name: "exec-io", Runsc: base, Method: "exec", ID: "c1", Input: `{"user":{"uid":0,"gid":0},"cwd":""}`, Opts: map[string]any{}, IO: true, IOIn: "data", RespOut: "out", RespCode: 1},
		{Name: "exec-fail", Runsc: base, Method: "exec", ID: "c1", Input: `{"user":{"uid":0,"gid":0},"cwd":"/"}`, RespOut: "o", RespErr: "e", RespCode: 1},
		{Name: "run", Runsc: base, Method: "run", ID: "c1", Bundle: "/b", Opts: map[string]any{"PidFile": "/p"}, RespOut: "o", RespErr: "e", RespCode: 6},
		{Name: "run-io", Runsc: base, Method: "run", ID: "c1", Bundle: "/b", Opts: map[string]any{}, IO: true, IOIn: "x", RespOut: "o", RespErr: "e"},
		{Name: "run-missing", Runsc: missing, Method: "run", ID: "c1", Bundle: "/b"},
		{Name: "delete", Runsc: base, Method: "delete", ID: "c1", Opts: map[string]any{"Force": true}},
		{Name: "delete-fail", Runsc: base, Method: "delete", ID: "c1", RespOut: "o", RespErr: "e", RespCode: 1},
		{Name: "kill", Runsc: base, Method: "kill", ID: "c1", Sig: 15, Opts: map[string]any{"All": true, "Pid": -4}},
		{Name: "kill-nil", Runsc: base, Method: "kill", ID: "c1", Sig: 9},
		{Name: "stats", Runsc: base, Method: "stats", ID: "c1", RespOut: stats},
		{Name: "stats-type", Runsc: base, Method: "stats", ID: "c1", RespOut: `{"type":"oom","id":"c1"}`},
		{Name: "stats-nil", Runsc: base, Method: "stats", ID: "c1", RespOut: `{"type":"stats","id":"c1"}`},
		{Name: "stats-bad", Runsc: base, Method: "stats", ID: "c1", RespOut: `{"type":"stats","data":{"cpu":{"usage":{"total":-1}}}}`},
		{Name: "stats-fail", Runsc: base, Method: "stats", ID: "c1", RespErr: "e", RespCode: 1},
		{Name: "events", Runsc: base, Method: "events", ID: "c1", Interval: 2500000000, RespOut: stats + "\n" + `{"type":"oom","id":"c1"}` + " \n"},
		{Name: "events-garbage", Runsc: base, Method: "events", ID: "c1", Interval: 1000000000, RespOut: `{"type":"oom"} x`},
		{Name: "events-truncated", Runsc: base, Method: "events", ID: "c1", Interval: 0, RespOut: `{"type":"oom"}{"type":"st`},
		{Name: "events-missing", Runsc: missing, Method: "events", ID: "c1"},
		{Name: "ps", Runsc: base, Method: "ps", ID: "c1", RespOut: "[1,2,30]"},
		{Name: "ps-bad", Runsc: base, Method: "ps", ID: "c1", RespOut: "[1,"},
		{Name: "ps-fail", Runsc: base, Method: "ps", ID: "c1", RespErr: "e", RespCode: 1},
		{Name: "top", Runsc: base, Method: "top", ID: "c1", RespOut: ps},
		{Name: "top-nopid", Runsc: base, Method: "top", ID: "c1", RespOut: "A B\n1 2\n"},
		{Name: "top-fail", Runsc: base, Method: "top", ID: "c1", RespErr: "e", RespCode: 1},
		{Name: "formatlog-dir", Method: "formatlog", ID: "abc", Input: "/var/log/"},
		{Name: "formatlog-pattern", Method: "formatlog", ID: "abc", Input: "/var/%ID%/x-%ID%.log"},
		{Name: "formatlog-both", Method: "formatlog", ID: "abc", Input: "/var/%ID%/"},
		{Name: "formatlog-recursive", Method: "formatlog", ID: "a%ID%", Input: "/x/%ID%/"},
		{Name: "formatlog-plain", Method: "formatlog", ID: "abc", Input: "/x/y.log"},
		{Name: "top-long", Runsc: base, Method: "top", ID: "c1", RespOut: "PID CMD\n5 " + strings.Repeat("arg\t  ", 120) + "end\n"},
	}
}

func goldenShimRunsccmd(dir string) error {
	if err := os.WriteFile(filepath.Join(dir, "fake-runsc.sh"), []byte(shimRunsccmdScript), 0o644); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "gvx-shimrunsccmd-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	prevXDG, hadXDG := os.LookupEnv("XDG_RUNTIME_DIR")
	defer func() {
		if hadXDG {
			os.Setenv("XDG_RUNTIME_DIR", prevXDG)
		} else {
			os.Unsetenv("XDG_RUNTIME_DIR")
		}
	}()
	prevMonitor := runsccmd.Monitor
	defer func() { runsccmd.Monitor = prevMonitor }()
	drain := &shimDrainMonitor{}
	runsccmd.Monitor = &runsccmd.LogMonitor{Next: drain}

	return createText(filepath.Join(dir, "cases.jsonl"), func(w *bufio.Writer) {
		for i, c := range shimRunsccmdCases() {
			d := filepath.Join(work, fmt.Sprintf("case%d", i))
			if err := shimRunsccmdRun(&c, d, drain); err != nil {
				panic(fmt.Sprintf("%s: %v", c.Name, err))
			}
			norm := func(s string) string {
				s = strings.ReplaceAll(s, d, "$DIR")
				s = strings.ReplaceAll(s, cwd, "$CWD")
				return shimTempName.ReplaceAllString(s, "runsc-process*")
			}
			for _, call := range c.Calls {
				for j := range call {
					call[j] = norm(call[j])
				}
			}
			for j := range c.Temps {
				c.Temps[j] = norm(c.Temps[j])
			}
			c.Err, c.Result, c.Process = norm(c.Err), norm(c.Result), norm(c.Process)
			b, err := json.Marshal(c)
			if err != nil {
				panic(err)
			}
			w.Write(b)
			w.WriteByte('\n')
		}
	})
}

var shimTempName = regexp.MustCompile(`runsc-process[0-9]+`)

func shimRunsccmdRun(c *shimRunsccmdCase, d string, drain *shimDrainMonitor) error {
	if err := os.MkdirAll(filepath.Join(d, "xdg"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(d, "fake"), []byte(shimRunsccmdScript), 0o755); err != nil {
		return err
	}
	for name, v := range map[string]string{"resp.out": c.RespOut, "resp.err": c.RespErr, "resp.code": fmt.Sprint(c.RespCode)} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(v), 0o644); err != nil {
			return err
		}
	}
	os.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "xdg"))
	command := c.Runsc.Command
	if command == "fake" {
		command = filepath.Join(d, "fake")
	}
	r := &runsccmd.Runsc{Command: command, Root: c.Runsc.Root, Log: c.Runsc.Log, LogFormat: runc.Format(c.Runsc.LogFormat),
		PanicLog: c.Runsc.PanicLog, Config: c.Runsc.Config, Debug: c.Runsc.Debug, DebugLog: c.Runsc.DebugLog,
		DebugLogFD: c.Runsc.DebugLogFD, Setpgid: c.Runsc.Setpgid}
	r.PdeathSignal = shimSignal(c.Runsc.Pdeathsig)
	var tio *shimTestIO
	var cio runc.IO
	if c.IO {
		tio = &shimTestIO{in: c.IOIn, closeErr: c.CloseErr}
		cio = tio
	}
	var console runc.ConsoleSocket
	if c.Console != "" {
		console = shimConsole(c.Console)
	}
	opts := func(v any) bool {
		if c.Opts == nil {
			return false
		}
		b, _ := json.Marshal(c.Opts)
		if err := json.Unmarshal(b, v); err != nil {
			panic(err)
		}
		return true
	}
	ctx := context.Background()
	var err error
	var result string
	func() {
		defer func() {
			if p := recover(); p != nil {
				result = "panic"
			}
		}()
		switch c.Method {
		case "list":
			var l []*runc.Container
			if l, err = r.List(ctx); err == nil {
				result = shimJSON(l)
			}
		case "state":
			var s *runc.Container
			if s, err = r.State(ctx, c.ID); err == nil {
				result = shimJSON(s)
			}
		case "create", "run":
			var o *runsccmd.CreateOpts
			if c.Opts != nil {
				o = &runsccmd.CreateOpts{}
				opts(o)
				o.IO, o.ConsoleSocket = cio, console
			}
			if c.Method == "create" {
				err = r.Create(ctx, c.ID, c.Bundle, o)
			} else {
				var st int
				st, err = r.Run(ctx, c.ID, c.Bundle, o)
				result = fmt.Sprint(st)
			}
		case "pause":
			err = r.Pause(ctx, c.ID)
		case "resume":
			err = r.Resume(ctx, c.ID)
		case "update":
			var res *specs.LinuxResources
			if err := json.Unmarshal([]byte(strings.ReplaceAll(c.Input, "<&>", "5")), &res); err != nil {
				panic(err)
			}
			err = r.Update(ctx, c.ID, res)
		case "start":
			err = r.Start(ctx, c.ID, cio)
		case "restore":
			var o *runsccmd.RestoreOpts
			if c.Opts != nil {
				o = &runsccmd.RestoreOpts{}
				opts(o)
			}
			err = r.Restore(ctx, c.ID, cio, o)
		case "checkpoint", "fscheckpoint":
			var o *runsccmd.CheckpointOpts
			if c.Opts != nil {
				o = &runsccmd.CheckpointOpts{}
				opts(o)
			}
			if c.Method == "checkpoint" {
				err = r.Checkpoint(ctx, c.ID, o)
			} else {
				err = r.FSCheckpoint(ctx, c.ID, o)
			}
		case "wait":
			var st int
			st, err = r.Wait(ctx, c.ID)
			result = fmt.Sprint(st)
		case "waitopts":
			var o *runsccmd.WaitOpts
			if c.Opts != nil {
				o = &runsccmd.WaitOpts{}
				opts(o)
			}
			var st int
			st, err = r.WaitWithOptions(ctx, c.ID, o)
			result = fmt.Sprint(st)
		case "exec":
			var p specs.Process
			if err := json.Unmarshal([]byte(c.Input), &p); err != nil {
				panic(err)
			}
			var o *runsccmd.ExecOpts
			if c.Opts != nil {
				o = &runsccmd.ExecOpts{}
				opts(o)
				o.IO, o.ConsoleSocket = cio, console
			}
			err = r.Exec(ctx, c.ID, p, o)
		case "delete":
			var o *runsccmd.DeleteOpts
			if c.Opts != nil {
				o = &runsccmd.DeleteOpts{}
				opts(o)
			}
			err = r.Delete(ctx, c.ID, o)
		case "kill":
			var o *runsccmd.KillOpts
			if c.Opts != nil {
				o = &runsccmd.KillOpts{}
				opts(o)
			}
			err = r.Kill(ctx, c.ID, c.Sig, o)
		case "stats":
			var s *runc.Stats
			if s, err = r.Stats(ctx, c.ID); err == nil {
				result = shimJSON(s)
			}
		case "events":
			os.WriteFile(filepath.Join(d, "hold"), nil, 0o644)
			defer os.WriteFile(filepath.Join(d, "release"), nil, 0o644)
			var ch chan *runc.Event
			if ch, err = r.Events(ctx, c.ID, shimDuration(c.Interval)); err == nil {
				var sb strings.Builder
				for e := range ch {
					if e.Err != nil {
						fmt.Fprintf(&sb, "error %s|%s\n", e.Type, e.Err)
						// The decoder repeats its error forever, and its
						// goroutine blocks once the channel fills; stop here.
						break
					}
					sb.WriteString(shimJSON(e))
					sb.WriteByte('\n')
				}
				result = sb.String()
			}
		case "ps":
			var p []int
			if p, err = r.Ps(ctx, c.ID); err == nil {
				result = fmt.Sprint(p)
			}
		case "top":
			var t *runc.TopResults
			if t, err = r.Top(ctx, c.ID); err == nil {
				result = shimTop(t)
			}
		case "formatlog":
			result = runsccmd.FormatShimLogPath(c.Input, c.ID)
		default:
			panic("unknown method " + c.Method)
		}
	}()
	drain.wg.Wait()
	if err != nil {
		c.Err = err.Error()
	}
	c.Result = result
	if tio != nil {
		c.IOOut, c.IOErr = tio.out.String(), tio.err.String()
	}
	if b, err := os.ReadFile(filepath.Join(d, "calls")); err == nil {
		c.Calls = shimParseCalls(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(d, "stdin")); err == nil {
		c.Stdin = string(b)
	}
	if b, err := os.ReadFile(filepath.Join(d, "pgroup")); err == nil {
		c.Pgroup = string(b)
	}
	if b, err := os.ReadFile(filepath.Join(d, "process")); err == nil {
		c.Process = string(b)
	}
	ents, err := os.ReadDir(filepath.Join(d, "xdg"))
	if err != nil {
		return err
	}
	for _, e := range ents {
		c.Temps = append(c.Temps, e.Name())
	}
	return nil
}

func shimParseCalls(s string) [][]string {
	lines := strings.Split(s, "\n")
	var out [][]string
	for i := 0; i < len(lines) && lines[i] != ""; {
		var n int
		fmt.Sscan(lines[i], &n)
		out = append(out, append([]string{}, lines[i+1:i+1+n]...))
		i += 1 + n
	}
	return out
}

func shimJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// shimTop prints TopResults one row per line, fields joined with '|'.
func shimTop(t *runc.TopResults) string {
	var sb strings.Builder
	sb.WriteString(strings.Join(t.Headers, "|"))
	sb.WriteByte('\n')
	for _, p := range t.Processes {
		sb.WriteString(strings.Join(p, "|"))
		sb.WriteByte('\n')
	}
	return sb.String()
}

func shimSignal(n int) syscall.Signal { return syscall.Signal(n) }

func shimDuration(ns int64) time.Duration { return time.Duration(ns) }
