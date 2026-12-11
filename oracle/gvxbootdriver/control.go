package main

// The scripted control client of the driver: -control SOCK makes the driver
// serve gvx-ctrl/2 on a Unix socket, and each -ctl "METHOD JSON" runs one
// RPC against it once the guest runs. The client records each result with
// the volatile fields replaced, so the Go and C# drivers print the same
// text. Its C# twin is tools/Gvx.SdkBoot.Cli/Control.cs.
//
// Besides the RPC methods, the script knows these steps:
//
//	sleep MS        waits MS milliseconds.
//	events.wait N   waits for N events of the sandbox.events stream that
//	                an earlier -ctl opened, and prints them.
//	init.wait       waits until the guest init has more than one thread.
//	                The Go runtime reads /proc/self/mountinfo in schedinit,
//	                before runtime.main starts sysmon on a second thread, and
//	                mountinfo stats the root of every mount. Scripts that log
//	                rpcfs requests wait here before mount.serve, so a loaded
//	                host cannot start the init runtime after the mount.
//
// exec.start relays the stdout and stderr channels and the exit event; with
// "stdin":true it sends "exec stdin\n" first. fs.export prints the stat
// response and the tar entries with a digest of the stream. fs.import sends
// a fixed tar. net.unix_forward keeps its stream open and answers each
// accepted connection with "fwd echo: " and the bytes it read; the relays
// print at the end, in connection order. The rpcfs steps are in rpcfs.go.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// volatileKeys are the JSON keys whose values depend on the run.
var volatileRE = regexp.MustCompile(`"(uptime_ns|started_at|timestamp|memory_used_bytes|cpu_ns|rss_bytes|threads|pid|ppid|pgid|sid|user_ns|sys_ns|total_bytes|anon_bytes|file_bytes|tmpfs_bytes|limit_bytes|usec|guest_cpus|rx_bytes|tx_bytes|rx_packets|tx_packets|read_ops|write_ops|read_sectors|write_sectors|periods|throttled|throttled_ns|pids)":("[^"]*"|-?[0-9.eE+]+)`)

func normJSON(b []byte) string {
	return volatileRE.ReplaceAllString(string(b), `"$1":N`)
}

type ctlScript struct {
	conn  net.Conn
	calls []string

	out    strings.Builder
	fwdLog []string
	fwdMu  sync.Mutex
	fwdWG  sync.WaitGroup

	evMu   sync.Mutex
	events []string

	rpc rpcfsState
}

func (s *ctlScript) printf(format string, args ...any) {
	fmt.Fprintf(&s.out, format, args...)
}

func errText(err error) string {
	var pe *control.ProtoError
	if errors.As(err, &pe) {
		return fmt.Sprintf("error %s: %s", pe.Code, pe.Message)
	}
	return "error " + err.Error()
}

// run completes the handshake on the connection that the driver opened
// before New (a locked-down process cannot open sockets), waits until the
// guest runs, and runs the script. It returns the text to print.
func (s *ctlScript) run(ctx context.Context) string {
	c, err := control.DialConn(ctx, s.conn, control.DialOptions{ClientName: "gvxbootdriver"})
	if err != nil {
		return fmt.Sprintf("ctl: handshake failed: %v\n", err)
	}
	defer c.Close()
	for i := 0; i < 600; i++ {
		var ping struct {
			State string `json:"state"`
		}
		if c.Call(ctx, control.MethodPing, nil, &ping) == nil && ping.State == "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, call := range s.calls {
		method, params, _ := strings.Cut(call, " ")
		var raw json.RawMessage
		if params != "" {
			raw = json.RawMessage(params)
		}
		s.step(ctx, c, method, raw)
	}
	s.fwdWG.Wait()
	sort.Strings(s.fwdLog)
	for _, l := range s.fwdLog {
		s.out.WriteString(l)
	}
	return s.out.String()
}

func (s *ctlScript) step(ctx context.Context, c *control.Client, method string, params json.RawMessage) {
	switch method {
	case "sleep":
		var ms int
		fmt.Sscan(string(params), &ms)
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return
	case "events.wait":
		var n int
		fmt.Sscan(string(params), &n)
		deadline := time.Now().Add(30 * time.Second)
		s.evMu.Lock()
		for len(s.events) < n && time.Now().Before(deadline) {
			s.evMu.Unlock()
			time.Sleep(10 * time.Millisecond)
			s.evMu.Lock()
		}
		evs := s.events
		s.events = nil
		s.evMu.Unlock()
		s.printf("ctl events.wait: %d\n", len(evs))
		for _, e := range evs {
			s.printf("  event %s\n", e)
		}
		return
	case "init.wait":
		deadline := time.Now().Add(30 * time.Second)
		for {
			var list control.ProcListResponse
			if c.Call(ctx, control.MethodProcList, nil, &list) == nil {
				for _, p := range list.Processes {
					if p.PID == 1 && p.Threads > 1 {
						s.printf("ctl init.wait: ok\n")
						return
					}
				}
			}
			if time.Now().After(deadline) {
				s.printf("ctl init.wait: timeout\n")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	case control.MethodEvents:
		st, err := c.OpenStream(ctx, method, params)
		if err == nil {
			var resp json.RawMessage
			err = st.WaitResponse(ctx, &resp)
			if err == nil {
				s.printf("ctl %s: ok %s\n", method, normJSON(resp))
				go func() {
					for {
						ev, err := st.RecvEvent(ctx)
						if err != nil {
							return
						}
						s.evMu.Lock()
						s.events = append(s.events, normJSON(ev.Data))
						s.evMu.Unlock()
					}
				}()
				return
			}
		}
		s.printf("ctl %s: %s\n", method, errText(err))
		return
	case control.MethodExecStart:
		s.execStart(ctx, c, params)
		return
	case control.MethodFSExport:
		s.fsExport(ctx, c, params)
		return
	case control.MethodFSImport:
		s.fsImport(ctx, c, params)
		return
	case control.MethodUnixForward:
		s.unixForward(ctx, c, params)
		return
	case control.MethodMountServe:
		s.mountServe(ctx, c, params)
		return
	case "rpcfs.log":
		s.rpcfsLog()
		return
	case control.MethodNetDial:
		s.netDial(ctx, c, params)
		return
	case "mount.attach":
		s.mountAttach(ctx, c, params)
		return
	case "mount.unserve":
		s.mountUnserve(ctx, c, string(params))
		return
	}
	var resp json.RawMessage
	if err := c.Call(ctx, method, params, &resp); err != nil {
		s.printf("ctl %s: %s\n", method, errText(err))
		return
	}
	s.printf("ctl %s: ok %s\n", method, normJSON(resp))
}

func (s *ctlScript) execStart(ctx context.Context, c *control.Client, params json.RawMessage) {
	var req control.ExecStartRequest
	_ = json.Unmarshal(params, &req)
	st, err := c.OpenStream(ctx, control.MethodExecStart, params)
	if err != nil {
		s.printf("ctl exec.start: %s\n", errText(err))
		return
	}
	defer st.Close()
	var resp json.RawMessage
	if err := st.WaitResponse(ctx, &resp); err != nil {
		s.printf("ctl exec.start: %s\n", errText(err))
		return
	}
	if req.Stdin {
		_ = st.WriteData(ctx, control.ChannelStdin, []byte("exec stdin\n"), false)
		_ = st.CloseChannel(control.ChannelStdin)
	}
	var stdout, stderr []byte
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdout, _ = io.ReadAll(st.ChannelReader(ctx, control.ChannelStdout))
	}()
	go func() {
		defer wg.Done()
		if !req.TTY {
			stderr, _ = io.ReadAll(st.ChannelReader(ctx, control.ChannelStderr))
		}
	}()
	wg.Wait()
	var exit string
	for {
		ev, err := st.RecvEvent(ctx)
		if err != nil {
			exit = "no exit event"
			break
		}
		if ev.Type == "exec.exit" {
			exit = normJSON(ev.Data)
			break
		}
	}
	s.printf("ctl exec.start: ok %s stdout=%q stderr=%q exit=%s\n", normJSON(resp), stdout, stderr, exit)
}

func (s *ctlScript) fsExport(ctx context.Context, c *control.Client, params json.RawMessage) {
	st, err := c.OpenStream(ctx, control.MethodFSExport, params)
	if err != nil {
		s.printf("ctl fs.export: %s\n", errText(err))
		return
	}
	defer st.Close()
	var resp json.RawMessage
	if err := st.WaitResponse(ctx, &resp); err != nil {
		s.printf("ctl fs.export: %s\n", errText(err))
		return
	}
	data, rerr := io.ReadAll(st.ChannelReader(ctx, control.ChannelGeneric))
	sum := sha256.Sum256(data)
	s.printf("ctl fs.export: ok %s bytes=%d sha256=%s read=%v\n", normJSON(resp), len(data), hex.EncodeToString(sum[:8]), rerr == nil)
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				s.printf("  tar error %v\n", err)
			}
			break
		}
		s.printf("  tar %c %q mode=%o size=%d link=%q mtime=%d\n", hdr.Typeflag, hdr.Name, hdr.Mode, hdr.Size, hdr.Linkname, hdr.ModTime.Unix())
	}
}

// importTar is the fixed archive that fs.import sends.
func importTar() []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mt := time.Unix(1700000100, 0)
	entries := []tar.Header{
		{Typeflag: tar.TypeDir, Name: "imp/", Mode: 0o750, ModTime: mt},
		{Typeflag: tar.TypeReg, Name: "imp/a.txt", Mode: 0o640, Size: 9, ModTime: mt, Uid: 1000, Gid: 1000},
		{Typeflag: tar.TypeSymlink, Name: "imp/l", Linkname: "a.txt", Mode: 0o777, ModTime: mt},
		{Typeflag: tar.TypeLink, Name: "imp/h", Linkname: "imp/a.txt", ModTime: mt},
		{Typeflag: tar.TypeReg, Name: "imp/sub/b.txt", Mode: 0o600, Size: 2, ModTime: mt},
	}
	for _, h := range entries {
		_ = tw.WriteHeader(&h)
		switch h.Name {
		case "imp/a.txt":
			_, _ = tw.Write([]byte("imported\n"))
		case "imp/sub/b.txt":
			_, _ = tw.Write([]byte("b\n"))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func (s *ctlScript) fsImport(ctx context.Context, c *control.Client, params json.RawMessage) {
	st, err := c.OpenStream(ctx, control.MethodFSImport, params)
	if err != nil {
		s.printf("ctl fs.import: %s\n", errText(err))
		return
	}
	defer st.Close()
	_ = st.WriteData(ctx, control.ChannelGeneric, importTar(), false)
	_ = st.CloseChannel(control.ChannelGeneric)
	var resp json.RawMessage
	if err := st.WaitResponse(ctx, &resp); err != nil {
		s.printf("ctl fs.import: %s\n", errText(err))
		return
	}
	s.printf("ctl fs.import: ok %s\n", normJSON(resp))
}

func (s *ctlScript) unixForward(ctx context.Context, c *control.Client, params json.RawMessage) {
	st, err := c.OpenStream(ctx, control.MethodUnixForward, params)
	if err != nil {
		s.printf("ctl net.unix_forward: %s\n", errText(err))
		return
	}
	var resp json.RawMessage
	if err := st.WaitResponse(ctx, &resp); err != nil {
		st.Close()
		s.printf("ctl net.unix_forward: %s\n", errText(err))
		return
	}
	s.printf("ctl net.unix_forward: ok %s\n", normJSON(resp))
	s.fwdWG.Add(1)
	go func() {
		defer s.fwdWG.Done()
		defer st.Close()
		for {
			ev, err := st.RecvEvent(ctx)
			if err != nil {
				return
			}
			if ev.Type != "unix.accept" {
				continue
			}
			var acc control.UnixAcceptEvent
			_ = json.Unmarshal(ev.Data, &acc)
			s.fwdWG.Add(1)
			go func() {
				defer s.fwdWG.Done()
				s.relay(ctx, c, acc.ConnID)
			}()
		}
	}()
}

func (s *ctlScript) relay(ctx context.Context, c *control.Client, connID uint64) {
	st, err := c.OpenStream(ctx, control.MethodUnixAccept, control.UnixAcceptRequest{ConnID: connID})
	line := ""
	if err == nil {
		defer st.Close()
		var resp json.RawMessage
		if err = st.WaitResponse(ctx, &resp); err == nil {
			var got []byte
			got, err = io.ReadAll(st.ChannelReader(ctx, control.ChannelGeneric))
			if err == nil {
				err = st.WriteData(ctx, control.ChannelGeneric, append([]byte("fwd echo: "), got...), false)
				_ = st.CloseChannel(control.ChannelGeneric)
				line = fmt.Sprintf("ctl unix.accept %d: ok %s got=%q\n", connID, normJSON(resp), got)
			}
		}
	}
	if err != nil {
		line = fmt.Sprintf("ctl unix.accept %d: %s\n", connID, errText(err))
	}
	s.fwdMu.Lock()
	s.fwdLog = append(s.fwdLog, line)
	s.fwdMu.Unlock()
}
