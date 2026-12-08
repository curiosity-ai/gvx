// Package gvxctldrive runs pkg/gvx/control scenarios and writes text that
// the C# port reproduces (tests/Gvx.Tests/GvxControlGoldenTests.cs). The
// oracle's gvxctl step runs it on Linux; oracle/hostgolden runs it on the
// Windows and macOS runners.
//
// Conversation scenarios connect a real client to a real server through a
// relay that logs each direction's frames. Each direction is deterministic
// for these scenarios, so the log prints the client results, then the
// client-to-server frames, then the server-to-client frames.
package gvxctldrive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

// Pattern returns n deterministic bytes.
func Pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// Compressible returns n bytes of repeated text.
func Compressible(n int) []byte {
	var buf bytes.Buffer
	for i := 0; buf.Len() < n; i++ {
		fmt.Fprintf(&buf, "gvx control zstd payload line %d\n", i%97)
	}
	return buf.Bytes()[:n]
}

// Handler is the deterministic scenario handler.
type Handler struct{}

// HandleStream implements control.Handler.
func (Handler) HandleStream(ctx context.Context, s *control.Stream, req control.RequestEnvelope, fds []int) error {
	switch req.Method {
	case control.MethodPing:
		return s.Reply(control.PingResponse{Version: 2, SandboxID: "sb-1", State: "running", UptimeNanos: 12345, Capabilities: []string{"system.ping"}})
	case control.MethodInspect:
		return control.NewError(control.CodeNotFound, "no such sandbox")
	case control.MethodFSStat:
		return errors.New("boom <&>")
	case control.MethodExecStart:
		var r control.ExecStartRequest
		if err := json.Unmarshal(req.Params, &r); err != nil {
			return control.NewErrorf(control.CodeInvalidArgument, "bad params: %v", err)
		}
		if err := s.SendResponse(control.ExecStartResponse{PID: 42}); err != nil {
			return err
		}
		in, err := readAll(ctx, s, control.ChannelStdin)
		if err != nil {
			return err
		}
		out := strings.ToUpper(strings.Join(r.Argv, " ") + ":" + string(in))
		if err := s.WriteData(ctx, control.ChannelStdout, []byte(out), false); err != nil {
			return err
		}
		if err := s.CloseChannel(control.ChannelStdout); err != nil {
			return err
		}
		if err := s.SendEvent(ctx, "exec.signal", control.ExecSignalEvent{Signal: "SIGWINCH"}); err != nil {
			return err
		}
		return s.SendFinalEvent(ctx, "exec.exit", control.ExecExitEvent{ExitCode: 3})
	case control.MethodFSExport:
		var r control.FSExportRequest
		if err := json.Unmarshal(req.Params, &r); err != nil {
			return err
		}
		n := 8*262144 + 1000
		if err := s.SendResponse(control.FSExportResponse{Stat: control.FSStatResponse{Path: r.Path, Exists: true, Type: "file", Size: int64(n), Mode: 0o644}}); err != nil {
			return err
		}
		if err := s.WriteData(ctx, control.ChannelGeneric, Pattern(n), r.Compress); err != nil {
			return err
		}
		return s.CloseChannel(control.ChannelGeneric)
	case control.MethodFSImport:
		data, err := readAll(ctx, s, control.ChannelGeneric)
		if err != nil {
			return err
		}
		if len(fds) > 0 {
			var buf [64]byte
			n, _ := readFD(fds[0], buf[:])
			closeFD(fds[0])
			data = append(data, buf[:n]...)
		}
		sum := sha256.Sum256(data)
		return s.Reply(map[string]any{"files_written": 1, "bytes_written": len(data), "sha": hex.EncodeToString(sum[:8])})
	case control.MethodEvents:
		if err := s.SendResponse(nil); err != nil {
			return err
		}
		ev := control.SandboxEvent{Timestamp: time.Unix(1700000000, 5).UTC(), Type: "port", Action: "add", Attributes: map[string]string{"b": "2", "a": "<1>"}}
		if err := s.SendEvent(ctx, "sandbox.event", ev); err != nil {
			return err
		}
		if err := s.SendEvent(ctx, "sandbox.note", "plain"); err != nil {
			return err
		}
		return s.SendFinalEvent(ctx, "sandbox.end", nil)
	case control.MethodResourceUpdate:
		return s.Reply(json.RawMessage(req.Params))
	case control.MethodProcList:
		<-ctx.Done()
		return ctx.Err()
	default:
		return control.NewErrorf(control.CodeUnsupported, "method %q", req.Method)
	}
}

// HandleLegacyCheckpoint implements control.Handler.
func (Handler) HandleLegacyCheckpoint(ctx context.Context, req control.LegacyCheckpointRequest) error {
	if req.Dir == "fail" {
		return errors.New("checkpoint failed: disk full")
	}
	return nil
}

func readAll(ctx context.Context, s *control.Stream, ch control.Channel) ([]byte, error) {
	var out []byte
	buf := make([]byte, 1<<20)
	for {
		n, err := s.ReadData(ctx, ch, buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// relay forwards one client connection to the server and logs frames.
type relay struct {
	ln     net.Listener
	target string

	mu   sync.Mutex
	cond *sync.Cond
	c, s []string
	done int
}

func newRelay(ln net.Listener, target string) *relay {
	r := &relay{ln: ln, target: target}
	r.cond = sync.NewCond(&r.mu)
	return r
}

// serveOne accepts one client and relays until both directions end.
func (r *relay) serveOne() {
	cc, err := r.ln.Accept()
	if err != nil {
		return
	}
	sc, err := net.Dial("unix", r.target)
	if err != nil {
		cc.Close()
		return
	}
	go r.pump(cc, sc, true)
	go r.pump(sc, cc, false)
}

func (r *relay) add(client bool, line string) {
	r.mu.Lock()
	if client {
		r.c = append(r.c, "C "+line)
	} else {
		r.s = append(r.s, "S "+line)
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *relay) pump(from, to net.Conn, client bool) {
	defer func() {
		if uc, ok := to.(*net.UnixConn); ok {
			uc.CloseWrite()
		}
		r.mu.Lock()
		r.done++
		r.cond.Broadcast()
		r.mu.Unlock()
	}()
	br := bufio.NewReader(from)
	if client {
		var pre [4]byte
		if _, err := io.ReadFull(br, pre[:]); err != nil {
			return
		}
		r.add(true, "preface "+string(pre[:]))
		if _, err := to.Write(pre[:]); err != nil {
			return
		}
	}
	for {
		var hdr [control.FrameHeaderSize]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[8:])
		payload := make([]byte, n)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		r.add(client, FrameText(hdr[:], payload))
		if _, err := to.Write(append(hdr[:], payload...)); err != nil {
			return
		}
	}
}

// waitDone waits until both directions of the current connection ended.
func (r *relay) waitDone() {
	r.mu.Lock()
	for r.done < 2 {
		r.cond.Wait()
	}
	r.mu.Unlock()
}

// waitS waits until n server frames were seen.
func (r *relay) waitS(n int) {
	r.mu.Lock()
	for len(r.s) < n && r.done < 2 {
		r.cond.Wait()
	}
	r.mu.Unlock()
}

func (r *relay) take() (c, s []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, s = r.c, r.s
	r.c, r.s, r.done = nil, nil, 0
	return
}

var zdec, _ = zstd.NewReader(nil)

// FrameText describes one wire frame. JSON payloads print quoted; other
// payloads print as hex up to 32 bytes, else as length and hash prefix.
// Compressed payloads print decompressed.
func FrameText(hdr, payload []byte) string {
	t := hdr[0]
	flags := hdr[1]
	ch := binary.BigEndian.Uint16(hdr[2:])
	id := binary.BigEndian.Uint32(hdr[4:])
	if flags&byte(control.FlagCompressedZstd) != 0 {
		if d, err := zdec.DecodeAll(payload, nil); err == nil {
			payload = d
		} else {
			payload = []byte("zstd error")
		}
	}
	var body string
	switch control.FrameType(t) {
	case control.FrameHello, control.FrameRequest, control.FrameResponse, control.FrameEvent, control.FrameCancel, control.FrameGoAway:
		body = fmt.Sprintf("%q", payload)
	default:
		if len(payload) <= 32 {
			body = hex.EncodeToString(payload)
		} else {
			sum := sha256.Sum256(payload)
			body = "sha:" + hex.EncodeToString(sum[:8])
		}
	}
	return fmt.Sprintf("t=%02x f=%02x ch=%d id=%d n=%d %s", t, flags, ch, id, len(payload), body)
}

// ServerCaps are the capabilities of the scenario server: all but debug.
func ServerCaps() []string {
	all := []string{"system.ping", "sandbox.inspect", "sandbox.stats", "sandbox.events", "lifecycle.pause", "lifecycle.stop", "checkpoint.local", "checkpoint.stream", "exec", "exec.tty", "fs.export", "fs.import", "resource.memory", "resource.cpu", "resource.pids", "resource.network", "resource.tuning", "port.list", "port.remove", "port.dynamic_loopback", "port.dynamic_any", "port.any_bind", "net.dial", "net.policy.read", "net.policy.write", "net.unix_forward", "mount.list", "mount.tmpfs", "mount.remount", "mount.remove", "mount.volume_attach", "mount.bind_attach", "mount.bind", "mount.serve", "proc.list", "proc.signal", "kernel.log", "kernel.log_clear", "debug"}
	return control.FilterCapabilities(all, control.PolicyDefault, []string{" DEBUG "})
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	var pe *control.ProtoError
	code := ""
	if errors.As(err, &pe) {
		code = " code=" + string(pe.Code)
	}
	return "err " + err.Error() + code
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "marshal error"
	}
	return string(b)
}

// Conversations runs the relay scenarios and the raw protocol scenarios.
func Conversations(w io.Writer, dir string) error {
	srvPath := filepath.Join(dir, "srv.sock")
	relPath := filepath.Join(dir, "rel.sock")
	sln, err := net.Listen("unix", srvPath)
	if err != nil {
		return err
	}
	server := control.NewServer(sln, control.ServerConfig{
		SandboxID:    "sb-1",
		Token:        "tok",
		Capabilities: ServerCaps(),
		Features:     []string{control.FeatureNetQoS},
		Handler:      Handler{},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx)
	rln, err := net.Listen("unix", relPath)
	if err != nil {
		return err
	}
	defer rln.Close()
	rel := newRelay(rln, srvPath)

	type scenario struct {
		name string
		run  func(c *control.Client, log func(string))
	}
	scenarios := []scenario{
		{"ping", func(c *control.Client, log func(string)) {
			var out control.PingResponse
			err := c.Call(ctx, control.MethodPing, nil, &out)
			log(errText(err) + " " + jsonText(out))
		}},
		{"forbidden", func(c *control.Client, log func(string)) {
			err := c.Call(ctx, control.MethodDebugLogLevel, control.DebugLogLevelRequest{Level: "debug"}, nil)
			log(errText(err))
		}},
		{"unknown-method", func(c *control.Client, log func(string)) {
			log(errText(c.Call(ctx, "bogus.method", nil, nil)))
		}},
		{"proto-error", func(c *control.Client, log func(string)) {
			log(errText(c.Call(ctx, control.MethodInspect, nil, nil)))
		}},
		{"plain-error", func(c *control.Client, log func(string)) {
			log(errText(c.Call(ctx, control.MethodFSStat, control.FSStatRequest{Path: "/x"}, nil)))
		}},
		{"exec", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodExecStart, control.ExecStartRequest{Argv: []string{"echo", "hi"}, Stdin: true})
			if err != nil {
				log(errText(err))
				return
			}
			defer s.Close()
			var resp control.ExecStartResponse
			log("response " + errText(s.WaitResponse(ctx, &resp)) + " " + jsonText(resp))
			log("write " + errText(s.WriteData(ctx, control.ChannelStdin, []byte("hello, world"), false)))
			log("close " + errText(s.CloseChannel(control.ChannelStdin)))
			out, err := readAll(ctx, s, control.ChannelStdout)
			log(fmt.Sprintf("stdout %q %s", out, errText(err)))
			for {
				ev, err := s.RecvEvent(ctx)
				if err != nil {
					log("events " + errText(err))
					break
				}
				log(fmt.Sprintf("event %s %s", ev.Type, ev.Data))
			}
		}},
		{"export", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodFSExport, control.FSExportRequest{Path: "/data"})
			if err != nil {
				log(errText(err))
				return
			}
			defer s.Close()
			var resp control.FSExportResponse
			log("response " + errText(s.WaitResponse(ctx, &resp)) + " " + jsonText(resp))
			out, err := readAll(ctx, s, control.ChannelGeneric)
			sum := sha256.Sum256(out)
			log(fmt.Sprintf("data %d %x %s", len(out), sum[:8], errText(err)))
		}},
		{"export-zstd", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodFSExport, control.FSExportRequest{Path: "/z", Compress: true})
			if err != nil {
				log(errText(err))
				return
			}
			defer s.Close()
			log("response " + errText(s.WaitResponse(ctx, nil)))
			out, err := readAll(ctx, s, control.ChannelGeneric)
			sum := sha256.Sum256(out)
			log(fmt.Sprintf("data %d %x %s", len(out), sum[:8], errText(err)))
		}},
		{"import-zstd", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodFSImport, control.FSImportRequest{DestPath: "/in", Compress: true})
			if err != nil {
				log(errText(err))
				return
			}
			defer s.Close()
			log("write " + errText(s.WriteData(ctx, control.ChannelGeneric, Compressible(300000), true)))
			log("close " + errText(s.CloseChannel(control.ChannelGeneric)))
			var out map[string]any
			err = s.WaitResponse(ctx, &out)
			log("response " + errText(err) + " " + jsonText(out))
		}},
		{"events", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodEvents, control.EventsRequest{Filters: []string{"type=port"}})
			if err != nil {
				log(errText(err))
				return
			}
			defer s.Close()
			log("response " + errText(s.WaitResponse(ctx, nil)))
			for {
				ev, err := s.RecvEvent(ctx)
				if err != nil {
					log("events " + errText(err))
					break
				}
				log(fmt.Sprintf("event %s %s", ev.Type, ev.Data))
			}
		}},
		{"resource", func(c *control.Client, log func(string)) {
			mem, tx := int64(1<<30), uint64(1000000)
			var out control.ResourceUpdateRequest
			err := c.Call(ctx, control.MethodResourceUpdate, control.ResourceUpdateRequest{MemoryBytes: &mem, NetTXBPS: &tx, Tuning: map[string]string{"z": "1", "a": "<b>"}}, &out)
			log(errText(err) + " " + jsonText(out))
		}},
		{"conn-ping", func(c *control.Client, log func(string)) {
			log(errText(c.Ping(ctx)))
		}},
		{"cancel", func(c *control.Client, log func(string)) {
			s, err := c.OpenStream(ctx, control.MethodProcList, nil)
			if err != nil {
				log(errText(err))
				return
			}
			s.Cancel(control.NewError(control.CodeBusy, "stop"))
			rel.waitS(2)
			log("canceled")
		}},
		{"client-info", func(c *control.Client, log func(string)) {
			log(fmt.Sprintf("sandbox %s network %s max %d qos %v scm %v caps %d debug %v", c.SandboxID(), c.Network(), c.MaxFrameBytes(), c.HasFeature(control.FeatureNetQoS), c.HasFeature("scm_rights"), len(c.Capabilities()), c.HasCapability("debug")))
		}},
	}
	for _, sc := range scenarios {
		go rel.serveOne()
		var results []string
		log := func(s string) { results = append(results, "R "+s) }
		c, err := control.Dial(ctx, control.DialOptions{Endpoint: relPath, Token: "tok", ClientName: "gvxctl-test"})
		if err != nil {
			return fmt.Errorf("%s: dial: %w", sc.name, err)
		}
		sc.run(c, log)
		c.Close()
		rel.waitDone()
		cl, sl := rel.take()
		fmt.Fprintf(w, "== %s\n", sc.name)
		for _, l := range append(append(results, cl...), sl...) {
			fmt.Fprintln(w, l)
		}
	}

	// Raw scenarios talk to the server socket directly.
	hello := func(version int, token string) []byte {
		b, _ := json.Marshal(control.HelloRequest{Version: version, Token: token, Client: "raw"})
		return b
	}
	frame := func(t control.FrameType, flags control.FrameFlags, id uint32, payload []byte) []byte {
		var buf bytes.Buffer
		control.WriteFrame(&buf, control.Frame{Type: t, Flags: flags, StreamID: id, Payload: payload}, control.AbsoluteMaxFrameBytes)
		return buf.Bytes()
	}
	pre := []byte(control.Preface)
	raws := []struct {
		name   string
		legacy bool
		data   [][]byte
	}{
		{"legacy-ok", true, [][]byte{[]byte(`{"dir":"/ck","leave_running":true,"token":"tok"}` + "\n")}},
		{"legacy-fail", true, [][]byte{[]byte(`{"dir":"fail","token":"tok"}`)}},
		{"legacy-bad-token", true, [][]byte{[]byte(`{"dir":"/ck","token":"nope"}`)}},
		{"legacy-bad-json", true, [][]byte{[]byte(`{"dir":5,"token":"tok"}`)}},
		{"legacy-truncated", true, [][]byte{[]byte(`{"dir":"/ck",`)}},
		{"hello-bad-version", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(1, "tok"))}},
		{"hello-bad-token", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "wrong"))}},
		{"hello-bad-json", false, [][]byte{pre, frame(control.FrameHello, 0, 0, []byte(`{"version":"2"}`))}},
		{"hello-wrong-type", false, [][]byte{pre, frame(control.FramePing, 0, 0, hello(2, "tok"))}},
		{"bad-preface", false, [][]byte{[]byte("GVX9"), frame(control.FrameHello, 0, 0, hello(2, "tok"))}},
		{"garbage", false, [][]byte{[]byte("xyz")}},
		{"request-bad-json", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(control.FrameRequest, 0, 1, []byte("{"))}},
		{"unknown-frame", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(0x0f, 0, 1, nil)}},
		{"bad-window", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(control.FrameWindowUpdate, 0, 1, []byte{0, 0, 0, 0})}},
		{"request-stream-zero", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(control.FrameRequest, 0, 0, []byte(`{"method":"system.ping"}`))}},
		{"unexpected-fds", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(control.FrameRequest, control.FlagHasFDs, 1, []byte(`{"method":"system.ping"}`))}},
		{"ping-and-request", false, [][]byte{pre, frame(control.FrameHello, 0, 0, hello(2, "tok")), frame(control.FramePing, 0, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})}},
	}
	for _, rs := range raws {
		fmt.Fprintf(w, "== raw %s\n", rs.name)
		nc, err := net.Dial("unix", srvPath)
		if err != nil {
			return err
		}
		for _, d := range rs.data {
			fmt.Fprintf(w, "W %x\n", d)
			nc.Write(d)
		}
		if rs.name == "ping-and-request" {
			// Read the hello reply and the pong, then close.
			br := bufio.NewReader(nc)
			for i := 0; i < 2; i++ {
				line, err := readFrameText(br)
				if err != nil {
					break
				}
				fmt.Fprintf(w, "S %s\n", line)
			}
			nc.Close()
			continue
		}
		if uc, ok := nc.(*net.UnixConn); ok {
			uc.CloseWrite()
		}
		br := bufio.NewReader(nc)
		if rs.legacy {
			all, _ := io.ReadAll(br)
			fmt.Fprintf(w, "L %q\n", all)
		} else {
			for {
				line, err := readFrameText(br)
				if err != nil {
					fmt.Fprintf(w, "E %s\n", eofText(err))
					break
				}
				fmt.Fprintf(w, "S %s\n", line)
			}
		}
		nc.Close()
	}

	// GOAWAY: an idle client sees GOAWAY and then the close.
	go rel.serveOne()
	c, err := control.Dial(ctx, control.DialOptions{Endpoint: relPath, Token: "tok", ClientName: "gvxctl-test"})
	if err != nil {
		return fmt.Errorf("goaway: dial: %w", err)
	}
	pingErr := c.Ping(ctx)
	shutdownDone := make(chan error, 1)
	go func() {
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		shutdownDone <- server.Shutdown(sctx)
	}()
	<-c.Done()
	shutErr := <-shutdownDone
	c.Close()
	rel.waitDone()
	cl, sl := rel.take()
	fmt.Fprintf(w, "== goaway\nR ping %s\nR shutdown %s\n", errText(pingErr), errText(shutErr))
	for _, l := range append(cl, sl...) {
		fmt.Fprintln(w, l)
	}
	return nil
}

func eofText(err error) string {
	if errors.Is(err, io.EOF) {
		return "EOF"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected EOF"
	}
	return "reset"
}

func readFrameText(br *bufio.Reader) (string, error) {
	var hdr [control.FrameHeaderSize]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", err
	}
	payload := make([]byte, binary.BigEndian.Uint32(hdr[8:]))
	if _, err := io.ReadFull(br, payload); err != nil {
		return "", err
	}
	return FrameText(hdr[:], payload), nil
}

// FDScenario passes a pipe descriptor with a request on a server that
// allows SCM_RIGHTS (Linux and macOS).
func FDScenario(w io.Writer, dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	path := filepath.Join(dir, "fd.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	server := control.NewServer(ln, control.ServerConfig{SandboxID: "sb-fd", Capabilities: ServerCaps(), AllowFDs: true, Handler: Handler{}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx)
	defer server.Close()
	c, err := control.Dial(ctx, control.DialOptions{Endpoint: "unix://" + path, ClientName: "fd"})
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Fprintf(w, "== fds\nR scm %v\n", c.HasFeature("scm_rights"))
	r, wr, err := pipeFDs()
	if err != nil {
		return err
	}
	writeFD(wr, []byte("fd-data"))
	closeFD(wr)
	s, err := c.OpenStream(ctx, control.MethodFSImport, nil, r)
	closeFD(r)
	if err != nil {
		fmt.Fprintf(w, "R open %s\n", errText(err))
		return nil
	}
	s.WriteData(ctx, control.ChannelGeneric, []byte("data+"), false)
	s.CloseChannel(control.ChannelGeneric)
	var out map[string]any
	err = s.WaitResponse(ctx, &out)
	s.Close()
	fmt.Fprintf(w, "R response %s %s\n", errText(err), jsonText(out))
	return nil
}

// Errno writes HostErrorToLinuxErrno for host errors on this OS.
func Errno(w io.Writer) {
	fmt.Fprintf(w, "nil %d\n", control.HostErrorToLinuxErrno(nil))
	fmt.Fprintf(w, "plain %d\n", control.HostErrorToLinuxErrno(errors.New("x")))
	fmt.Fprintf(w, "notexist %d\n", control.HostErrorToLinuxErrno(fmt.Errorf("wrap: %w", os.ErrNotExist)))
	fmt.Fprintf(w, "permission %d\n", control.HostErrorToLinuxErrno(os.ErrPermission))
	for _, n := range errnoCodes() {
		err := &os.PathError{Op: "open", Path: "x", Err: errnoOf(n)}
		fmt.Fprintf(w, "errno %d %d\n", n, control.HostErrorToLinuxErrno(err))
	}
}
