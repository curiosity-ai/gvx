package main

// Golden data for the metric server (runsc/metricserver, its
// containermetrics package, and runsc/cmd/metricserver): the Go
// runsc-metric-server binary serves a runtime root directory that holds the
// state files of several fake sandboxes. Live sandboxes point their control
// socket at a fake urpc server that answers Metrics.Export with scripted
// snapshots. The step sends HTTP requests over the server's Unix socket and
// records each response, canonicalized: the Date header goes, the body is
// de-chunked, times and the process start time are hidden, and lines whose
// order follows goroutine scheduling or allocation addresses are sorted. It
// also records the urpc calls and the server's exit after SIGTERM.
//
// Every line of metricserver.jsonl is an action the C# test replays in order
// (MetricserverGoldenTests): setup, reply, request, remove, signal, calls.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() { registerGolden("metricserver", goldenMetricServer) }

// msAction is one line of the golden file.
type msAction struct {
	Kind string `json:"kind"`
	// setup: the files to write under $TMP (with $TMP and $PID expanded),
	// and the server's arguments after argv[0].
	Files map[string]string `json:"files,omitempty"`
	Args  []string          `json:"args,omitempty"`
	// reply: a scripted reply of the fake urpc server on Sock; $NOW in JSON
	// becomes the current time when it is sent.
	Sock   string `json:"sock,omitempty"`
	Method string `json:"method,omitempty"`
	JSON   string `json:"json,omitempty"`
	// request: Raw is sent on a new connection (with $ROOT expanded), and
	// Resp is the canonical response stream. Pid marks a body that is the
	// server's PID.
	Name string `json:"name,omitempty"`
	Raw  string `json:"raw,omitempty"`
	Pid  bool   `json:"pid,omitempty"`
	// Len hides the Content-Length of a body whose times vary.
	Len bool `json:"len,omitempty"`
	Resp string `json:"resp,omitempty"`
	// remove: files under $TMP to delete.
	Remove []string `json:"remove,omitempty"`
	// calls: the urpc requests the fake server on Sock received, sorted.
	Calls []string `json:"calls,omitempty"`
	// exit: the server's exit status after SIGTERM, and whether its socket
	// and PID files remain.
	Exit       int  `json:"exit,omitempty"`
	SockExists bool `json:"sockExists,omitempty"`
	PidExists  bool `json:"pidExists,omitempty"`
}

// Placeholders for the PIDs of a live and of a dead process.
const (
	msLive = 999999001
	msDead = 999999002
)

const msCreatedAt = "2025-01-02T03:04:05.123456789Z"

func msSpec(version string, caps string, sub bool, nvproxy bool) string {
	ann := map[string]string{}
	if sub {
		ann["io.kubernetes.cri.container-type"] = "container"
	}
	if nvproxy {
		ann["dev.gvisor.internal.nvproxy"] = "true"
	}
	a, _ := json.Marshal(ann)
	uid := 0
	if sub {
		uid = 1000
	}
	return fmt.Sprintf(`{"ociVersion":%q,"process":{"user":{"uid":%d,"gid":0},"args":["/bin/true"],"cwd":"/","capabilities":%s},"root":{"path":"/"},"annotations":%s}`, version, uid, caps, a)
}

// msState is the JSON of a container state file.
func msState(id, sandboxID, status string, spec string, sandbox map[string]any) string {
	sb, _ := json.Marshal(sandbox)
	return fmt.Sprintf(`{"id":%q,"spec":%s,"bundleDir":"/bundle","createdAt":%q,"owner":"","consoleSocket":"","status":%q,"goferPid":0,"sandbox":%s,"compatCgroup":{"cgroup":null},"saver":{"RootDir":"$TMP/root","ID":{"sandboxId":%q,"containerId":%q}},"goferMountConfs":[]}`,
		id, spec, msCreatedAt, status, sb, sandboxID, id)
}

func msSandbox(id string, pid int, addr, ctl string, registered bool, extra map[string]any) map[string]any {
	s := map[string]any{
		"id": id, "podName": "", "namespace": "", "pid": pid, "netgoferPid": 0, "uid": 0, "gid": 0,
		"cgroup": map[string]any{"cgroup": nil}, "originalOomScoreAdj": 0,
		"metricMetadata": map[string]string{"version": "test", "platform": "systrap"},
		"metricServerAddress": addr, "controlSocketPath": ctl, "mountHints": nil, "fsRestore": false,
		"startTime": "0001-01-01T00:00:00Z", "noRootContainer": false,
	}
	if registered {
		s["registeredMetrics"] = json.RawMessage(`{"metrics":[` +
			`{"name":"/fake/counter","prometheus_name":"fake_counter","description":"A fake counter.","cumulative":true,"fields":[{"field_name":"kind","allowed_values":["a","b"]}]},` +
			`{"name":"/fake/gauge","prometheus_name":"fake_gauge","description":"A fake gauge."},` +
			`{"name":"/fake/big","prometheus_name":"fake_big","description":"A large value.","sync":true}` +
			`],"stages":["start"]}`)
	} else {
		s["registeredMetrics"] = nil
	}
	for k, v := range extra {
		s[k] = v
	}
	return s
}

func msReply(counterA, counterB, gauge int64, onlyCounter bool) string {
	m := func(name string, typ int, help string) string {
		return fmt.Sprintf(`{"name":%q,"type":%d,"help":%q}`, name, typ, help)
	}
	data := []string{
		fmt.Sprintf(`{"metric":%s,"labels":{"kind":"a"},"val":{"int":%d}}`, m("fake_counter", 2, "A fake counter."), counterA),
		fmt.Sprintf(`{"metric":%s,"labels":{"kind":"b"},"val":{"int":%d}}`, m("fake_counter", 2, "A fake counter."), counterB),
	}
	if !onlyCounter {
		data = append(data,
			fmt.Sprintf(`{"metric":%s,"val":{"int":%d}}`, m("fake_gauge", 1, "A fake gauge."), gauge),
			fmt.Sprintf(`{"metric":%s,"val":{"int":%d}}`, m("fake_big", 1, "A large value."), int64(1)<<40+gauge))
	}
	return `{"success":true,"err":"","result":{"snapshot":{"when":"$NOW","data":[` + strings.Join(data, ",") + `]}}}`
}

// msScenario returns the setup, replies, and requests. $LIVE and $DEAD are
// PIDs the harness fills in.
func msScenario() []msAction {
	caps := `{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_KILL"]}`
	subCaps := `{"effective":["CAP_NET_RAW"]}`
	addr := "%RUNTIME_ROOT%/ms.sock"
	files := map[string]string{
		"root/sbA_sandbox:sbA.state": msState("sbA", "sbA", "running", msSpec("1.0.0", caps, false, false),
			msSandbox("sbA", msLive, addr, "$TMP/ctlA.sock", true, map[string]any{"podName": "web-0", "namespace": "default"})),
		"root/cA2_sandbox:sbA.state": msState("cA2", "sbA", "running", msSpec("1.0.2", subCaps, true, true),
			msSandbox("sbA", msLive, addr, "$TMP/ctlA.sock", true, map[string]any{"podName": "web-0", "namespace": "default"})),
		"root/sbB_sandbox:sbB.state": msState("sbB", "sbB", "created", msSpec("1.0.0", `{}`, false, false),
			msSandbox("sbB", msLive, addr, "", false, nil)),
		"root/sbC_sandbox:sbC.state": msState("sbC", "sbC", "running", msSpec("1.0.0", caps, false, false),
			msSandbox("sbC", msLive, "/elsewhere.sock", "", true, nil)),
		"root/sbD_sandbox:sbD.state": msState("sbD", "sbD", "running", msSpec("1.0.0", caps, false, false),
			msSandbox("sbD", msDead, addr, "", true, nil)),
		"root/sbE_sandbox:sbE.state": msState("sbE", "sbE", "running", msSpec("1.0.0", `{"permitted":["CAP_SYS_ADMIN"]}`, false, false),
			msSandbox("sbE", msLive, addr, "$TMP/missing.sock", true, nil)),
		"root/sbF_sandbox:sbF.state": msState("sbF", "sbF", "stopped", msSpec("1.0.0", caps, false, false),
			msSandbox("sbF", msDead, addr, "", false, map[string]any{"checkpointed": true})),
	}
	acts := []msAction{{
		Kind:  "setup",
		Files: files,
		Args:  []string{"--root=$TMP/root", "--metric-server=" + addr, "metric-server", "--pid-file=$TMP/ms.pid", "--exporter-prefix=test_"},
	}}
	for _, r := range []string{msReply(5, 1, 3, false), msReply(7, 1, 0, true), msReply(9, 2, 4, false)} {
		acts = append(acts, msAction{Kind: "reply", Sock: "ctlA.sock", Method: "Metrics.Export", JSON: r})
	}
	get := func(name, target string, extra ...string) msAction {
		h := "Host: ms\r\nConnection: close\r\n"
		return msAction{Kind: "request", Name: name, Raw: "GET " + target + " HTTP/1.1\r\n" + h + strings.Join(extra, "") + "\r\n"}
	}
	metrics := func(name, target string) msAction {
		a := get(name, target)
		a.Len = true
		return a
	}
	acts = append(acts,
		get("index", "/"),
		get("not-found", "/nope"),
		get("profile-hidden", "/runsc-metrics/profile-cpu"),
		get("health", "/runsc-metrics/healthcheck?root=$ROOT"),
		get("health-wrong-root", "/runsc-metrics/healthcheck?root=/wrong"),
		get("health-bad-escape", "/runsc-metrics/healthcheck?root=%zz"),
		get("health-semicolon", "/runsc-metrics/healthcheck?a=1;b=2&root=$ROOT"),
		msAction{Kind: "request", Name: "pid", Raw: "GET /runsc-metrics/pid HTTP/1.1\r\nHost: ms\r\nConnection: close\r\n\r\n", Pid: true},
		metrics("metrics", "/metrics"),
		get("metrics-bad-filter", "/metrics?runsc-sandbox-metrics-filter=%28"),
		get("metrics-bad-cap-filter", "/metrics?runsc-capability-filter=%5B"),
		metrics("metrics-filtered", "/metrics?runsc-sandbox-metrics-filter=%5Efake_counter&runsc-capability-filter=KILL"),
		metrics("metrics-escaped-query", "/metrics%3Frunsc-capability-filter=CAP_CHOWN"),
		get("redirect", "/a/../runsc-metrics/healthcheck?root=x"),
		msAction{Kind: "request", Name: "garbage", Raw: "GARBAGE\r\n\r\n"},
		msAction{Kind: "request", Name: "no-host", Raw: "GET / HTTP/1.1\r\n\r\n"},
		msAction{Kind: "request", Name: "http10", Raw: "GET /runsc-metrics/healthcheck?root=$ROOT HTTP/1.0\r\n\r\n"},
		msAction{Kind: "request", Name: "keep-alive", Raw: "GET /runsc-metrics/healthcheck?root=$ROOT HTTP/1.1\r\nHost: ms\r\n\r\nPOST /nope HTTP/1.1\r\nHost: ms\r\nContent-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\nHost: ms\r\nConnection: close\r\n\r\n"},
		msAction{Kind: "remove", Remove: []string{"root/sbA_sandbox:sbA.state", "root/cA2_sandbox:sbA.state"}},
		metrics("metrics-after-remove", "/metrics"),
		msAction{Kind: "signal"},
	)
	return acts
}

var (
	msTakenAt    = regexp.MustCompile(` taken at [^:]*(:[0-9]{2}){2}[^:]*:`)
	msTrailingTS = regexp.MustCompile(` [0-9]+$`)
	msTakenAt1   = regexp.MustCompile(` taken at .*\.$`)
)

// msCanonical canonicalizes a stream of HTTP responses. The C# test has a
// twin (MetricserverGoldenTests.Canonical).
func msCanonical(raw []byte, tmp string, pid int, hideLen bool) (string, error) {
	r := bufio.NewReader(bytes.NewReader(raw))
	var out strings.Builder
	for {
		status, err := r.ReadString('\n')
		if err == io.EOF && status == "" {
			return out.String(), nil
		}
		if err != nil {
			out.WriteString("TRUNCATED " + status)
			return out.String(), nil
		}
		out.WriteString(strings.TrimRight(status, "\r\n") + "\n")
		length := -1
		chunked := false
		for {
			h, err := r.ReadString('\n')
			if err != nil {
				return "", fmt.Errorf("truncated headers: %q", raw)
			}
			h = strings.TrimRight(h, "\r\n")
			if h == "" {
				break
			}
			if strings.HasPrefix(h, "Date: ") {
				continue
			}
			if v, ok := strings.CutPrefix(h, "Content-Length: "); ok {
				length, _ = strconv.Atoi(v)
				if pid != 0 || hideLen {
					h = "Content-Length: LEN"
				}
			}
			if h == "Transfer-Encoding: chunked" {
				chunked = true
			}
			out.WriteString(h + "\n")
		}
		var body []byte
		switch {
		case chunked:
			for {
				sz, err := r.ReadString('\n')
				if err != nil {
					return "", errors.New("truncated chunk size")
				}
				n, err := strconv.ParseInt(strings.TrimRight(sz, "\r\n"), 16, 64)
				if err != nil {
					return "", err
				}
				if n == 0 {
					r.ReadString('\n')
					break
				}
				b := make([]byte, n+2)
				if _, err := io.ReadFull(r, b); err != nil {
					return "", err
				}
				body = append(body, b[:n]...)
			}
		case length >= 0:
			body = make([]byte, length)
			if _, err := io.ReadFull(r, body); err != nil {
				return "", err
			}
		default:
			body, _ = io.ReadAll(r)
		}
		s := strings.ReplaceAll(string(body), tmp, "$TMP")
		if pid != 0 {
			s = strings.ReplaceAll(s, strconv.Itoa(pid), "$PID")
		}
		out.WriteString("\n" + msCanonicalBody(s) + "\n")
	}
}

// msCanonicalBody hides times and sorts the lines whose order is not fixed.
func msCanonicalBody(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	var run []string
	runKind := 0
	flush := func() {
		sort.Strings(run)
		out = append(out, run...)
		run = nil
	}
	for _, l := range lines {
		kind := 0
		switch {
		case strings.HasPrefix(l, "#   - Snapshot with "):
			l = msTakenAt.ReplaceAllString(l, " taken at T:")
			kind = 1
		case strings.HasPrefix(l, "# Writing data from snapshot containing "):
			l = msTakenAt1.ReplaceAllString(l, " taken at T.")
		case l != "" && !strings.HasPrefix(l, "#") && strings.Contains(l, " "):
			l = msTrailingTS.ReplaceAllString(l, " TS")
			if strings.HasPrefix(l, "process_start_time_seconds ") {
				l = "process_start_time_seconds X TS"
			}
			kind = 2
		}
		if kind != runKind {
			flush()
			runKind = kind
		}
		if kind == 0 {
			out = append(out, l)
		} else {
			run = append(run, l)
		}
	}
	flush()
	return strings.Join(out, "\n")
}

// msFakeServer is a urpc server that records requests and answers with
// scripted replies, filling in $NOW.
type msFakeServer struct {
	l       *net.UnixListener
	mu      sync.Mutex
	calls   []string
	replies map[string][]string
	wg      sync.WaitGroup
}

func newMSFakeServer(path string) (*msFakeServer, error) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	s := &msFakeServer{l: l, replies: map[string][]string{}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(c)
			}()
		}
	}()
	return s, nil
}

func (s *msFakeServer) serve(c *net.UnixConn) {
	defer c.Close()
	for {
		var msg []byte
		buf := make([]byte, 1<<16)
		for {
			n, err := c.Read(buf)
			if n == 0 || err != nil {
				return
			}
			msg = append(msg, buf[:n]...)
			if json.Valid(msg) {
				break
			}
		}
		var req struct {
			Method string          `json:"method"`
			Arg    json.RawMessage `json:"arg"`
		}
		if err := json.Unmarshal(msg, &req); err != nil {
			return
		}
		s.mu.Lock()
		s.calls = append(s.calls, req.Method+" "+string(req.Arg))
		reply := `{"success":false,"err":"no scripted reply","result":null}`
		if q := s.replies[req.Method]; len(q) > 0 {
			reply = q[0]
			s.replies[req.Method] = q[1:]
		}
		s.mu.Unlock()
		reply = strings.ReplaceAll(reply, "$NOW", time.Now().UTC().Format(time.RFC3339Nano))
		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
	}
}

func (s *msFakeServer) done() []string {
	s.l.Close()
	s.wg.Wait()
	sort.Strings(s.calls)
	return s.calls
}

func goldenMetricServer(dir string) error {
	work, err := os.MkdirTemp("", "metricserver_build_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	bin := filepath.Join(work, "bin")
	if err := nestedGoBuild(work, bin, map[string]string{"runsc-metric-server": "z.gfire.dev/gvx/runsc/cmd/metricserver"}); err != nil {
		return err
	}
	var first []byte
	for run := 0; run < 2; run++ {
		out, err := runMetricServerScenario(filepath.Join(bin, "runsc-metric-server"))
		if err != nil {
			return err
		}
		if run == 1 && !bytes.Equal(out, first) {
			return fmt.Errorf("metricserver: two runs differ:\n%s\n---\n%s", first, out)
		}
		first = out
	}
	return os.WriteFile(filepath.Join(dir, "metricserver.jsonl"), first, 0o644)
}

// msTmpDir makes a scratch directory whose path length does not vary, so
// lengths in responses do not either.
func msTmpDir() (string, error) {
	for {
		d := fmt.Sprintf("/tmp/gvx-ms-%08x", rand.Uint32())
		if err := os.Mkdir(d, 0o755); err == nil {
			return d, nil
		} else if !os.IsExist(err) {
			return "", err
		}
	}
}

func runMetricServerScenario(binPath string) ([]byte, error) {
	tmp, err := msTmpDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Mkdir(filepath.Join(tmp, "root"), 0o711); err != nil {
		return nil, err
	}
	live := exec.Command("sleep", "1000")
	if err := live.Start(); err != nil {
		return nil, err
	}
	defer func() {
		live.Process.Kill()
		live.Wait()
	}()
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		return nil, err
	}
	expand := func(s string) string {
		s = strings.ReplaceAll(s, strconv.Itoa(msLive), strconv.Itoa(live.Process.Pid))
		s = strings.ReplaceAll(s, strconv.Itoa(msDead), strconv.Itoa(dead.Process.Pid))
		s = strings.ReplaceAll(s, "$ROOT", tmp+"/root")
		return strings.ReplaceAll(s, "$TMP", tmp)
	}
	var out bytes.Buffer
	emit := func(a msAction) {
		b, _ := json.Marshal(a)
		out.Write(b)
		out.WriteByte('\n')
	}
	fakes := map[string]*msFakeServer{}
	var srv *exec.Cmd
	var srvErr bytes.Buffer
	for _, a := range msScenario() {
		switch a.Kind {
		case "setup":
			for name, content := range a.Files {
				if err := os.WriteFile(filepath.Join(tmp, name), []byte(expand(content)), 0o644); err != nil {
					return nil, err
				}
			}
			emit(a)
		case "reply":
			f := fakes[a.Sock]
			if f == nil {
				if f, err = newMSFakeServer(filepath.Join(tmp, a.Sock)); err != nil {
					return nil, err
				}
				fakes[a.Sock] = f
			}
			f.replies[a.Method] = append(f.replies[a.Method], a.JSON)
			emit(a)
		case "request":
			if srv == nil {
				var sargs []string
				for _, x := range msScenario()[0].Args {
					sargs = append(sargs, expand(x))
				}
				srv = exec.Command(binPath, sargs...)
				srv.Env = []string{"PATH=/usr/bin:/bin"}
				srv.Stderr = &srvErr
				srv.WaitDelay = time.Minute
				if err := srv.Start(); err != nil {
					return nil, err
				}
				for i := 0; ; i++ {
					if _, err := os.Stat(filepath.Join(tmp, "ms.pid")); err == nil {
						break
					}
					if i > 500 {
						srv.Process.Kill()
						srv.Wait()
						return nil, fmt.Errorf("metric server did not start: %s", srvErr.String())
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			c, err := net.Dial("unix", filepath.Join(tmp, "root", "ms.sock"))
			if err != nil {
				return nil, err
			}
			c.SetDeadline(time.Now().Add(time.Minute))
			if _, err := c.Write([]byte(expand(a.Raw))); err != nil {
				c.Close()
				return nil, err
			}
			raw, err := io.ReadAll(c)
			c.Close()
			if err != nil {
				return nil, err
			}
			pid := 0
			if a.Pid {
				pid = srv.Process.Pid
			}
			if a.Resp, err = msCanonical(raw, tmp, pid, a.Len); err != nil {
				return nil, fmt.Errorf("%s: %v", a.Name, err)
			}
			emit(a)
		case "remove":
			for _, f := range a.Remove {
				if err := os.Remove(filepath.Join(tmp, f)); err != nil {
					return nil, err
				}
			}
			emit(a)
		case "signal":
			emit(a)
			srv.Process.Signal(syscall.SIGTERM)
			err := srv.Wait()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				return nil, err
			}
			if d := os.Getenv("GVX_MS_DEBUG"); d != "" {
				os.WriteFile(d, srvErr.Bytes(), 0o644)
			}
			_, sockErr := os.Stat(filepath.Join(tmp, "root", "ms.sock"))
			_, pidErr := os.Stat(filepath.Join(tmp, "ms.pid"))
			emit(msAction{Kind: "exit", Exit: code, SockExists: sockErr == nil, PidExists: pidErr == nil})
		}
	}
	names := make([]string, 0, len(fakes))
	for n := range fakes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		calls := fakes[n].done()
		for i := range calls {
			calls[i] = strings.ReplaceAll(calls[i], tmp, "$TMP")
		}
		emit(msAction{Kind: "calls", Sock: n, Calls: calls})
	}
	return out.Bytes(), nil
}

// nestedGoBuild builds each package of bins (output name to import path)
// into dir, in a nested module that replaces z.gfire.dev/gvx with the tree.
func nestedGoBuild(tmp, dir string, bins map[string]string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/nestedbuild\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	modDir := filepath.Join(tmp, "mod")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.sum"), sum, 0o644); err != nil {
		return err
	}
	names := make([]string, 0, len(bins))
	for n := range bins {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, n), bins[n])
		cmd.WaitDelay = time.Minute
		cmd.Dir = modDir
		cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := runNested(cmd); err != nil {
			return fmt.Errorf("building %s: %v: %s", n, err, stderr.String())
		}
	}
	return nil
}
