package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	pb "z.gfire.dev/gvx/pkg/sentry/seccheck/points/points_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/seccheck/sinks/null"
	_ "z.gfire.dev/gvx/pkg/sentry/seccheck/sinks/remote"
)

func init() { registerGolden("seccheck", goldenSeccheck) }

// goldenSeccheck writes the golden files of pkg/sentry/seccheck and its sinks.
//
// points_<arch>.txt: one registered point per line, sorted by ID:
//
//	<id> <name> <optional fields> <context fields>
//
// Field lists are "name:id,..." or "-". amd64 comes from the real registry.
// arm64 cannot be built on this host, so the oracle parses metadata_arm64.go
// and applies the same registration rules; the same parse of
// metadata_amd64.go must reproduce the real amd64 registry exactly.
//
// fieldmask.txt: "<op> <field> <contains bits 0..69> <empty>" lines, where op
// is a (Add), r (Remove), or m (MakeFieldMask of the comma list in field).
//
// config.txt: trace session scripts. See seccheckConfigScripts.
//
// setup.txt: remote sink handshakes. See seccheckSetupCases.
//
// frames.txt: framed points the remote sink writes. See seccheckFrames.
//
// durations.txt: "<hex input> <ns>|err <hex message>" for time.ParseDuration,
// which the remote sink uses for its backoff options.
func goldenSeccheck(dir string) error {
	seccheck.Initialize()
	real := seccheckRealPoints()
	parsedAmd64, err := seccheckParseArch("amd64", real)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(parsedAmd64, real) {
		return fmt.Errorf("parsed amd64 points differ from the real registry")
	}
	parsedArm64, err := seccheckParseArch("arm64", real)
	if err != nil {
		return err
	}
	for arch, pts := range map[string][]seccheck.PointDesc{"amd64": real, "arm64": parsedArm64} {
		if err := createText(filepath.Join(dir, "points_"+arch+".txt"), func(w *bufio.Writer) {
			for _, p := range pts {
				fmt.Fprintf(w, "%d %s %s %s\n", p.ID, p.Name, seccheckFieldList(p.OptionalFields), seccheckFieldList(p.ContextFields))
			}
		}); err != nil {
			return err
		}
	}
	if err := createText(filepath.Join(dir, "fieldmask.txt"), seccheckFieldMasks); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "config.txt"), seccheckConfigScripts); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "durations.txt"), seccheckDurations); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "hashcache.txt"), seccheckHashCache); err != nil {
		return err
	}
	var setupErr error
	if err := createText(filepath.Join(dir, "setup.txt"), func(w *bufio.Writer) { setupErr = seccheckSetupCases(w) }); err != nil {
		return err
	}
	if setupErr != nil {
		return setupErr
	}
	var frameErr error
	if err := createText(filepath.Join(dir, "frames.txt"), func(w *bufio.Writer) { frameErr = seccheckFrames(w) }); err != nil {
		return err
	}
	return frameErr
}

func seccheckRealPoints() []seccheck.PointDesc {
	var pts []seccheck.PointDesc
	for _, p := range seccheck.Points {
		pts = append(pts, p)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].ID < pts[j].ID })
	return pts
}

func seccheckFieldList(fs []seccheck.FieldDesc) string {
	if len(fs) == 0 {
		return "-"
	}
	var parts []string
	for _, f := range fs {
		parts = append(parts, fmt.Sprintf("%s:%d", f.Name, f.ID))
	}
	return strings.Join(parts, ",")
}

// seccheckParseArch rebuilds the registry for arch from metadata_<arch>.go.
// Arch-independent points come from the real registry.
func seccheckParseArch(arch string, real []seccheck.PointDesc) ([]seccheck.PointDesc, error) {
	file := filepath.Join("..", ".references", "pkg", "sentry", "seccheck", "metadata_"+arch+".go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return nil, err
	}
	fieldIDs := map[string]seccheck.Field{
		"FieldSyscallPath":       seccheck.FieldSyscallPath,
		"FieldSyscallExecveEnvv": seccheck.FieldSyscallExecveEnvv,
	}
	var defaultCtx []seccheck.FieldDesc
	var pts []seccheck.PointDesc
	for _, p := range real {
		if p.Name == "sentry/clone" {
			defaultCtx = p.ContextFields
		}
		if !strings.HasPrefix(p.Name, "syscall/") {
			pts = append(pts, p)
		}
	}
	lastSyscall := -1
	var perr error
	add := func(typ seccheck.SyscallType, sysno uintptr, name string, opt []seccheck.FieldDesc) {
		for i, suffix := range []string{"enter", "exit"} {
			pts = append(pts, seccheck.PointDesc{
				ID:             seccheck.GetPointForSyscall(typ+seccheck.SyscallType(i), sysno),
				Name:           path.Join("syscall", name, suffix),
				OptionalFields: opt,
				ContextFields:  defaultCtx,
			})
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if len(n.Names) == 1 && n.Names[0].Name == "lastSyscallInTable" {
				v, err := strconv.Atoi(n.Values[0].(*ast.BasicLit).Value)
				if err != nil {
					perr = err
				}
				lastSyscall = v
			}
		case *ast.CallExpr:
			id, ok := n.Fun.(*ast.Ident)
			if !ok || id.Name != "addSyscallPoint" {
				return true
			}
			sysno, err := strconv.Atoi(n.Args[0].(*ast.BasicLit).Value)
			if err != nil {
				perr = err
				return false
			}
			name, err := strconv.Unquote(n.Args[1].(*ast.BasicLit).Value)
			if err != nil {
				perr = err
				return false
			}
			var opt []seccheck.FieldDesc
			if lit, ok := n.Args[2].(*ast.CompositeLit); ok {
				for _, e := range lit.Elts {
					var fd seccheck.FieldDesc
					for _, kv := range e.(*ast.CompositeLit).Elts {
						kv := kv.(*ast.KeyValueExpr)
						switch kv.Key.(*ast.Ident).Name {
						case "ID":
							v, ok := fieldIDs[kv.Value.(*ast.Ident).Name]
							if !ok {
								perr = fmt.Errorf("unknown field %s", kv.Value.(*ast.Ident).Name)
							}
							fd.ID = v
						case "Name":
							fd.Name, _ = strconv.Unquote(kv.Value.(*ast.BasicLit).Value)
						}
					}
					opt = append(opt, fd)
				}
			}
			add(seccheck.SyscallEnter, uintptr(sysno), name, opt)
			return false
		}
		return true
	})
	if perr != nil {
		return nil, perr
	}
	if lastSyscall < 0 {
		return nil, fmt.Errorf("%s: lastSyscallInTable not found", file)
	}
	for i := 0; i <= lastSyscall; i++ {
		add(seccheck.SyscallRawEnter, uintptr(i), fmt.Sprintf("sysno/%d", i), nil)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].ID < pts[j].ID })
	return pts, nil
}

func seccheckMaskBits(m *seccheck.FieldMask) string {
	var b strings.Builder
	for f := seccheck.Field(0); f < 70; f++ {
		if m.Contains(f) {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

func seccheckFieldMasks(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(71, 72))
	var m seccheck.FieldMask
	for i := 0; i < 400; i++ {
		f := seccheck.Field(r.IntN(70))
		if r.IntN(8) == 0 {
			f = seccheck.Field(r.Uint64())
		}
		switch r.IntN(5) {
		case 0, 1, 2:
			m.Add(f)
			fmt.Fprintf(w, "a %d %s %t\n", f, seccheckMaskBits(&m), m.Empty())
		case 3:
			m.Remove(f)
			fmt.Fprintf(w, "r %d %s %t\n", f, seccheckMaskBits(&m), m.Empty())
		default:
			var fs []seccheck.Field
			var parts []string
			for j := r.IntN(4); j > 0; j-- {
				g := seccheck.Field(r.IntN(70))
				fs = append(fs, g)
				parts = append(parts, fmt.Sprint(g))
			}
			mm := seccheck.MakeFieldMask(fs...)
			if len(parts) == 0 {
				parts = []string{"-"}
			}
			fmt.Fprintf(w, "m %s %s %t\n", strings.Join(parts, ","), seccheckMaskBits(&mm), mm.Empty())
		}
	}
}

// seccheckConfigScripts runs trace session scripts against the global state.
//
// Each script starts with "script <name>" and ends with "end". Steps:
//
//	create <force> <fd> <hex json>   decode json as runsc does, then Create
//	delete <hex name>                Delete
//	setup <hex json>                 decode a []SinkConfig and run SetupSinks
//
// Result lines after a create step:
//
//	decode error                     encoding/json rejected the input
//	decoded <dump>                   the decoded SessionConfig (seccheckDumpConfig)
//	result ok|<hex error>
//	state <dump>                     seccheckDumpState
//
// After delete: "result ok|<hex error>" and a state line. After setup:
// "result ok <n> <nil flags>|<hex error>". With fd=1, every sink named
// "remote" gets an endpoint FD before Create. Scripts end with a reset.
func seccheckConfigScripts(w *bufio.Writer) {
	type step struct {
		op    string
		force bool
		fd    bool
		arg   string
	}
	c := func(js string) step { return step{op: "create", arg: js} }
	cf := func(js string) step { return step{op: "create", force: true, arg: js} }
	cfd := func(js string) step { return step{op: "create", fd: true, arg: js} }
	del := func(name string) step { return step{op: "delete", arg: name} }
	setup := func(js string) step { return step{op: "setup", arg: js} }
	scripts := []struct {
		name  string
		steps []step
	}{
		{"empty", []step{c(`{"name":"Default"}`)}},
		{"null-sink", []step{c(`{"name":"Default","points":[{"name":"sentry/clone","context_fields":["time","container_id"]},{"name":"container/start","optional_fields":["env"],"context_fields":["cwd"]}],"sinks":[{"name":"null"}]}`)}},
		{"all-generic", []step{c(`{"name":"Default","points":[{"name":"sentry/clone"},{"name":"sentry/execve","optional_fields":["binary_info","binary_sha256","binary_sha1","fd_info","pipe_proc_info"]},{"name":"sentry/exit_notify_parent","context_fields":["time","thread_id","task_start_time","group_id","thread_group_start_time","container_id","credentials","process_name","parent_thread_group_id"]},{"name":"sentry/task_exit"},{"name":"sentry/mmap"},{"name":"container/start"}],"sinks":[{"name":"null"},{"name":"null"}]}`)}},
		{"syscalls", []step{c(`{"name":"Default","points":[{"name":"syscall/openat/enter","optional_fields":["fd_path"],"context_fields":["is_exec_session"]},{"name":"syscall/openat/exit"},{"name":"syscall/sysno/0/enter"},{"name":"syscall/sysno/471/exit"},{"name":"syscall/execveat/enter","optional_fields":["envv","fd_path"]}],"sinks":[{"name":"null"}]}`)}},
		{"no-sinks", []step{c(`{"name":"Default","points":[{"name":"sentry/clone"}]}`)}},
		{"missing-point", []step{c(`{"name":"Default","points":[{"name":"sentry/nope"}],"sinks":[{"name":"null"}]}`)}},
		{"ignore-missing-point", []step{c(`{"name":"Default","ignore_missing":true,"points":[{"name":"sentry/nope"},{"name":"sentry/clone","optional_fields":["x"],"context_fields":["time","bogus","cwd"]}],"sinks":[{"name":"null"}]}`)}},
		{"missing-optional", []step{c(`{"name":"Default","points":[{"name":"sentry/clone","optional_fields":["env"]}],"sinks":[{"name":"null"}]}`)}},
		{"missing-context", []step{c(`{"name":"Default","points":[{"name":"sentry/exit_notify_parent","context_fields":["cwd"]}],"sinks":[{"name":"null"}]}`)}},
		{"missing-sink", []step{c(`{"name":"Default","points":[{"name":"sentry/clone"}],"sinks":[{"name":"null"},{"name":"nope"}]}`)}},
		{"not-default", []step{c(`{"name":"other","sinks":[{"name":"null"}]}`)}},
		{"duplicate", []step{c(`{"name":"Default","sinks":[{"name":"null"}]}`), c(`{"name":"Default"}`), cf(`{"name":"Default","points":[{"name":"sentry/mmap"}],"sinks":[{"name":"null"}]}`)}},
		{"force-other", []step{c(`{"name":"Default","sinks":[{"name":"null"}]}`), cf(`{"name":"x"}`)}},
		{"delete", []step{del("Default"), c(`{"name":"Default","points":[{"name":"sentry/clone"}],"sinks":[{"name":"null"}]}`), del("nope"), del("Default"), del("Default")}},
		{"hash-cache-default", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha256"]}],"sinks":[{"name":"null"}]}`)}},
		{"hash-cache-sha1", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha1","fd_info"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":7}}`)}},
		{"hash-cache-both", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha1","binary_sha256"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":7.9}}`)}},
		{"hash-cache-negative", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha1"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":-3}}`)}},
		{"hash-cache-huge", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha1"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":1e30}}`)}},
		{"hash-cache-string", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha256"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":"9"}}`)}},
		{"hash-cache-no-sink", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_sha256"]}]}`)}},
		{"hash-cache-no-hash", []step{c(`{"name":"Default","points":[{"name":"sentry/execve","optional_fields":["binary_info"]}],"sinks":[{"name":"null"}],"options":{"execve_hash_cache_capacity":3}}`)}},
		{"remote-no-fd", []step{c(`{"name":"Default","sinks":[{"name":"null"},{"name":"remote"}]}`)}},
		{"remote-fd", []step{cfd(`{"name":"Default","points":[{"name":"sentry/task_exit"}],"sinks":[{"name":"remote","config":{"retries":3,"backoff":"1ms","backoff_max":"1s"}}]}`)}},
		{"remote-retries-float", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":1.5}}]}`)}},
		{"remote-retries-string", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":"3"}}]}`)}},
		{"remote-retries-bool", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":true}}]}`)}},
		{"remote-retries-null", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":null}}]}`)}},
		{"remote-retries-array", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":[1,"a",true,null,{"z":1,"a":[2.5]}]}}]}`)}},
		{"remote-retries-object", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":{"b":"x","a":1e21,"c":1e-7}}}]}`)}},
		{"remote-retries-negative", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":-2}}]}`)}},
		{"remote-retries-big", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"retries":1e19}}]}`)}},
		{"remote-backoff-number", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":5}}]}`)}},
		{"remote-backoff-array", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff_max":["1s",2]}}]}`)}},
		{"remote-backoff-object", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":{"x":"1s","b":false}}}]}`)}},
		{"remote-backoff-bad", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":"10"}}]}`)}},
		{"remote-backoff-unit", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff_max":"10q"}}]}`)}},
		{"remote-backoff-order", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":"2s","backoff_max":"1500ms"}}]}`)}},
		{"remote-backoff-default-order", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":"11ms"}}]}`)}},
		{"remote-backoff-neg", []step{cfd(`{"name":"Default","sinks":[{"name":"remote","config":{"backoff":"-1h2m3.5s","backoff_max":"0"}}]}`)}},
		{"remote-partial", []step{cfd(`{"name":"Default","points":[{"name":"sentry/clone"}],"sinks":[{"name":"null"},{"name":"remote","config":{"retries":0.5}}]}`), c(`{"name":"Default"}`)}},
		{"json-case", []step{c(`{"NAME":"Default","Points":[{"Name":"sentry/clone","CONTEXT_FIELDS":["time"]}],"SINKS":[{"NaMe":"null","IGNORE_SETUP_ERROR":true,"Status":{"DroppedCount":5}}],"Ignore_Missing":false}`)}},
		{"json-dup-keys", []step{c(`{"name":"x","name":"Default","points":[{"name":"sentry/clone"}],"points":[{"name":"sentry/mmap"}],"sinks":[{"name":"null","config":{"a":1,"a":2}}]}`)}},
		{"json-nulls", []step{c(`{"name":"Default","points":null,"sinks":[{"name":"null","config":null}],"options":null,"ignore_missing":null}`)}},
		{"json-options", []step{c(`{"name":"Default","options":{"s":"é\n","n":-0,"t":true,"f":false,"z":null,"a":[],"o":{},"big":123456789012345678901234567890,"small":5e-324},"sinks":[{"name":"null","config":{"k":[{"x":[1,2,{"y":"z"}]}]}}]}`)}},
		{"json-unknown-field", []step{c(`{"name":"Default","bogus":1}`)}},
		{"json-unknown-nested", []step{c(`{"name":"Default","points":[{"name":"sentry/clone","extra":[]}]}`)}},
		{"json-fd-field", []step{c(`{"name":"Default","sinks":[{"name":"null","FD":3}]}`)}},
		{"json-wrong-type", []step{c(`{"name":5}`)}},
		{"json-wrong-type2", []step{c(`{"name":"Default","points":{"name":"x"}}`)}},
		{"json-wrong-type3", []step{c(`{"name":"Default","ignore_missing":"yes"}`)}},
		{"json-wrong-type4", []step{c(`{"name":"Default","sinks":[{"name":"null","status":{"DroppedCount":-1}}]}`)}},
		{"json-wrong-type5", []step{c(`{"name":"Default","sinks":[{"name":"null","status":{"DroppedCount":1.5}}]}`)}},
		{"json-wrong-type6", []step{c(`{"name":"Default","options":[1]}`)}},
		{"json-syntax", []step{c(`{"name":"Default",}`)}},
		{"json-trunc", []step{c(`{"name":"Default"`)}},
		{"json-number-range", []step{c(`{"name":"Default","options":{"x":1e400}}`)}},
		{"json-not-object", []step{c(`[]`)}},
		{"json-null-doc", []step{c(`null`)}},
		{"json-trailing", []step{c(`{"name":"Default"} {"name":"x"}`)}},
		{"json-trailing-garbage", []step{c(`{"name":"Default"}x`)}},
		{"json-trailing-brace", []step{c(`{"name":"Default"}}`)}},
		{"json-leading-space", []step{c(" \n\t{\"name\":\"Default\"}\n")}},
		{"json-empty", []step{c(``)}},
		{"setup-null", []step{setup(`[{"name":"null"},{"name":"null","ignore_setup_error":true}]`)}},
		{"setup-missing-sink", []step{setup(`[{"name":"null"},{"name":"nope"}]`)}},
		{"setup-missing-sink-ignored", []step{setup(`[{"name":"nope","ignore_setup_error":true},{"name":"null"}]`)}},
		{"setup-remote-no-endpoint", []step{setup(`[{"name":"remote"}]`)}},
		{"setup-remote-no-endpoint-ignored", []step{setup(`[{"name":"remote","ignore_setup_error":true},{"name":"null"}]`)}},
		{"setup-remote-number", []step{setup(`[{"name":"remote","config":{"endpoint":5}}]`)}},
		{"setup-remote-bool", []step{setup(`[{"name":"remote","config":{"endpoint":false}}]`)}},
		{"setup-remote-null", []step{setup(`[{"name":"remote","config":{"endpoint":null}}]`)}},
		{"setup-remote-array", []step{setup(`[{"name":"remote","config":{"endpoint":["a",1.25]}}]`)}},
		{"setup-remote-object", []step{setup(`[{"name":"remote","config":{"endpoint":{"b":1,"a":"x\"y"}}}]`)}},
		{"setup-remote-enoent", []step{setup(`[{"name":"remote","config":{"endpoint":"/nonexistent-gvx-seccheck/sock"}}]`)}},
	}
	for _, s := range scripts {
		fmt.Fprintf(w, "script %s\n", s.name)
		for _, st := range s.steps {
			switch st.op {
			case "create":
				fmt.Fprintf(w, "create %t %t %x\n", st.force, st.fd, st.arg)
				var conf seccheck.SessionConfig
				dec := json.NewDecoder(strings.NewReader(st.arg))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&conf); err != nil {
					fmt.Fprintf(w, "decode error\n")
					continue
				}
				fmt.Fprintf(w, "decoded %s\n", seccheckDumpConfig(&conf))
				var fds []*fd.FD
				if st.fd {
					for i := range conf.Sinks {
						if conf.Sinks[i].Name == "remote" {
							nfd, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
							if err != nil {
								panic(err)
							}
							conf.Sinks[i].FD = fd.New(nfd)
							fds = append(fds, conf.Sinks[i].FD)
						}
					}
				}
				seccheckResult(w, seccheck.Create(&conf, st.force))
				fmt.Fprintf(w, "state %s\n", seccheckDumpState())
			case "delete":
				fmt.Fprintf(w, "delete %x\n", st.arg)
				seccheckResult(w, seccheck.Delete(st.arg))
				fmt.Fprintf(w, "state %s\n", seccheckDumpState())
			case "setup":
				fmt.Fprintf(w, "setup %x\n", st.arg)
				var sinks []seccheck.SinkConfig
				if err := json.Unmarshal([]byte(st.arg), &sinks); err != nil {
					panic(err)
				}
				files, err := seccheck.SetupSinks(sinks)
				if err != nil {
					seccheckResult(w, err)
					continue
				}
				var nils []string
				for _, f := range files {
					nils = append(nils, strconv.FormatBool(f == nil))
					if f != nil {
						f.Close()
					}
				}
				fmt.Fprintf(w, "result ok %d %s\n", len(files), strings.Join(append(nils, ""), ","))
			}
		}
		seccheckReset()
		fmt.Fprintf(w, "end\n")
	}
}

func seccheckResult(w *bufio.Writer, err error) {
	if err != nil {
		fmt.Fprintf(w, "result %x\n", err.Error())
	} else {
		fmt.Fprintf(w, "result ok\n")
	}
}

// seccheckReset empties the global state: a forced Create replaces any
// session, and Delete clears every sink and point.
func seccheckReset() {
	if err := seccheck.Create(&seccheck.SessionConfig{Name: seccheck.DefaultSessionName}, true); err != nil {
		panic(err)
	}
	if err := seccheck.Delete(seccheck.DefaultSessionName); err != nil {
		panic(err)
	}
}

// seccheckDumpJSON writes a decoded JSON value: n (null), t/f, d<float64 bits
// in hex>, s<hex utf8>, [a,b], {<hex key>=v,...} with keys sorted.
func seccheckDumpJSON(b *strings.Builder, v any) {
	switch v := v.(type) {
	case nil:
		b.WriteString("n")
	case bool:
		if v {
			b.WriteString("t")
		} else {
			b.WriteString("f")
		}
	case float64:
		fmt.Fprintf(b, "d%x", math.Float64bits(v))
	case string:
		fmt.Fprintf(b, "s%x", v)
	case []any:
		b.WriteString("[")
		for i, e := range v {
			if i > 0 {
				b.WriteString(",")
			}
			seccheckDumpJSON(b, e)
		}
		b.WriteString("]")
	case map[string]any:
		if v == nil {
			b.WriteString("n")
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("{")
		for i, k := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(b, "%x=", k)
			seccheckDumpJSON(b, v[k])
		}
		b.WriteString("}")
	default:
		panic(fmt.Sprintf("unexpected JSON value %T", v))
	}
}

func seccheckDumpStrings(b *strings.Builder, ss []string) {
	if ss == nil {
		b.WriteString("n")
		return
	}
	b.WriteString("[")
	for i, s := range ss {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(b, "%x", s)
	}
	b.WriteString("]")
}

// seccheckDumpConfig dumps a SessionConfig on one line:
//
//	name=<hex> ignore=<bool> points=n|[name=<hex>;opt=<strings>;ctx=<strings>|...]
//	sinks=n|[name=<hex>;config=<json>;ignore=<bool>;dropped=<n>|...] options=<json>
func seccheckDumpConfig(c *seccheck.SessionConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "name=%x ignore=%t points=", c.Name, c.IgnoreMissing)
	if c.Points == nil {
		b.WriteString("n")
	} else {
		b.WriteString("[")
		for i, p := range c.Points {
			if i > 0 {
				b.WriteString("|")
			}
			fmt.Fprintf(&b, "name=%x;opt=", p.Name)
			seccheckDumpStrings(&b, p.OptionalFields)
			b.WriteString(";ctx=")
			seccheckDumpStrings(&b, p.ContextFields)
		}
		b.WriteString("]")
	}
	b.WriteString(" sinks=")
	if c.Sinks == nil {
		b.WriteString("n")
	} else {
		b.WriteString("[")
		for i, s := range c.Sinks {
			if i > 0 {
				b.WriteString("|")
			}
			fmt.Fprintf(&b, "name=%x;config=", s.Name)
			seccheckDumpJSON(&b, s.Config)
			fmt.Fprintf(&b, ";ignore=%t;dropped=%d", s.IgnoreSetupError, s.Status.DroppedCount)
		}
		b.WriteString("]")
	}
	b.WriteString(" options=")
	seccheckDumpJSON(&b, c.Options)
	return b.String()
}

// seccheckDumpState dumps the global State on one line:
//
//	points=<id>:<local mask hex>:<context mask hex>,... sessions=<name>[<sink>:<dropped>,...];...
//	hash=-|<capacity>:<sha256>:<sha1>
//
// Points lists every enabled point. Remote sinks also show their parsed
// options as remote(<retries>/<backoff ns>/<max backoff ns>).
func seccheckDumpState() string {
	var b strings.Builder
	b.WriteString("points=")
	first := true
	for p := seccheck.Point(0); p < seccheck.GetPointForSyscall(seccheck.SyscallRawExit, 2000)+4; p++ {
		if !seccheck.Global.Enabled(p) {
			continue
		}
		fs := seccheck.Global.GetFieldSet(p)
		var local, ctx uint64
		for f := seccheck.Field(0); f < 64; f++ {
			if fs.Local.Contains(f) {
				local |= 1 << f
			}
			if fs.Context.Contains(f) {
				ctx |= 1 << f
			}
		}
		if !first {
			b.WriteString(",")
		}
		first = false
		fmt.Fprintf(&b, "%d:%x:%x", p, local, ctx)
	}
	if first {
		b.WriteString("-")
	}
	b.WriteString(" sinks=")
	first = true
	seccheck.Global.SentToSinks(func(s seccheck.Sink) error {
		if !first {
			b.WriteString(",")
		}
		first = false
		b.WriteString(s.Name())
		if s.Name() == "remote" {
			v := reflect.ValueOf(s).Elem()
			fmt.Fprintf(&b, "(%d/%d/%d)", v.FieldByName("retries").Int(), v.FieldByName("initialBackoff").Int(), v.FieldByName("maxBackoff").Int())
		}
		fmt.Fprintf(&b, ":%d", s.Status().DroppedCount)
		return nil
	})
	if first {
		b.WriteString("-")
	}
	b.WriteString(" sessions=")
	var sessions []seccheck.SessionConfig
	seccheck.List(&sessions)
	if len(sessions) == 0 {
		b.WriteString("-")
	}
	for i, s := range sessions {
		if i > 0 {
			b.WriteString(";")
		}
		fmt.Fprintf(&b, "%x[", s.Name)
		for j, sk := range s.Sinks {
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, "%s:%d", sk.Name, sk.Status.DroppedCount)
		}
		b.WriteString("]")
	}
	b.WriteString(" hash=")
	if c := seccheck.Global.ExecveHashCache(); c == nil {
		b.WriteString("-")
	} else {
		fmt.Fprintf(&b, "%d:%t:%t", c.Capacity(), c.Opts().SHA256, c.Opts().SHA1)
	}
	return b.String()
}

func seccheckDurations(w *bufio.Writer) {
	inputs := []string{
		"", "0", "+0", "-0", "1", "1s", "-1s", "+1s", "1.5h", "1h2m3s4ms5us6ns", "1µs", "1μs", ".5s", "5.s", ".s", "-.s",
		"1.0000000000000000000001s", "0.123456789012345678901234567890h", "9223372036854775807ns", "9223372036854775808ns",
		"-9223372036854775808ns", "-9223372036854775809ns", "2562047h47m16.854775807s", "2562047h47m16.854775808s",
		"-2562047h47m16.854775808s", "2562048h", "99999999999999999999s", "1x", "1s2", "s", "1 s", "1e3s", "1..5s",
		"\x00", "1\xffs", "3é", "1\"s", "1\\s", "100ms", "1500ms", "25us", "10ms", "1ms", "0.5ns", "1.5ns",
		"18446744073709551615ns", "-", "+", "1h1h1h", "0s", "00:01",
	}
	for _, in := range inputs {
		d, err := time.ParseDuration(in)
		if err != nil {
			fmt.Fprintf(w, "%x err %x\n", in, err.Error())
		} else {
			fmt.Fprintf(w, "%x %d %s\n", in, int64(d), d)
		}
	}
}

// seccheckHashCache traces ExecveHashCache operations.
//
//	new <capacity> <sha256> <sha1>         NewExecveHashCache; then "cap <n>"
//	add <key> <sha256> <sha1>              Add; hashes are hex or "n" for nil
//	get <key> <found> <sha256> <sha1>      Lookup
//
// A key is "mount.ino.size.sec.nsec".
func seccheckHashCache(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(91, 92))
	hashOf := func() []byte {
		switch r.IntN(4) {
		case 0:
			return nil
		case 1:
			return []byte{}
		default:
			b := make([]byte, 1+r.IntN(32))
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			return b
		}
	}
	dump := func(b []byte) string {
		if b == nil {
			return "n"
		}
		return "x" + hex.EncodeToString(b)
	}
	keyOf := func() seccheck.ExecveKey {
		k := seccheck.ExecveKey{MountID: uint64(r.IntN(3)), Ino: uint64(r.IntN(6))}
		if r.IntN(8) == 0 {
			k.Size = r.Uint64()
			k.MtimeSec = int64(r.Uint64())
			k.MtimeNsec = r.Uint32()
		}
		return k
	}
	keyStr := func(k seccheck.ExecveKey) string {
		return fmt.Sprintf("%d.%d.%d.%d.%d", k.MountID, k.Ino, k.Size, k.MtimeSec, k.MtimeNsec)
	}
	for _, capacity := range []int{-5, 0, 1, 2, 3, 8} {
		opts := seccheck.ExecveHashOptions{SHA256: r.IntN(2) == 0, SHA1: r.IntN(2) == 0}
		c := seccheck.NewExecveHashCache(capacity, opts)
		fmt.Fprintf(w, "new %d %t %t\n", capacity, opts.SHA256, opts.SHA1)
		fmt.Fprintf(w, "cap %d %t %t\n", c.Capacity(), c.Opts().SHA256, c.Opts().SHA1)
		for i := 0; i < 120; i++ {
			k := keyOf()
			if r.IntN(2) == 0 {
				h := seccheck.ExecveHashes{SHA256: hashOf(), SHA1: hashOf()}
				c.Add(k, h)
				fmt.Fprintf(w, "add %s %s %s\n", keyStr(k), dump(h.SHA256), dump(h.SHA1))
			} else {
				h, ok := c.Lookup(k)
				fmt.Fprintf(w, "get %s %t %s %s\n", keyStr(k), ok, dump(h.SHA256), dump(h.SHA1))
			}
		}
	}
}

// seccheckSetupCases runs the remote sink's setup against a fake remote.
//
//	case <name> <hex reply|close>
//	sent <hex handshake the sink sent>
//	result ok|<hex error>
//
// A reply of "close" closes the connection without replying. Unmarshalling
// errors keep only their "unmarshalling handshake message: " prefix:
// protobuf randomizes the rest of its error text.
func seccheckSetupCases(w *bufio.Writer) error {
	dir, err := os.MkdirTemp("", "seccheck")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	cases := []struct {
		name  string
		reply []byte
	}{
		{"v1", []byte{0x08, 0x01}},
		{"v2", []byte{0x08, 0x02}},
		{"v-big", []byte{0x08, 0xff, 0xff, 0xff, 0xff, 0x0f}},
		{"v0", []byte{0x08, 0x00}},
		{"empty", []byte{}},
		{"close", nil},
		{"unknown-field", []byte{0x10, 0x05, 0x08, 0x03}},
		{"garbage", []byte{0xff}},
		{"truncated", []byte{0x08}},
		{"too-big", make([]byte, 10240)},
		{"almost-too-big", append([]byte{0x08, 0x01, 0x1a, 0xfa, 0x4f}, make([]byte, 10234)...)},
	}
	for _, c := range cases {
		ln, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		os.Remove(sock)
		if err := unix.Bind(ln, &unix.SockaddrUnix{Name: sock}); err != nil {
			return err
		}
		if err := unix.Listen(ln, 1); err != nil {
			return err
		}
		sent := make(chan []byte, 1)
		go func() {
			nfd, _, err := unix.Accept(ln)
			if err != nil {
				sent <- nil
				return
			}
			defer unix.Close(nfd)
			buf := make([]byte, 65536)
			n, err := unix.Read(nfd, buf)
			if err != nil {
				n = 0
			}
			if c.reply != nil {
				unix.Write(nfd, c.reply)
			}
			sent <- buf[:n]
		}()
		reply := "close"
		if c.reply != nil {
			reply = hex.EncodeToString(c.reply)
			if len(c.reply) > 64 {
				reply = fmt.Sprintf("len%d", len(c.reply))
			}
		}
		fmt.Fprintf(w, "case %s %s\n", c.name, reply)
		files, err := seccheck.SetupSinks([]seccheck.SinkConfig{{Name: "remote", Config: map[string]any{"endpoint": sock}}})
		fmt.Fprintf(w, "sent %x\n", <-sent)
		if err != nil {
			msg := err.Error()
			const unm = "unmarshalling handshake message: "
			if strings.HasPrefix(msg, unm) {
				msg = unm
			}
			fmt.Fprintf(w, "result %x\n", msg)
		} else {
			flags, _ := unix.FcntlInt(files[0].Fd(), unix.F_GETFL, 0)
			fmt.Fprintf(w, "result ok nonblock=%t\n", flags&unix.O_NONBLOCK != 0)
			files[0].Close()
		}
		unix.Close(ln)
	}
	return nil
}

// seccheckFill sets every field of m to deterministic random values. Oneofs
// get one member. Strings are valid UTF-8, as proto3 requires.
func seccheckFill(m protoreflect.Message, r *rand.Rand, depth int) {
	fields := m.Descriptor().Fields()
	oneofs := m.Descriptor().Oneofs()
	chosen := map[protoreflect.FullName]protoreflect.FieldDescriptor{}
	for i := 0; i < oneofs.Len(); i++ {
		o := oneofs.Get(i)
		if o.IsSynthetic() {
			continue
		}
		chosen[o.FullName()] = o.Fields().Get(r.IntN(o.Fields().Len()))
	}
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() && chosen[o.FullName()] != f {
			continue
		}
		if r.IntN(6) == 0 {
			continue
		}
		switch {
		case f.IsList():
			l := m.Mutable(f).List()
			for j := r.IntN(4); j > 0; j-- {
				if f.Kind() == protoreflect.MessageKind {
					if depth > 2 {
						break
					}
					e := l.NewElement()
					seccheckFill(e.Message(), r, depth+1)
					l.Append(e)
				} else {
					l.Append(seccheckScalar(f, r))
				}
			}
		case f.IsMap():
			panic("seccheck points have no map fields")
		case f.Kind() == protoreflect.MessageKind:
			if depth > 2 {
				continue
			}
			seccheckFill(m.Mutable(f).Message(), r, depth+1)
		default:
			m.Set(f, seccheckScalar(f, r))
		}
	}
}

func seccheckScalar(f protoreflect.FieldDescriptor, r *rand.Rand) protoreflect.Value {
	small := r.IntN(3) == 0
	switch f.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(r.IntN(2) == 0)
	case protoreflect.EnumKind:
		vals := f.Enum().Values()
		if r.IntN(8) == 0 {
			return protoreflect.ValueOfEnum(protoreflect.EnumNumber(100 + r.IntN(50)))
		}
		return protoreflect.ValueOfEnum(vals.Get(r.IntN(vals.Len())).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		if small {
			return protoreflect.ValueOfInt32(int32(r.IntN(200) - 100))
		}
		return protoreflect.ValueOfInt32(int32(r.Uint32()))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		if small {
			return protoreflect.ValueOfInt64(int64(r.IntN(200) - 100))
		}
		return protoreflect.ValueOfInt64(int64(r.Uint64()))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		if small {
			return protoreflect.ValueOfUint32(uint32(r.IntN(100)))
		}
		return protoreflect.ValueOfUint32(r.Uint32())
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		if small {
			return protoreflect.ValueOfUint64(uint64(r.IntN(100)))
		}
		return protoreflect.ValueOfUint64(r.Uint64())
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(float32(r.NormFloat64()))
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(r.NormFloat64())
	case protoreflect.StringKind:
		runes := []rune("abc/xyz-_.0123é√🙂\n\"\\")
		var b strings.Builder
		for j := r.IntN(24); j > 0; j-- {
			b.WriteRune(runes[r.IntN(len(runes))])
		}
		return protoreflect.ValueOfString(b.String())
	case protoreflect.BytesKind:
		b := make([]byte, r.IntN(40))
		for j := range b {
			b[j] = byte(r.Uint32())
		}
		return protoreflect.ValueOfBytes(b)
	}
	panic(fmt.Sprintf("unhandled kind %v", f.Kind()))
}

// seccheckSyscallMessages pairs every syscall message type with its message.
var seccheckSyscallMessages = []struct {
	typ pb.MessageType
	msg func() proto.Message
}{
	{pb.MessageType_MESSAGE_SYSCALL_OPEN, func() proto.Message { return &pb.Open{} }},
	{pb.MessageType_MESSAGE_SYSCALL_CLOSE, func() proto.Message { return &pb.Close{} }},
	{pb.MessageType_MESSAGE_SYSCALL_READ, func() proto.Message { return &pb.Read{} }},
	{pb.MessageType_MESSAGE_SYSCALL_CONNECT, func() proto.Message { return &pb.Connect{} }},
	{pb.MessageType_MESSAGE_SYSCALL_EXECVE, func() proto.Message { return &pb.Execve{} }},
	{pb.MessageType_MESSAGE_SYSCALL_SOCKET, func() proto.Message { return &pb.Socket{} }},
	{pb.MessageType_MESSAGE_SYSCALL_CHDIR, func() proto.Message { return &pb.Chdir{} }},
	{pb.MessageType_MESSAGE_SYSCALL_SETID, func() proto.Message { return &pb.Setid{} }},
	{pb.MessageType_MESSAGE_SYSCALL_SETRESID, func() proto.Message { return &pb.Setresid{} }},
	{pb.MessageType_MESSAGE_SYSCALL_PRLIMIT64, func() proto.Message { return &pb.Prlimit{} }},
	{pb.MessageType_MESSAGE_SYSCALL_PIPE, func() proto.Message { return &pb.Pipe{} }},
	{pb.MessageType_MESSAGE_SYSCALL_FCNTL, func() proto.Message { return &pb.Fcntl{} }},
	{pb.MessageType_MESSAGE_SYSCALL_DUP, func() proto.Message { return &pb.Dup{} }},
	{pb.MessageType_MESSAGE_SYSCALL_SIGNALFD, func() proto.Message { return &pb.Signalfd{} }},
	{pb.MessageType_MESSAGE_SYSCALL_CHROOT, func() proto.Message { return &pb.Chroot{} }},
	{pb.MessageType_MESSAGE_SYSCALL_EVENTFD, func() proto.Message { return &pb.Eventfd{} }},
	{pb.MessageType_MESSAGE_SYSCALL_CLONE, func() proto.Message { return &pb.Clone{} }},
	{pb.MessageType_MESSAGE_SYSCALL_BIND, func() proto.Message { return &pb.Bind{} }},
	{pb.MessageType_MESSAGE_SYSCALL_ACCEPT, func() proto.Message { return &pb.Accept{} }},
	{pb.MessageType_MESSAGE_SYSCALL_TIMERFD_CREATE, func() proto.Message { return &pb.TimerfdCreate{} }},
	{pb.MessageType_MESSAGE_SYSCALL_TIMERFD_SETTIME, func() proto.Message { return &pb.TimerfdSetTime{} }},
	{pb.MessageType_MESSAGE_SYSCALL_TIMERFD_GETTIME, func() proto.Message { return &pb.TimerfdGetTime{} }},
	{pb.MessageType_MESSAGE_SYSCALL_FORK, func() proto.Message { return &pb.Fork{} }},
	{pb.MessageType_MESSAGE_SYSCALL_INOTIFY_INIT, func() proto.Message { return &pb.InotifyInit{} }},
	{pb.MessageType_MESSAGE_SYSCALL_INOTIFY_ADD_WATCH, func() proto.Message { return &pb.InotifyAddWatch{} }},
	{pb.MessageType_MESSAGE_SYSCALL_INOTIFY_RM_WATCH, func() proto.Message { return &pb.InotifyRmWatch{} }},
	{pb.MessageType_MESSAGE_SYSCALL_SOCKETPAIR, func() proto.Message { return &pb.SocketPair{} }},
	{pb.MessageType_MESSAGE_SYSCALL_WRITE, func() proto.Message { return &pb.Write{} }},
	{pb.MessageType_MESSAGE_SYSCALL_MMAP, func() proto.Message { return &pb.Mmap{} }},
	{pb.MessageType_MESSAGE_SYSCALL_LISTEN, func() proto.Message { return &pb.Listen{} }},
	{pb.MessageType_MESSAGE_SYSCALL_PTRACE, func() proto.Message { return &pb.Ptrace{} }},
}

// seccheckFrames drives a real remote sink over a SOCK_SEQPACKET socketpair
// and records every message the peer receives.
//
//	sink <retries>                      a new sink (retries option)
//	call <method> <type> <full name> <hex proto.Marshal(msg)>
//	frame <hex>                         one message the peer read
//	fill                                the sink's socket buffer was filled with filler messages
//	drain                               the filler messages were read and discarded
//	status <dropped>                    Status().DroppedCount
//
// A call made while the buffer is full produces no frame. <type> is the
// MessageType passed to Syscall, or the type the method implies.
func seccheckFrames(w *bufio.Writer) error {
	r := rand.New(rand.NewPCG(81, 82))
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	peer := pair[1]
	defer unix.Close(peer)
	desc := seccheck.Sinks["remote"]
	sink, err := desc.New(map[string]any{"retries": float64(0)}, fd.New(pair[0]))
	if err != nil {
		return err
	}
	defer sink.Stop()
	fmt.Fprintf(w, "sink 0\n")
	buf := make([]byte, 1<<20)
	readFrame := func() {
		n, err := unix.Read(peer, buf)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "frame %x\n", buf[:n])
	}
	call := func(method string, typ pb.MessageType, msg proto.Message, expectFrame bool) {
		seccheckFill(msg.ProtoReflect(), r, 0)
		enc, err := proto.Marshal(msg)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "call %s %d %s %x\n", method, typ, msg.ProtoReflect().Descriptor().FullName(), enc)
		var serr error
		switch method {
		case "Clone":
			serr = sink.Clone(nil, seccheck.FieldSet{}, msg.(*pb.CloneInfo))
		case "Execve":
			serr = sink.Execve(nil, seccheck.FieldSet{}, msg.(*pb.ExecveInfo))
		case "ExitNotifyParent":
			serr = sink.ExitNotifyParent(nil, seccheck.FieldSet{}, msg.(*pb.ExitNotifyParentInfo))
		case "TaskExit":
			serr = sink.TaskExit(nil, seccheck.FieldSet{}, msg.(*pb.TaskExit))
		case "Mmap":
			serr = sink.Mmap(nil, seccheck.FieldSet{}, msg.(*pb.MmapInfo))
		case "ContainerStart":
			serr = sink.ContainerStart(nil, seccheck.FieldSet{}, msg.(*pb.Start))
		case "RawSyscall":
			serr = sink.RawSyscall(nil, seccheck.FieldSet{}, msg.(*pb.Syscall))
		case "Syscall":
			serr = sink.Syscall(nil, seccheck.FieldSet{}, nil, typ, msg)
		}
		if serr != nil {
			panic(serr)
		}
		if expectFrame {
			readFrame()
		}
	}
	generic := func(expectFrame bool) {
		call("Clone", pb.MessageType_MESSAGE_SENTRY_CLONE, &pb.CloneInfo{}, expectFrame)
		call("Execve", pb.MessageType_MESSAGE_SENTRY_EXEC, &pb.ExecveInfo{}, expectFrame)
		call("ExitNotifyParent", pb.MessageType_MESSAGE_SENTRY_EXIT_NOTIFY_PARENT, &pb.ExitNotifyParentInfo{}, expectFrame)
		call("TaskExit", pb.MessageType_MESSAGE_SENTRY_TASK_EXIT, &pb.TaskExit{}, expectFrame)
		call("Mmap", pb.MessageType_MESSAGE_SENTRY_MMAP, &pb.MmapInfo{}, expectFrame)
		call("ContainerStart", pb.MessageType_MESSAGE_CONTAINER_START, &pb.Start{}, expectFrame)
		call("RawSyscall", pb.MessageType_MESSAGE_SYSCALL_RAW, &pb.Syscall{}, expectFrame)
	}
	for round := 0; round < 6; round++ {
		generic(true)
		for _, s := range seccheckSyscallMessages {
			call("Syscall", s.typ, s.msg(), true)
		}
	}
	// Syscall writes whatever type it is given, even a mismatched one.
	call("Syscall", pb.MessageType_MESSAGE_UNKNOWN, &pb.Open{}, true)
	call("Syscall", pb.MessageType(0xffff), &pb.Close{}, true)
	call("Syscall", pb.MessageType(0x12345), &pb.Read{}, true)
	call("Syscall", pb.MessageType_MESSAGE_SYSCALL_OPEN, &pb.Handshake{}, true)
	fmt.Fprintf(w, "status %d\n", sink.Status().DroppedCount)

	// Fill the socket so writes fail with EAGAIN, then drop points.
	fill := 0
	for {
		if err := unix.Sendmsg(pair[0], []byte{0}, nil, nil, unix.MSG_DONTWAIT); err != nil {
			if err == unix.EAGAIN {
				break
			}
			return err
		}
		fill++
	}
	fmt.Fprintf(w, "fill\n")
	generic(false)
	fmt.Fprintf(w, "status %d\n", sink.Status().DroppedCount)
	for i := 0; i < fill; i++ {
		if _, err := unix.Read(peer, buf); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "drain\n")
	generic(true)
	fmt.Fprintf(w, "status %d\n", sink.Status().DroppedCount)
	return nil
}
