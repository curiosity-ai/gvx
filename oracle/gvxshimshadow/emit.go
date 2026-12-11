//go:build ignore

package main

// Emitter for the internal/gvxshim shadow builds (oracle/golden_gvxshim.go).
// The build holds the host-independent files and one platform file
// (platform_unix.go or platform_windows.go) with its host calls dropped.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/pkg/identifiers"
)

func contextWithCancelled() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, cancel
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + strings.ReplaceAll(err.Error(), "\n", "|")
}

func fid(v uint64, b byte) fileIdentity {
	var o [16]byte
	o[0], o[15] = b, b^0xff
	return fileIdentity{Volume: v, Object: o}
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	// The shadow renames the package to main; Go's type errors name the
	// real package.
	p := func(format string, args ...any) {
		fmt.Fprintln(w, strings.ReplaceAll(fmt.Sprintf(format, args...), "type main.", "type gvxshim."))
	}

	for _, s := range []string{"", "a", "a.b-c_d", "-a", "a-", "a..b", "a.-b", "A9", strings.Repeat("x", 76), strings.Repeat("x", 77), "a b", "é", "a/b"} {
		p("ident %q %s", s, errText(identifiers.Validate(s)))
	}
	for _, s := range []string{"", "x", "a.", "a ", ".", "..", "a:b", "a/b", `a\b`, "a\x00", "ok-name", " a"} {
		p("component %q %v", s, validComponent(s))
	}
	for _, a := range []string{"/run/containerd/containerd.sock", "unix:///run/c.sock", "unix:///run//x/../c.sock", "rel.sock", "unix://rel", "/a\x00b", "/a://b",
		`\\.\pipe\containerd-containerd`, `npipe:////./pipe/containerd`, `\\.\PIPE\x`, `\\.\pipe\`, `\\.\pipe\a\b`, `\\.\pipe\a.`, `\\.\pipe\..`, `//./pipe/c`, "c:/x"} {
		n, err := normalizeContainerdAddress(a)
		p("normalize %q %q %s", a, n, errText(err))
	}
	ids := []instanceIdentity{
		{Owner: "1000", ContainerdAddress: "unix:///run/containerd/containerd.sock", Namespace: "k8s.io", ID: "abc", Bundle: "/run/b"},
		{Owner: "S-1-5-21-1", ContainerdAddress: `\\.\pipe\containerd-containerd`, Namespace: "default", ID: "x-1", Bundle: "/b"},
		{Owner: "", ContainerdAddress: "unix:///c", Namespace: "n", ID: "i", Bundle: "/b"},
		{Owner: "0", ContainerdAddress: "unix:///c", Namespace: "n", ID: "i", Bundle: "b"},
		{Owner: "0", ContainerdAddress: "unix:///c", Namespace: "n", ID: "i", Bundle: "/b/"},
		{Owner: "0", ContainerdAddress: "unix:///c", Namespace: "", ID: "i", Bundle: "/b"},
		{Owner: "0", ContainerdAddress: "unix:///c", Namespace: "n", ID: "-i", Bundle: "/b"},
		{Owner: "0", ContainerdAddress: "/c", Namespace: "n", ID: "i", Bundle: "/b"},
		{Owner: "0", ContainerdAddress: "unix:///c/../d", Namespace: "n", ID: "i", Bundle: "/b"},
		{Owner: "0<&>", ContainerdAddress: "unix:///\u2028c", Namespace: "n", ID: "i", Bundle: "/b"},
	}
	for i, id := range ids {
		p("identity %d %s", i, errText(validateIdentity(id)))
		p("key %d %s", i, endpointKey(id))
		task, stop, err := platformAddresses(id, endpointKey(id))
		p("addresses %d %q %q %s", i, task, stop, errText(err))
	}
	long := ids[0]
	long.Owner = strings.Repeat("9", 40)
	task, stop, err := platformAddresses(long, endpointKey(long))
	p("addresses-long %q %q %s", task, stop, errText(err))
	for _, g := range []string{strings.Repeat("ab", 32), strings.Repeat("AB", 32), strings.Repeat("a", 63), strings.Repeat("a", 62) + "g0", "0g" + strings.Repeat("a", 62), strings.Repeat("0", 64)} {
		tok, err := decodeGeneration(g)
		p("generation %q %x %s", g, tok[:4], errText(err))
	}

	// validateRecord over mutations of one ready record.
	gen := strings.Repeat("0f", 32)
	base := func(unix bool) (*instancePaths, stateRecord) {
		id := ids[0]
		snap := pathSnapshot{BundleParent: fid(1, 1), Bundle: fid(1, 2), State: fid(1, 3), CommandLock: fid(1, 4), Lease: fid(1, 5)}
		paths := &instancePaths{Identity: id, Snapshot: snap, TaskAddress: "unix:///tmp/t/task", StopAddress: "unix:///tmp/t/stop"}
		rec := stateRecord{Version: 1, Phase: recordReady, Identity: id, Generation: gen, ShimPID: 77, Paths: snap,
			Task: endpointRef{Address: paths.TaskAddress}, Stop: endpointRef{Address: paths.StopAddress},
			Log: ownedEntry{Name: "diagnostics.log", Kind: regularEntry, Identity: fid(2, 9)}}
		if unix {
			r, d := fid(3, 1), fid(3, 2)
			rec.Paths.UnixEndpointRoot, rec.Paths.UnixEndpointDir = &r, &d
			paths.Snapshot.UnixEndpointRoot, paths.Snapshot.UnixEndpointDir = &r, &d
			paths.UnixEndpointRoot = &pinnedDir{ID: r}
			paths.UnixEndpointDir = &pinnedDir{ID: d}
			rec.Task.Socket = &ownedEntry{Name: "task", Kind: socketEntry, Identity: fid(4, 1)}
			rec.Stop.Socket = &ownedEntry{Name: "stop", Kind: socketEntry, Identity: fid(4, 2)}
		} else {
			paths.TaskAddress, paths.StopAddress = `\\.\pipe\t`, `\\.\pipe\s`
			rec.Task.Address, rec.Stop.Address = paths.TaskAddress, paths.StopAddress
		}
		return paths, rec
	}
	type mut struct {
		name string
		fn   func(p *instancePaths, r *stateRecord)
	}
	muts := []mut{
		{"none", func(p *instancePaths, r *stateRecord) {}},
		{"version", func(p *instancePaths, r *stateRecord) { r.Version = 2 }},
		{"identity", func(p *instancePaths, r *stateRecord) { r.Identity.ID = "other" }},
		{"generation", func(p *instancePaths, r *stateRecord) { r.Generation = "x" }},
		{"task-address", func(p *instancePaths, r *stateRecord) { r.Task.Address = "unix:///x" }},
		{"bundle-changed", func(p *instancePaths, r *stateRecord) { r.Paths.Bundle = fid(9, 9) }},
		{"bundle-zero", func(p *instancePaths, r *stateRecord) {
			r.Paths.Bundle = fileIdentity{}
			p.Snapshot.Bundle = fileIdentity{}
		}},
		{"parent-zero", func(p *instancePaths, r *stateRecord) {
			r.Paths.BundleParent = fileIdentity{}
			p.Snapshot.BundleParent = fileIdentity{}
		}},
		{"log-name", func(p *instancePaths, r *stateRecord) { r.Log.Name = "x.log" }},
		{"log-kind", func(p *instancePaths, r *stateRecord) { r.Log.Kind = directoryEntry }},
		{"log-zero", func(p *instancePaths, r *stateRecord) { r.Log.Identity = fileIdentity{} }},
		{"root-only", func(p *instancePaths, r *stateRecord) { r.Paths.UnixEndpointDir = nil }},
		{"root-mismatch", func(p *instancePaths, r *stateRecord) {
			x := fid(7, 7)
			r.Paths.UnixEndpointRoot = &x
			p.Snapshot.UnixEndpointRoot = &x
		}},
		{"prepared", func(p *instancePaths, r *stateRecord) { r.Phase = recordPrepared }},
		{"prepared-clean", func(p *instancePaths, r *stateRecord) {
			r.Phase = recordPrepared
			r.ShimPID = 0
			r.Task.Socket, r.Stop.Socket = nil, nil
		}},
		{"ready-nopid", func(p *instancePaths, r *stateRecord) { r.ShimPID = 0 }},
		{"socket-name", func(p *instancePaths, r *stateRecord) {
			if r.Task.Socket != nil {
				r.Task.Socket.Name = "stop"
			} else {
				r.Task.Socket = &ownedEntry{Name: "task", Kind: socketEntry}
			}
		}},
		{"phase", func(p *instancePaths, r *stateRecord) { r.Phase = "weird" }},
	}
	for _, unix := range []bool{true, false} {
		for _, m := range muts {
			paths, rec := base(unix)
			m.fn(paths, &rec)
			p("record %v %s %s", unix, m.name, errText(validateRecord(paths, rec)))
		}
	}
	_, ready := base(true)
	b, _ := json.Marshal(ready)
	p("marshal %s", b)
	for _, in := range []string{string(b), string(b) + "  \n", string(b) + "{}", string(b) + " x", `{"version":1,"extra":2}`, `{"version":"1"}`, `{"paths":{"bundle":{"volume":1,"object":[1,2,3]}}}`,
		`{"paths":{"bundle":{"object":"AAAA"}}}`, `{"log":{"kind":300}}`, ``, `{`, `{"version":1}[`} {
		var r stateRecord
		err := decodeJSON([]byte(in), &r)
		out, _ := json.Marshal(r)
		p("decode %q %s %s", in, errText(err), out)
	}

	// controlState sequences.
	now := time.Now()
	type op func(s *controlState) string
	ops := map[string]op{
		"attach":   func(s *controlState) string { return errText(s.Attach()) },
		"stop":     func(s *controlState) string { s.RequestStop(); return "ok" },
		"begin":    func(s *controlState) string { return errText(s.BeginRPCStop()) },
		"reply":    func(s *controlState) string { return errText(s.ReplyWritten()) },
		"expire":   func(s *controlState) string { s.expireHandoff(); return "ok" },
		"stopping": func(s *controlState) string { return fmt.Sprint(s.Stopping()) },
		"attached": func(s *controlState) string {
			select {
			case <-s.Attached():
				return "true"
			default:
				return "false"
			}
		},
		"seal": func(s *controlState) string {
			ctx, cancel := contextWithCancelled()
			defer cancel()
			return errText(s.WaitAndSeal(ctx))
		},
	}
	scripts := []struct {
		future bool
		ops    string
	}{
		{true, "attached attach attached attach stopping"},
		{false, "attach stopping attached attach"},
		{true, "expire stopping attach"},
		{false, "expire stopping"},
		{true, "begin stopping attached reply reply"},
		{false, "begin stopping"},
		{true, "attach begin begin seal reply seal reply seal begin"},
		{true, "stop begin attach reply seal begin"},
		{true, "reply"},
	}
	for i, sc := range scripts {
		deadline := now.Add(-time.Hour)
		if sc.future {
			deadline = now.Add(time.Hour)
		}
		s := newControlState(deadline, time.Second)
		var out []string
		for _, o := range strings.Fields(sc.ops) {
			out = append(out, o+"="+ops[o](s))
		}
		p("state %d %v %s", i, sc.future, strings.Join(out, " "))
	}

	// Response frame observation.
	frame := func(length uint32, id uint32, typ, flags byte) []byte {
		var h [10]byte
		binary.BigEndian.PutUint32(h[:4], length)
		binary.BigEndian.PutUint32(h[4:8], id)
		h[8], h[9] = typ, flags
		return append(h[:], bytes.Repeat([]byte{0xaa}, int(length))...)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	observes := []struct {
		replies int
		data    []byte
		chunks  []int
	}{
		{1, frame(0, 1, 2, 0), nil},
		{1, frame(0, 1, 2, 0), []int{3, 3, 4}},
		{2, cat(frame(5, 3, 2, 0), frame(0, 5, 2, 0), frame(0, 7, 2, 0)), []int{1, 14, 2}},
		{1, frame(0, 2, 2, 0), nil},
		{1, frame(0, 1, 1, 0), nil},
		{1, frame(0, 1, 2, 1), nil},
		{0, frame(0, 1, 2, 0), nil},
		{1, cat(frame(0, 1, 2, 0), frame(0, 3, 2, 0), frame(0, 5, 2, 0)), nil},
		{1, frame(4<<20+1, 1, 2, 0)[:10], nil},
		{3, cat(frame(4<<20, 1, 2, 0), frame(0, 9, 2, 0)), []int{10, 4 << 20, 5, 5}},
	}
	for i, o := range observes {
		s := newControlState(now.Add(time.Hour), time.Second)
		for j := 0; j < o.replies; j++ {
			s.BeginRPCStop()
		}
		c := &taskConnection{owner: &taskTransport{state: s}}
		data := o.data
		var res []string
		chunks := append(o.chunks, len(data))
		for _, n := range chunks {
			if n > len(data) {
				n = len(data)
			}
			res = append(res, errText(c.observe(data[:n])))
			data = data[n:]
			if len(data) == 0 {
				break
			}
		}
		left := 0
		for s.ReplyWritten() == nil {
			left++
		}
		p("observe %d %s left=%d", i, strings.Join(res, ","), left)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
