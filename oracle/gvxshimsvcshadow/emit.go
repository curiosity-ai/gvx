//go:build ignore

package main

// Emitter for the internal/gvxshim service shadow build
// (oracle/golden_gvxshim.go, service.txt). It drives the ttRPC task and
// sandbox handlers of service.go with chosen metadata and identifiers, one
// script of calls per fresh control state, and prints each reply. Metadata
// keys always carry values, as metadata decoded from a ttRPC request does.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	sandbox "github.com/containerd/containerd/api/runtime/sandbox/v1"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/ttrpc"
	"google.golang.org/grpc/status"
)

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + strings.ReplaceAll(err.Error(), "\n", "|")
}

// mdText prints metadata with sorted keys.
func mdText(md ttrpc.MD) string {
	if md == nil {
		return "none"
	}
	keys := make([]string, 0, len(md))
	for k := range md {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, md[k]))
	}
	return strings.Join(parts, ",")
}

func statusText(err error) string {
	st, _ := status.FromError(err)
	return fmt.Sprintf("%d %q", st.Code(), st.Message())
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	gen := strings.Repeat("0f", 32)
	id := instanceIdentity{Owner: "1000", ContainerdAddress: "unix:///run/containerd/containerd.sock", Namespace: "k8s.io", ID: "abc", Bundle: "/run/b"}
	now := time.Now()
	live := func() *controlState { return newControlState(now.Add(time.Hour), time.Second) }

	bad := id
	bad.Namespace = ""
	news := []struct {
		id    instanceIdentity
		gen   string
		pid   uint32
		state *controlState
	}{
		{id, gen, 7, live()},
		{bad, gen, 7, live()},
		{id, "xyz", 7, live()},
		{id, gen, 0, live()},
		{id, gen, 7, nil},
	}
	for i, n := range news {
		_, err := newService(n.id, n.gen, n.pid, n.state)
		p("new %d %s", i, errText(err))
	}

	ns := func(v ...string) ttrpc.MD { return ttrpc.MD{namespaceMetadata: v} }
	probe := func(v ...string) ttrpc.MD { return ttrpc.MD{namespaceMetadata: {"k8s.io"}, startupProbeMetadata: v} }
	good := ns("k8s.io")
	type call struct {
		method string
		md     ttrpc.MD
		id     string
	}
	scripts := [][]call{
		{{"connect", nil, "abc"}, {"connect", ns(), "abc"}, {"connect", ns(""), "abc"}, {"connect", ns("a", "b"), "abc"}, {"connect", ns("other"), "abc"}},
		{{"connect", good, "-bad"}, {"connect", good, ""}, {"connect", good, "abd"}, {"shutdown", good, "x y"}},
		{{"connect", probe(gen), "abc"}, {"connect", probe("nope"), "abc"}, {"connect", probe(gen, gen), "abc"}},
		{{"shutdown", probe(gen), "abc"}, {"createsandbox", probe(gen), "abc"}, {"shutdownsandbox", probe(gen), "abc"}},
		{{"connect", good, "abc"}, {"connect", good, "abc"}, {"connect", probe(gen), "abc"}, {"shutdown", good, "abc"}, {"shutdown", good, "abc"},
			{"connect", probe(gen), "abc"}, {"connect", good, "abc"}},
		{{"createsandbox", good, "abc"}, {"createsandbox", good, "abd"}, {"shutdownsandbox", good, "abc"}, {"shutdownsandbox", good, "abc"},
			{"createsandbox", good, "abc"}},
		{{"shutdown", good, "abc"}, {"connect", good, "abc"}},
		{{"shutdownsandbox", good, "abc"}, {"createsandbox", good, "abc"}},
	}
	for i, sc := range scripts {
		svc, err := newService(id, gen, 4242, live())
		if err != nil {
			panic(err)
		}
		for _, c := range sc {
			ctx := context.Background()
			if c.md != nil {
				ctx = ttrpc.WithMetadata(ctx, c.md)
			}
			var res string
			switch c.method {
			case "connect":
				r, err := svc.Connect(ctx, &task.ConnectRequest{ID: c.id})
				if err == nil {
					res = fmt.Sprintf("shim=%d task=%d version=%q", r.GetShimPid(), r.GetTaskPid(), r.GetVersion())
				} else {
					res = statusText(err)
				}
			case "shutdown":
				_, err := svc.Shutdown(ctx, &task.ShutdownRequest{ID: c.id})
				res = "empty"
				if err != nil {
					res = statusText(err)
				}
			case "createsandbox":
				r, err := svc.CreateSandbox(ctx, &sandbox.CreateSandboxRequest{SandboxID: c.id})
				res = fmt.Sprintf("nil=%v", r == nil)
				if err != nil {
					res = statusText(err)
				}
			case "shutdownsandbox":
				_, err := svc.ShutdownSandbox(ctx, &sandbox.ShutdownSandboxRequest{SandboxID: c.id})
				res = "response"
				if err != nil {
					res = statusText(err)
				}
			}
			p("call %d %s %s %q %s stopping=%v", i, c.method, mdText(c.md), c.id, res, svc.state.Stopping())
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
