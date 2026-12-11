package main

// The rpcfs steps of the scripted control client. mount.serve keeps its
// stream open and answers rpcfs requests from a small in-memory tree;
// rpcfs.log prints the requests answered since the last rpcfs.log, with the
// request JSON as the sandbox sent it; "mount.unserve TARGET" closes the
// stream (FrameCancel) and waits until the sandbox drops the mount.
// mount.attach sends a mount.add bind request with the source directory
// as an SCM_RIGHTS descriptor. net.dial relays one exchange over the stream;
// with \"retry\" in its parameters it retries a refused dial. The C# twin is
// tools/Gvx.SdkBoot.Cli/Rpcfs.cs.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

type rpcfsState struct {
	mu    sync.Mutex
	peers []*rpcfsPeer
	log   []string
}

// rpcfsPeer serves the rpcfs requests of one mount.serve stream.
type rpcfsPeer struct {
	target string
	st     *control.Stream
	nodes  map[string]*rpcfsNode
	ino    uint64
	done   chan struct{}
}

type rpcfsNode struct {
	mode   uint32
	ino    uint64
	data   []byte
	target string
}

func newRPCFSPeer(target string, st *control.Stream, single bool) *rpcfsPeer {
	p := &rpcfsPeer{target: target, st: st, nodes: map[string]*rpcfsNode{}, ino: 1000, done: make(chan struct{})}
	if single {
		p.add(".", 0o100644, "single rpcfs file\n", "")
		return p
	}
	p.add(".", 0o40755, "", "")
	p.add("hello.txt", 0o100644, "hello from rpcfs\n", "")
	p.add("sub", 0o40755, "", "")
	p.add("sub/a.txt", 0o100600, "a\n", "")
	p.add("link", 0o120777, "", "hello.txt")
	return p
}

func (p *rpcfsPeer) add(rel string, mode uint32, data, target string) *rpcfsNode {
	p.ino++
	n := &rpcfsNode{mode: mode, ino: p.ino, data: []byte(data), target: target}
	p.nodes[rel] = n
	return n
}

func rpcfsParent(rel string) string {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i]
	}
	return "."
}

func (p *rpcfsPeer) entry(rel string, n *rpcfsNode) *control.RPCFSEntry {
	name := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		name = rel[i+1:]
	}
	if rel == "." {
		name = ""
	}
	size := int64(len(n.data))
	if n.mode&0o170000 == 0o120000 {
		size = int64(len(n.target))
	}
	const t = 1700000000000000000
	return &control.RPCFSEntry{Name: name, Ino: n.ino, Mode: n.mode, Size: size, Nlink: 1, AtimeNS: t, MtimeNS: t, CtimeNS: t}
}

func (p *rpcfsPeer) dirOK(rel string) int {
	d, ok := p.nodes[rpcfsParent(rel)]
	if !ok {
		return control.LinuxENOENT
	}
	if d.mode&0o170000 != 0o40000 {
		return control.LinuxENOTDIR
	}
	return 0
}

func (p *rpcfsPeer) hasKids(rel string) bool {
	for k := range p.nodes {
		if k != "." && rpcfsParent(k) == rel {
			return true
		}
	}
	return false
}

// handle answers one request.
func (p *rpcfsPeer) handle(req control.RPCFSRequest) control.RPCFSResponse {
	resp := control.RPCFSResponse{ID: req.ID}
	n, ok := p.nodes[req.Path]
	isDir := ok && n.mode&0o170000 == 0o40000
	fail := func(errno int) control.RPCFSResponse {
		resp.Errno = errno
		return resp
	}
	switch req.Op {
	case "stat":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		resp.Entry = p.entry(req.Path, n)
	case "readdir":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if !isDir {
			return fail(control.LinuxENOTDIR)
		}
		var names []string
		for rel := range p.nodes {
			if rel != "." && rpcfsParent(rel) == req.Path {
				names = append(names, rel)
			}
		}
		sort.Strings(names)
		for _, rel := range names {
			resp.Entries = append(resp.Entries, *p.entry(rel, p.nodes[rel]))
		}
	case "read":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if isDir {
			return fail(control.LinuxEISDIR)
		}
		if req.Offset < int64(len(n.data)) {
			resp.Data = n.data[req.Offset:min(req.Offset+req.Length, int64(len(n.data)))]
		}
	case "write":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if end := req.Offset + int64(len(req.Data)); end > int64(len(n.data)) {
			n.data = append(n.data, make([]byte, end-int64(len(n.data)))...)
		}
		copy(n.data[req.Offset:], req.Data)
		resp.Written = int64(len(req.Data))
	case "create":
		if e := p.dirOK(req.Path); e != 0 {
			return fail(e)
		}
		if ok {
			if req.Flags&control.LinuxOExcl != 0 {
				return fail(control.LinuxEEXIST)
			}
		} else {
			n = p.add(req.Path, 0o100000|req.Mode&0o7777, "", "")
		}
		resp.Entry = p.entry(req.Path, n)
	case "mkdir", "symlink":
		if e := p.dirOK(req.Path); e != 0 {
			return fail(e)
		}
		if ok {
			return fail(control.LinuxEEXIST)
		}
		if req.Op == "mkdir" {
			p.add(req.Path, 0o40000|req.Mode&0o7777, "", "")
		} else {
			p.add(req.Path, 0o120777, "", req.Target)
		}
	case "unlink":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if isDir {
			return fail(control.LinuxEISDIR)
		}
		delete(p.nodes, req.Path)
	case "rmdir":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if !isDir {
			return fail(control.LinuxENOTDIR)
		}
		if p.hasKids(req.Path) {
			return fail(control.LinuxENOTEMPTY)
		}
		delete(p.nodes, req.Path)
	case "rename":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if isDir && p.hasKids(req.Path) {
			return fail(control.LinuxEXDEV)
		}
		delete(p.nodes, req.Path)
		p.nodes[req.NewPath] = n
	case "truncate":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if req.Size < int64(len(n.data)) {
			n.data = n.data[:req.Size]
		} else {
			n.data = append(n.data, make([]byte, req.Size-int64(len(n.data)))...)
		}
	case "chmod":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		n.mode = n.mode&0o170000 | req.Mode&0o7777
	case "utimens", "watch", "unwatch":
		if !ok {
			return fail(control.LinuxENOENT)
		}
	case "readlink":
		if !ok {
			return fail(control.LinuxENOENT)
		}
		if n.mode&0o170000 != 0o120000 {
			return fail(control.LinuxEINVAL)
		}
		resp.Entry = &control.RPCFSEntry{LinkTarget: n.target}
	default:
		return fail(control.LinuxEOPNOTSUPP)
	}
	return resp
}

// rpcfsServe answers requests until the stream ends, logging each request.
func (s *ctlScript) rpcfsServe(ctx context.Context, p *rpcfsPeer) {
	defer close(p.done)
	for {
		ev, err := p.st.RecvEvent(ctx)
		if err != nil {
			return
		}
		if ev.Type != "rpcfs.req" {
			continue
		}
		var req control.RPCFSRequest
		_ = json.Unmarshal(ev.Data, &req)
		resp := p.handle(req)
		s.rpc.mu.Lock()
		s.rpc.log = append(s.rpc.log, fmt.Sprintf("%s req %s errno=%d", p.target, ev.Data, resp.Errno))
		s.rpc.mu.Unlock()
		if err := p.st.SendEvent(ctx, "rpcfs.resp", resp); err != nil {
			return
		}
	}
}

func (s *ctlScript) mountServe(ctx context.Context, c *control.Client, params json.RawMessage) {
	var req control.MountServeRequest
	_ = json.Unmarshal(params, &req)
	st, err := c.OpenStream(ctx, control.MethodMountServe, params)
	if err != nil {
		s.printf("ctl mount.serve: %s\n", errText(err))
		return
	}
	var resp json.RawMessage
	if err := st.WaitResponse(ctx, &resp); err != nil {
		st.Close()
		s.printf("ctl mount.serve: %s\n", errText(err))
		return
	}
	s.printf("ctl mount.serve: ok %s\n", normJSON(resp))
	p := newRPCFSPeer(req.Target, st, req.SingleFile)
	s.rpc.mu.Lock()
	s.rpc.peers = append(s.rpc.peers, p)
	s.rpc.mu.Unlock()
	go s.rpcfsServe(ctx, p)
}

// rpcfsLog prints and clears the requests that the peers answered.
func (s *ctlScript) rpcfsLog() {
	s.rpc.mu.Lock()
	l := s.rpc.log
	s.rpc.log = nil
	s.rpc.mu.Unlock()
	s.printf("ctl rpcfs.log: %d\n", len(l))
	for _, line := range l {
		s.printf("  %s\n", line)
	}
}

// mountUnserve closes the serve stream of target and waits until the
// sandbox drops the mount.
func (s *ctlScript) mountUnserve(ctx context.Context, c *control.Client, target string) {
	s.rpc.mu.Lock()
	var p *rpcfsPeer
	for _, q := range s.rpc.peers {
		if q.target == target {
			p = q
		}
	}
	s.rpc.mu.Unlock()
	if p == nil {
		s.printf("ctl mount.unserve: no stream for %s\n", target)
		return
	}
	p.st.Cancel(nil)
	<-p.done
	for i := 0; i < 500; i++ {
		var list control.MountListResponse
		if err := c.Call(ctx, control.MethodMountList, nil, &list); err != nil {
			s.printf("ctl mount.unserve: %s\n", errText(err))
			return
		}
		found := false
		for _, m := range list.Mounts {
			found = found || m.Target == target
		}
		if !found {
			s.printf("ctl mount.unserve: ok %s gone\n", target)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.printf("ctl mount.unserve: %s still mounted\n", target)
}

// mountAttach opens the source directory of a mount.add bind request and
// passes it over SCM_RIGHTS, as rungvx does for a locked-down sandbox.
func (s *ctlScript) mountAttach(ctx context.Context, c *control.Client, params json.RawMessage) {
	var req control.MountAddRequest
	_ = json.Unmarshal(params, &req)
	fd, err := syscall.Open(req.Source, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		s.printf("ctl mount.attach: open: %v\n", err)
		return
	}
	var resp json.RawMessage
	err = c.Call(ctx, control.MethodMountAdd, params, &resp, fd)
	_ = syscall.Close(fd)
	if err != nil {
		s.printf("ctl mount.attach: %s\n", errText(err))
		return
	}
	s.printf("ctl mount.attach: ok %s\n", normJSON(resp))
}

// netDial opens a net.dial stream, retrying while the guest listener is not
// up yet; on success it sends "host dial\n", half-closes, and prints the
// reply. A refused dial prints its error as other RPC errors do.
func (s *ctlScript) netDial(ctx context.Context, c *control.Client, params json.RawMessage) {
	var (
		st   *control.Stream
		resp json.RawMessage
		err  error
	)
	for i := 0; i < 100; i++ {
		st, err = c.OpenStream(ctx, control.MethodNetDial, params)
		if err == nil {
			err = st.WaitResponse(ctx, &resp)
			if err != nil {
				st.Close()
			}
		}
		if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(string(params), "retry") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		s.printf("ctl net.dial: %s\n", errText(err))
		return
	}
	defer st.Close()
	_ = st.WriteData(ctx, control.ChannelGeneric, []byte("host dial\n"), false)
	_ = st.CloseChannel(control.ChannelGeneric)
	got, rerr := io.ReadAll(st.ChannelReader(ctx, control.ChannelGeneric))
	s.printf("ctl net.dial: ok %s got=%q read=%v\n", normJSON(resp), got, rerr == nil)
}
