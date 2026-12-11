package main

// Golden data for pkg/sentry/socket/unix/transport: scripts of endpoint
// operations (pairs, connectionless sockets, listen and accept, sends and
// receives with control messages, shutdown, readiness, queue sizes). Each
// output line is "command => result"; the C# test runs the same commands.

import (
	"bufio"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	gerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("unixtransport", goldenUnixTransport) }

// utIDs hands out endpoint ids from 1.
type utIDs struct{ next uint64 }

func (u *utIDs) UniqueID() uint64 { u.next++; return u.next }

// utRights is a fake rights message; the script log records releases.
type utRights struct {
	id  int
	log *[]string
}

func (r *utRights) Clone() transport.RightsControlMessage {
	*r.log = append(*r.log, fmt.Sprintf("clone%d", r.id))
	return &utRights{id: r.id, log: r.log}
}

func (r *utRights) TransferRights() transport.RightsControlMessage {
	*r.log = append(*r.log, fmt.Sprintf("transfer%d", r.id))
	return &utRights{id: r.id, log: r.log}
}

func (r *utRights) Release(context.Context) {
	*r.log = append(*r.log, fmt.Sprintf("release%d", r.id))
}

type utCreds struct{ id int }

func (c *utCreds) Equals(o transport.CredentialsControlMessage) bool {
	oc, ok := o.(*utCreds)
	return ok && oc.id == c.id
}

func utErr(err *syserr.Error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprintf("%s(%d)", err.String(), err.ToLinux())
}

func utTcpipErr(err tcpip.Error) string {
	if err == nil {
		return "ok"
	}
	return err.String()
}

// utData expands "text" or "text*count"; "-" is empty.
func utData(s string) []byte {
	if s == "-" {
		return nil
	}
	if i := strings.LastIndexByte(s, '*'); i > 0 {
		n, _ := strconv.Atoi(s[i+1:])
		return []byte(strings.Repeat(s[:i], n))
	}
	return []byte(s)
}

func utControl(c transport.ControlMessages) string {
	var parts []string
	if r, ok := c.Rights.(*utRights); ok && r != nil {
		parts = append(parts, fmt.Sprintf("rights%d", r.id))
	}
	if r, ok := c.Rights.(*transport.SCMRights); ok && r != nil {
		parts = append(parts, fmt.Sprintf("hostrights%d", len(r.FDs)))
	}
	if cr, ok := c.Credentials.(*utCreds); ok && cr != nil {
		parts = append(parts, fmt.Sprintf("creds%d", cr.id))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "+")
}

func utSummary(b []byte) string {
	if len(b) <= 40 {
		return strconv.Quote(string(b))
	}
	sum := 0
	for _, c := range b {
		sum = sum*31 + int(c)
	}
	return fmt.Sprintf("len%d/sum%d", len(b), sum&0xffffffff)
}

type utScript struct {
	ctx  context.Context
	ids  *utIDs
	eps  map[string]transport.Endpoint
	raw  map[string]int
	bsfd map[string]*utBoundFD
	log  []string
	outs []string
}

// utBoundFD is a host bound socket whose Accept hands out queued host
// sockets. Its notification fd is a pipe that holds one byte while a
// connection is queued.
type utBoundFD struct {
	name    string
	log     *[]string
	pending []int
	notifyR int
	notifyW int
}

func (b *utBoundFD) Close(context.Context) {
	*b.log = append(*b.log, "bsclose-"+b.name)
	for _, fd := range b.pending {
		unix.Close(fd)
	}
	b.pending = nil
	unix.Close(b.notifyR)
	unix.Close(b.notifyW)
}

func (b *utBoundFD) NotificationFD() int32 { return int32(b.notifyR) }

func (b *utBoundFD) Listen(_ context.Context, backlog int32) error {
	*b.log = append(*b.log, fmt.Sprintf("bslisten-%s-%d", b.name, backlog))
	return nil
}

func (b *utBoundFD) Accept(context.Context) (int, error) {
	if len(b.pending) == 0 {
		return -1, unix.EWOULDBLOCK
	}
	fd := b.pending[0]
	b.pending = b.pending[1:]
	if len(b.pending) == 0 {
		var one [1]byte
		unix.Read(b.notifyR, one[:])
	}
	return fd, nil
}

// utHostPair makes a host socketpair; both ends are non-blocking.
func utHostPair(stype int) (int, int) {
	fds, err := unix.Socketpair(unix.AF_UNIX, stype|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	unix.SetNonblock(fds[1], true)
	return fds[0], fds[1]
}

func utErrno(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(unix.Errno); ok {
		return fmt.Sprintf("errno=%d", int(e))
	}
	if e, ok := err.(*gerrors.Error); ok {
		return fmt.Sprintf("errno=%d", int(e.Errno()))
	}
	return "error " + err.Error()
}

func (s *utScript) bound(name string) transport.BoundEndpoint {
	if name == "" {
		return nil
	}
	return s.eps[name].(transport.BoundEndpoint)
}

func (s *utScript) run(cmd string) string {
	f := strings.Fields(cmd)
	kv := map[string]string{}
	for _, a := range f[1:] {
		if k, v, ok := strings.Cut(a, "="); ok {
			kv[k] = v
		}
	}
	ctx := s.ctx
	switch f[0] {
	case "pair":
		st := linux.SockType(mustAtoi(f[3]))
		a, b := transport.NewPair(ctx, st, s.ids)
		s.eps[f[1]], s.eps[f[2]] = a, b
		return "ok"
	case "connless":
		s.eps[f[1]] = transport.NewConnectionless(ctx)
		return "ok"
	case "conn":
		s.eps[f[1]] = transport.NewConnectioned(ctx, linux.SockType(mustAtoi(f[2])), s.ids)
		return "ok"
	case "bind":
		path := f[2]
		if path == "-" {
			path = ""
		}
		return utErr(s.eps[f[1]].Bind(transport.Address{Addr: path}))
	case "listen":
		return utErr(s.eps[f[1]].Listen(ctx, mustAtoi(f[2])))
	case "connect":
		return utErr(s.eps[f[1]].Connect(ctx, s.bound(f[2])))
	case "accept":
		var addr transport.Address
		ne, err := s.eps[f[1]].Accept(ctx, &addr)
		if err != nil {
			return utErr(err)
		}
		s.eps[f[2]] = ne
		return "ok " + strconv.Quote(addr.Addr)
	case "send":
		var c transport.ControlMessages
		if v, ok := kv["rights"]; ok {
			c.Rights = &utRights{id: mustAtoi(v), log: &s.log}
		}
		if v, ok := kv["creds"]; ok {
			c.Credentials = &utCreds{id: mustAtoi(v)}
		}
		var data [][]byte
		for _, d := range strings.Split(f[2], ",") {
			data = append(data, utData(d))
		}
		n, notify, err := s.eps[f[1]].SendMsg(ctx, data, c, s.bound(kv["to"]))
		return fmt.Sprintf("%d notify=%t %s", n, notify != nil, utErr(err))
	case "recv":
		var data [][]byte
		var bufs [][]byte
		for _, d := range strings.Split(f[2], ",") {
			b := make([]byte, mustAtoi(d))
			data = append(data, b)
			bufs = append(bufs, b)
		}
		args := transport.RecvArgs{Creds: kv["creds"] == "1", NumRights: mustAtoi(kv["rights"]), Peek: kv["peek"] == "1"}
		out, notify, err := s.eps[f[1]].RecvMsg(ctx, data, args)
		if err != nil {
			return utErr(err)
		}
		var got []byte
		left := out.RecvLen
		for _, b := range bufs {
			n := int64(len(b))
			if n > left {
				n = left
			}
			got = append(got, b[:n]...)
			left -= n
		}
		var unused []string
		for _, r := range out.UnusedRights {
			unused = append(unused, fmt.Sprintf("rights%d", r.(*utRights).id))
		}
		return fmt.Sprintf("recv=%d msg=%d src=%q data=%s ctl=%s trunc=%t unused=%s notify=%t",
			out.RecvLen, out.MsgLen, out.Source.Addr, utSummary(got), utControl(out.Control), out.ControlTrunc, strings.Join(unused, ","), notify != nil)
	case "shutdown":
		var fl tcpip.ShutdownFlags
		if strings.Contains(f[2], "r") {
			fl |= tcpip.ShutdownRead
		}
		if strings.Contains(f[2], "w") {
			fl |= tcpip.ShutdownWrite
		}
		return utErr(s.eps[f[1]].Shutdown(fl))
	case "ready":
		return fmt.Sprintf("%#x", uint64(s.eps[f[1]].Readiness(waiter.EventMask(0xffffffff))))
	case "state":
		return strconv.Itoa(int(s.eps[f[1]].State()))
	case "qsize":
		r, rerr := s.eps[f[1]].GetSockOptInt(tcpip.ReceiveQueueSizeOption)
		w, werr := s.eps[f[1]].GetSockOptInt(tcpip.SendQueueSizeOption)
		return fmt.Sprintf("recv=%d %s send=%d %s", r, utTcpipErr(rerr), w, utTcpipErr(werr))
	case "sndbuf":
		ops := s.eps[f[1]].SocketOptions()
		ops.SetSendBufferSize(int64(mustAtoi(f[2])), true)
		return fmt.Sprintf("snd=%d rcv=%d", ops.GetSendBufferSize(), ops.GetReceiveBufferSize())
	case "passcred":
		s.eps[f[1]].SocketOptions().SetPassCred(f[2] == "1")
		return "ok"
	case "creds":
		return fmt.Sprintf("passcred=%t connected=%t", s.eps[f[1]].Passcred(), s.eps[f[1]].ConnectedPasscred())
	case "addr":
		l, lerr := s.eps[f[1]].GetLocalAddress()
		r, rerr := s.eps[f[1]].GetRemoteAddress()
		return fmt.Sprintf("local=%q %s remote=%q %s", l.Addr, utTcpipErr(lerr), r.Addr, utTcpipErr(rerr))
	case "lasterr":
		return utTcpipErr(s.eps[f[1]].LastError())
	case "close":
		s.eps[f[1]].Close(ctx)
		return "ok"
	case "hostpair":
		st := mustAtoi(f[3])
		fd, peer := utHostPair(st)
		q := &waiter.Queue{}
		scme, serr := transport.NewSCMSender(fd, q, "/host/"+f[1])
		if serr != nil {
			return utErr(serr)
		}
		scme.Init()
		s.eps[f[1]] = transport.NewExternal(linux.SockType(st), s.ids, q, scme, scme)
		s.raw[f[2]] = peer
		return "ok"
	case "hostwrite":
		n, err := unix.Write(s.raw[f[1]], utData(f[2]))
		if err != nil {
			return utErrno(err)
		}
		return strconv.Itoa(n)
	case "hostread":
		b := make([]byte, mustAtoi(f[2]))
		n, err := unix.Read(s.raw[f[1]], b)
		if err != nil {
			return utErrno(err)
		}
		return fmt.Sprintf("%d %s", n, utSummary(b[:n]))
	case "hostsendfd":
		// Sends data with count pipe read ends as SCM_RIGHTS.
		var fds []int
		for i := 0; i < mustAtoi(f[3]); i++ {
			var p [2]int
			if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
				panic(err)
			}
			unix.Close(p[1])
			fds = append(fds, p[0])
		}
		err := unix.Sendmsg(s.raw[f[1]], utData(f[2]), unix.UnixRights(fds...), nil, 0)
		for _, fd := range fds {
			unix.Close(fd)
		}
		return utErrno(err)
	case "hostclose":
		return utErrno(unix.Close(s.raw[f[1]]))
	case "hostbound":
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
			panic(err)
		}
		b := &utBoundFD{name: f[1], log: &s.log, notifyR: p[0], notifyW: p[1]}
		err := s.eps[f[1]].(transport.HostBoundEndpoint).SetBoundSocketFD(ctx, b)
		if err == nil {
			s.bsfd[f[1]] = b
		}
		return utErrno(err)
	case "hostpending":
		fd, peer := utHostPair(mustAtoi(f[3]))
		b := s.bsfd[f[1]]
		if len(b.pending) == 0 {
			unix.Write(b.notifyW, []byte{1})
		}
		b.pending = append(b.pending, fd)
		s.raw[f[2]] = peer
		return "ok"
	case "log":
		out := strings.Join(s.log, ",")
		s.log = nil
		if out == "" {
			return "-"
		}
		return out
	}
	panic("unknown command " + cmd)
}

func mustAtoi(s string) int {
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

// utScripts are the scenarios. Socket types: 1 stream, 2 dgram, 5 seqpacket.
var utScripts = [][]string{
	{ // Stream pair: coalescing, partial reads, peeking, shutdown.
		"pair a b 1", "state a", "ready a", "ready b", "addr a", "qsize a",
		"send a hello,world", "send a !", "qsize a", "qsize b", "ready b",
		"recv b 3 creds=0 rights=0", "recv b 4,4 creds=0 rights=0 peek=1", "recv b 100 creds=0 rights=0",
		"recv b 10 creds=0 rights=0", "send b x*0", "send a -", "shutdown a w", "ready b", "ready a",
		"recv b 10 creds=0 rights=0", "send a z", "shutdown b r", "ready b", "close a", "ready b", "recv b 1 creds=0 rights=0", "close b", "log",
	},
	{ // Stream control messages: rights stop coalescing, creds must match.
		"pair a b 1", "send a one rights=1", "send a two rights=2", "send a three", "recv b 100 creds=0 rights=1", "log",
		"recv b 100 creds=0 rights=0", "log", "recv b 100 creds=0 rights=1", "recv b 100 creds=0 rights=0",
		"send a c1 creds=7", "send a c2 creds=7", "send a c3 creds=8", "send a c4", "recv b 100 creds=1 rights=0",
		"recv b 100 creds=1 rights=0", "recv b 100 creds=1 rights=0", "recv b 100 creds=0 rights=0",
		"send a p rights=3 creds=4", "recv b 100 creds=1 rights=1 peek=1", "log", "recv b 100 creds=1 rights=1", "close a", "close b", "log",
	},
	{ // Stream flow control: truncation at the limit and write space.
		"pair a b 1", "send a abcdefgh*30000", "send a abcdefgh*10000", "send a q", "ready a", "qsize a", "qsize b",
		"recv b 100000 creds=0 rights=0", "ready a", "recv b 200000 creds=0 rights=0", "ready a", "sndbuf a 1000", "sndbuf a 100000000",
		"send a abcdefgh*30000", "recv b 10 creds=0 rights=0", "close b", "send a again", "ready a", "lasterr a", "close a",
	},
	{ // Seqpacket pair: message boundaries, truncation, oversized sends.
		"pair a b 5", "send a first", "send a second,part", "send a -", "recv b 3 creds=0 rights=0", "recv b 100 creds=0 rights=0 peek=1",
		"recv b 3,3 creds=0 rights=0", "recv b 10 creds=0 rights=0", "recv b 10 creds=0 rights=0", "send a x*300000",
		"send a m rights=5", "recv b 10 creds=0 rights=0", "log", "shutdown b w", "ready a", "recv a 1 creds=0 rights=0", "send b x",
		"close b", "ready a", "recv a 1 creds=0 rights=0", "send a y", "close a", "log",
	},
	{ // Datagram pair.
		"pair a b 2", "send a d1", "send a -", "recv b 10 creds=0 rights=0", "recv b 10 creds=0 rights=0", "recv b 10 creds=0 rights=0",
		"shutdown a rw", "ready a", "ready b", "close a", "close b",
	},
	{ // Connectionless endpoints: bind, sendto, connect, shutdown.
		"connless s", "connless c", "state s", "ready s", "addr s", "bind s /tmp/srv", "bind s /tmp/x", "bind c -", "state s", "addr s",
		"send c hi to=s", "send c hi", "recv s 10 creds=0 rights=0", "bind c /tmp/cli", "send c msg rights=9 to=s",
		"recv s 2 creds=0 rights=1", "log", "connect c s", "state c", "addr c", "ready c", "send c connected", "qsize c", "qsize s",
		"recv s 100 creds=0 rights=0", "listen s 5", "accept s x", "shutdown c w", "send c late", "ready c",
		"connless d", "send d direct to=s", "close s", "send d after to=s", "connect d s", "recv s 1 creds=0 rights=0", "close c", "close d", "log",
	},
	{ // Listen and accept for stream sockets.
		"conn srv 1", "listen srv 2", "bind srv /sock", "listen srv 2", "bind srv /other", "state srv", "ready srv", "addr srv",
		"conn c1 1", "conn c2 1", "conn c3 1", "conn d 2", "connect c1 srv", "connect c2 srv", "connect c3 srv", "connect d srv",
		"ready srv", "state c1", "addr c1", "accept srv s1", "addr s1", "connect c1 srv", "send c1 ping", "recv s1 10 creds=0 rights=0",
		"send s1 pong", "recv c1 10 creds=0 rights=0", "listen srv 0", "listen srv 1", "accept srv s2", "accept srv s3",
		"connect srv c1", "conn e 1", "connect e e", "close c2", "ready c1", "close srv", "ready c1", "close c1", "ready s1",
		"recv s1 1 creds=0 rights=0", "close s1", "close c3", "close e", "close d", "log",
	},
	{ // Credentials passing and peer passcred.
		"conn srv 5", "bind srv /p", "passcred srv 1", "listen srv 1", "conn c 5", "creds c", "connect c srv", "accept srv s",
		"creds s", "creds c", "passcred c 1", "creds s", "creds c", "send c x creds=3", "recv s 10 creds=1 rights=0",
		"send c a,b,c", "recv s 2,1 creds=0 rights=0", "close s", "close c", "close srv",
	},
	{ // Unread data on close resets the peer.
		"pair a b 1", "send a unread", "close b", "recv a 10 creds=0 rights=0", "send a x", "ready a", "close a",
		"pair c d 5", "send d data", "close c", "recv d 1 creds=0 rights=0", "close d",
	},
	{ // Host stream endpoint: data both ways, peeking, rights, shutdown.
		"hostpair a p 1", "state a", "ready a", "addr a", "qsize a", "creds a", "send a hello,world", "hostread p 100",
		"hostwrite p reply", "ready a", "recv a 3 creds=0 rights=0", "recv a 2,10 creds=0 rights=0 peek=1",
		"recv a 100 creds=0 rights=0", "recv a 10 creds=0 rights=0", "send a x rights=1", "log", "send a -",
		"hostsendfd p fdmsg 2", "recv a 100 creds=0 rights=1", "hostsendfd p more 1", "recv a 100 creds=0 rights=0",
		"hostwrite p tail", "recv a 2,2,2 creds=0 rights=0", "shutdown a w", "hostread p 10", "ready a", "send a late",
		"hostwrite p after", "shutdown a r", "ready a", "recv a 10 creds=0 rights=0", "hostclose p", "ready a",
		"recv a 10 creds=0 rights=0", "close a", "log",
	},
	{ // Host seqpacket and datagram endpoints: boundaries and truncation.
		"hostpair a p 5", "send a m1", "send a m2,m3", "hostread p 1", "hostread p 10", "hostwrite p longmessage",
		"recv a 4 creds=0 rights=0", "recv a 4 creds=0 rights=0", "send a x*5000000", "hostwrite p z",
		"recv a 1 creds=0 rights=0 peek=1", "recv a 10 creds=0 rights=0", "close a", "hostread p 10", "hostclose p",
		"hostpair c q 2", "send c d1", "hostread q 10", "hostwrite q d2", "hostwrite q d3", "ready c",
		"recv c 1 creds=0 rights=0", "recv c 10 creds=0 rights=0", "recv c 10 creds=0 rights=0", "shutdown c rw",
		"ready c", "close c", "hostread q 10", "hostclose q",
	},
	{ // Accepting host connections through a bound socket fd.
		"conn srv 1", "hostbound srv", "hostbound srv", "log", "hostpending srv p 1",
		"hostpending srv p2 1", "bind srv /hsock", "listen srv 3", "log", "ready srv", "accept srv s", "addr s",
		"ready srv", "accept srv s2", "ready srv", "accept srv s3", "listen srv 4", "log", "send s ping",
		"hostread p 10", "hostwrite p pong", "recv s 10 creds=0 rights=0", "creds s", "close s", "hostread p 10",
		"send s2 two", "hostread p2 10", "close s2", "close srv", "log", "hostclose p", "hostclose p2",
	},
}

func goldenUnixTransport(dir string) error {
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		for i, script := range utScripts {
			s := &utScript{ctx: context.Background(), ids: &utIDs{}, eps: map[string]transport.Endpoint{}, raw: map[string]int{}, bsfd: map[string]*utBoundFD{}}
			fmt.Fprintf(w, "script %d\n", i)
			for _, cmd := range script {
				fmt.Fprintf(w, "%s => %s\n", cmd, s.run(cmd))
			}
			// Every endpoint name the script created, for reference.
			var names []string
			for n := range s.eps {
				names = append(names, n)
			}
			sort.Strings(names)
			fmt.Fprintf(w, "endpoints %s\n", strings.Join(names, ","))
		}
	})
}
