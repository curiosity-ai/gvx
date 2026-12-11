package main

// Golden data for pkg/sentry/fsimpl/mqfs. mqState adds POSIX message queue
// commands to the sentry filesystem interpreter (golden_sentryfs.go), which
// falls back to the vfs interpreter (golden_vfs.go). A real mq.Registry
// sits on a real mqfs.RegistryImpl, and a fake IPC namespace in the
// context hands it to mqfs.FilesystemType.GetFilesystem, so scripts reach
// the queues both through mq_open and through a mounted mqueue filesystem.
// The step runs its scripts several times and fails unless the runs agree.
// The C# replay lives in tests/Gvx.Tests/MqfsGoldenTests.cs.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mqfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/kernel/mq"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("mqfs", goldenMqfs) }

// mqfsIPCNS is a fake IPC namespace that counts DecRef calls.
type mqfsIPCNS struct {
	reg  *mq.Registry
	decs int
}

func (n *mqfsIPCNS) PosixQueues() *mq.Registry  { return n.reg }
func (n *mqfsIPCNS) DecRef(ctx context.Context) { n.decs++ }
func (n *mqfsIPCNS) String() string             { return fmt.Sprintf("decs=%d", n.decs) }

// mqfsCtx adds the IPC namespace and a thread group ID to the context.
type mqfsCtx struct {
	context.Context
	mqs *mqState
}

func (c *mqfsCtx) Value(key any) any {
	switch key {
	case ipc.CtxIPCNamespace:
		if c.mqs.ns == nil {
			return nil
		}
		return c.mqs.ns
	case auth.CtxThreadGroupID:
		return int32(c.mqs.tgid)
	}
	return c.Context.Value(key)
}

// mqState is the mqfs interpreter state.
type mqState struct {
	sf   *sfState
	ns   *mqfsIPCNS
	impl *mqfs.RegistryImpl
	tgid int
}

func mqfsAccess(s string) mq.AccessType {
	switch s {
	case "r":
		return mq.ReadOnly
	case "w":
		return mq.WriteOnly
	case "rw":
		return mq.ReadWrite
	}
	return mq.AccessType(vtInt(s))
}

// run executes one command. Commands it does not add go to the sentry
// filesystem interpreter.
func (m *mqState) run(line string) string {
	f := strings.Fields(line)
	if f[0] == "newmq" {
		m.sf = &sfState{}
		m.sf.reset()
		m.sf.vt.ctx = &mqfsCtx{Context: m.sf.vt.ctx, mqs: m}
		m.ns = &mqfsIPCNS{}
		m.impl = nil
		m.tgid = 1
		return "ok"
	}
	st := m.sf.vt
	ctx := st.ctx
	switch f[0] {
	case "mqinit":
		st.vfs.MustRegisterFilesystemType(mqfs.Name, &mqfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		impl, err := mqfs.NewRegistryImpl(ctx, st.vfs, st.creds)
		if err != nil {
			return sfErr(err)
		}
		m.impl = impl
		m.ns.reg = mq.NewRegistry(st.creds.UserNamespace, impl)
		return "ok"
	case "mqnons":
		m.ns = nil
		return "ok"
	case "mqnoreg":
		m.ns = &mqfsIPCNS{}
		return "ok"
	case "mqns":
		return "ok " + m.ns.String()
	case "mqtgid":
		m.tgid = int(vtInt(f[1]))
		return "ok"
	case "mqopen":
		// mqopen <fd> <name> <access> <create> <excl> <block> <mode> [maxmsg msgsize]
		opts := mq.OpenOpts{
			Name:      vtPathArg(f[2]),
			Access:    mqfsAccess(f[3]),
			Create:    f[4] == "1",
			Exclusive: f[5] == "1",
			Block:     f[6] == "1",
		}
		var attr *linux.MqAttr
		if len(f) > 9 {
			attr = &linux.MqAttr{MqMaxmsg: vtInt(f[8]), MqMsgsize: vtInt(f[9])}
		}
		reg := m.ns.reg
		nfd, err := reg.FindOrCreate(ctx, opts, linux.FileMode(vtOct(f[7])), attr)
		if err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok flags=%x r=%t w=%t %s", nfd.StatusFlags(), nfd.IsReadable(), nfd.IsWritable(), st.vdString(nfd.VirtualDentry()))
	case "mqunlink":
		return sfErr(m.ns.reg.Remove(ctx, vtPathArg(f[1])))
	case "mqdestroy":
		m.ns.reg.Destroy(ctx)
		return "ok"
	case "mqlong":
		// mqlong <n> <op>: a name of n bytes.
		name := strings.Repeat("q", int(vtInt(f[1])))
		if f[2] == "unlink" {
			return sfErr(m.ns.reg.Remove(ctx, name))
		}
		nfd, err := m.ns.reg.FindOrCreate(ctx, mq.OpenOpts{Name: name, Access: mq.ReadWrite, Create: true}, 0o644, nil)
		if err != nil {
			return sfErr(err)
		}
		nfd.DecRef(ctx)
		return "ok"
	case "mqstat":
		s, err := st.vfs.StatAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.StatOptions{Mask: linux.STATX_ALL})
		if err != nil {
			return sfErr(err)
		}
		return "ok " + pipefsStatString(s)
	case "mqfstat":
		s, err := st.fds[f[1]].Stat(ctx, vfs.StatOptions{Mask: linux.STATX_ALL})
		if err != nil {
			return sfErr(err)
		}
		return "ok " + pipefsStatString(s)
	case "mqfsetstat":
		err := st.fds[f[1]].SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(vtOct(f[2]))}})
		return sfErr(err)
	case "mqfdinfo":
		fd := st.fds[f[1]]
		return fmt.Sprintf("ok epollable=%t locks=%t", fd.Epollable(), fd.SupportsLocks())
	}
	return m.sf.run(line)
}

var mqfsScripts = []string{
	// mq_open, mq_unlink, and the queue files.
	`newmq
mqinit
mqopen a q1 rw 1 0 0 0644
mqopen b q1 r 1 1 0 0644
mqopen b q1 r 0 0 0 0644
mqopen c q1 w 1 0 1 0600
mqopen d q2 r 0 0 0 0644
mqopen e q3 rw 1 0 0 0640 10 512
mqopen e2 q4 rw 1 0 0 0640 0 512
mqopen e3 q4 rw 1 0 0 0640 10 0
mqopen e4 q4 rw 1 0 0 0640 70000 16
mqopen e5 q4 rw 1 0 0 0640 20 16
mqopen e6 q4 rw 1 0 0 0640 10 9000
mqopen f '' rw 1 0 0 0644
mqopen f a/b rw 1 0 0 0644
mqopen f . rw 1 0 0 0644
mqopen f .. rw 1 0 0 0644
mqlong 255 open
mqlong 256 open
mqlong 256 unlink
mqlong 255 unlink
mqfstat a
mqfstat b
mqfstat e
fstat c
read a 100
read a 100
seek a 0 0
read a 7
pread a 5 6
seek a 2 1
seek a 0 2
read c 10
write a x
pwrite a 0 x
readiness a ffff
readiness b ffff
readiness c ffff
mqfsetstat a 0600
mqfdinfo a
fstatfs a
setfl c rdwr|nonblock
mqtgid 5
close a
close b
close c
mqunlink q1
mqunlink q1
mqunlink q2
mqopen g q1 rw 0 0 0 0644
mqopen g q3 rw 0 0 0 0644
close g
close e
mqns
mqdestroy
`,
	// The mqueue filesystem mounted in the tree.
	`newmq
mqinit
mqopen a q1 rw 1 0 0 0644
mqopen b q2 w 1 0 0 0600
mkdir /mq 0755
mount none /mq type=mqueue
mqns
mqstat /mq
mqstat /mq/q1
mqstat /mq/q2
mqstat /mq/none
stat /mq/q1
open d /mq rdonly|directory 0
dirents d
seek d 0 2
seek d 0 0
open x /mq/q1 rdonly 0
read x 200
open y /mq/q2 rdwr 0
open z /mq/new rdwr|creat 0644
mkdir /mq/sub 0755
symlink q1 /mq/ln
mknod /mq/node 0644
rename /mq/q1 /mq/q9
chmod /mq 0700
chmod /mq/q1 0600
statfs /mq
pathname /mq/q1
as user
open u /mq/q2 rdonly 0
mqopen u2 q2 r 0 0 0 0644
mqopen u3 q1 r 0 0 0 0644
unlink /mq/q1
mqunlink q1
mqopen u4 qu rw 1 0 0 0600
as root
unlink /mq/q2
mqstat /mq/q2
mqopen h q2 rw 0 0 0 0644
unlink /mq/qu
unlink /mq/none
close d
open d /mq rdonly|directory 0
dirents d
close d
close x
close a
close b
mkdir /mq2 0755
mount none /mq2 type=mqueue
mqstat /mq2/q1
mqns
mqnoreg
mkdir /mq3 0755
mount none /mq3 type=mqueue
mqnons
mount none /mq3 type=mqueue
`,
}

func goldenMqfs(dir string) error {
	var outs []string
	for run := 0; run < 4; run++ {
		var b strings.Builder
		for _, script := range mqfsScripts {
			m := &mqState{}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, m.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("mqfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
