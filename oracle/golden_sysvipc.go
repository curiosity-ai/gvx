package main

// Golden data for pkg/sentry/kernel/ipc, semaphore, msgqueue, and mq. A
// random scenario driver calls the real registries and prints every input it
// draws, then the result. tests/Gvx.Tests/SysvIpcGoldenTests.cs replays the
// operation lines and compares the result lines.
//
// The context's Block returns EINTR at once, so the blocking paths of
// msgsnd and msgrcv end deterministically. Semaphore waits return their
// channel; the "waiters" operation polls every pending channel.

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/kernel/mq"
	"z.gfire.dev/gvx/pkg/sentry/kernel/msgqueue"
	"z.gfire.dev/gvx/pkg/sentry/kernel/semaphore"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("sysvipc", goldenSysvIpc) }

// ipcCtx is the task context of the scenarios.
type ipcCtx struct {
	context.Context
	creds   *auth.Credentials
	clock   *ktime.SyntheticClock
	tgid    int32
	hasTgid bool
	extra   map[any]any
}

func (c *ipcCtx) Value(key any) any {
	switch key {
	case auth.CtxCredentials:
		return c.creds
	case ktime.CtxRealtimeClock:
		return c.clock
	case auth.CtxThreadGroupID:
		if c.hasTgid {
			return c.tgid
		}
		return nil
	}
	if v, ok := c.extra[key]; ok {
		return v
	}
	return c.Context.Value(key)
}

// Block fails at once, as if the task were interrupted.
func (c *ipcCtx) Block(<-chan struct{}) error { return linuxerr.ErrInterrupted }

func ipcErr(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(*errors.Error); ok {
		return fmt.Sprintf("err=%d", e.Errno())
	}
	panic(fmt.Sprintf("unexpected error %v", err))
}

// ipcCreds are the credentials scenarios switch between:
// root, u1000, u2000 (group 1000), u3000 (extra group 1000), u4000, a user
// in a child namespace (kuid 1000), and root forked into that namespace.
var ipcCredNames = []string{"root", "u1000", "u2000", "u3000", "u4000", "child", "childroot"}

func ipcMakeCreds() []*auth.Credentials {
	ns := auth.NewRootUserNamespace()
	root := auth.NewRootCredentials(ns)
	child, err := root.NewChildUserNamespace()
	if err != nil {
		panic(err)
	}
	ctx := &ipcCtx{Context: context.Background(), creds: root}
	if err := child.SetUIDMap(ctx, []auth.IDMapEntry{{FirstID: 0, FirstParentID: 1000, Length: 10}}); err != nil {
		panic(err)
	}
	if err := child.SetGIDMap(ctx, []auth.IDMapEntry{{FirstID: 0, FirstParentID: 1000, Length: 10}}); err != nil {
		panic(err)
	}
	return []*auth.Credentials{
		root,
		auth.NewUserCredentials(1000, 1000, nil, nil, ns),
		auth.NewUserCredentials(2000, 1000, nil, nil, ns),
		auth.NewUserCredentials(3000, 3000, []auth.KGID{1000}, nil, ns),
		auth.NewUserCredentials(4000, 4000, nil, nil, ns),
		auth.NewUserCredentials(1000, 1000, nil, nil, child),
		root.ForkIntoUserNamespace(child),
	}
}

func ipcPerm(p linux.IPCPerm) string {
	return fmt.Sprintf("key=%d uid=%d gid=%d cuid=%d cgid=%d mode=%o seq=%d", p.Key, p.UID, p.GID, p.CUID, p.CGID, p.Mode, p.Seq)
}

// ipcText returns the text of a message: n bytes derived from seed.
func ipcSemInfo(i *linux.SemInfo) string {
	return fmt.Sprintf("%d %d %d %d %d %d %d %d %d %d", i.SemMap, i.SemMni, i.SemMns, i.SemMnu, i.SemMsl, i.SemOpm, i.SemUme, i.SemUsz, i.SemVmx, i.SemAem)
}

func ipcMsgInfo(i *linux.MsgInfo) string {
	return fmt.Sprintf("%d %d %d %d %d %d %d %d", i.MsgPool, i.MsgMap, i.MsgMax, i.MsgMnb, i.MsgMni, i.MsgSsz, i.MsgTql, i.MsgSeg)
}

func ipcText(n int, seed uint32) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(uint32(i)*7 + seed)
	}
	return b
}

func ipcFnv(b []byte) uint64 {
	h := uint64(14695981039346656037)
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

type ipcSemWait struct {
	set *semaphore.Set
	num int32
	ch  chan struct{}
}

// mqFakeImpl records the calls the registry makes into its implementation.
type mqFakeImpl struct {
	w      *bufio.Writer
	vfsObj *vfs.VirtualFilesystem
	queues map[string]*mq.Queue
}

type mqFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD
	vfs.DentryMetadataFileDescriptionImpl
}

func (*mqFD) Release(context.Context) {}

func (m *mqFakeImpl) newFD(ctx context.Context, flags uint32) *vfs.FileDescription {
	vd := m.vfsObj.NewAnonVirtualDentry("mq")
	defer vd.DecRef(ctx)
	fd := &mqFD{}
	if err := fd.vfsfd.Init(fd, flags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		panic(err)
	}
	return &fd.vfsfd
}

func (m *mqFakeImpl) Get(ctx context.Context, name string, access mq.AccessType, block bool, flags uint32) (*vfs.FileDescription, bool, error) {
	fmt.Fprintf(m.w, "  get %s %d %v %#x\n", name, access, block, flags)
	if name == "eacces" {
		return nil, false, linuxerr.EACCES
	}
	if _, ok := m.queues[name]; !ok {
		return nil, false, nil
	}
	return m.newFD(ctx, flags), true, nil
}

func (m *mqFakeImpl) New(ctx context.Context, name string, q *mq.Queue, access mq.AccessType, block bool, perm linux.FileMode, flags uint32) (*vfs.FileDescription, error) {
	var b bytes.Buffer
	q.Generate(ctx, &b)
	fmt.Fprintf(m.w, "  new %s %d %v %o %#x %s ready=%#x\n", name, access, block, perm, flags, strings.TrimSuffix(b.String(), "\n"), q.Readiness(waiter.ReadableEvents|waiter.WritableEvents))
	m.queues[name] = q
	return m.newFD(ctx, flags), nil
}

func (m *mqFakeImpl) Unlink(ctx context.Context, name string) error {
	fmt.Fprintf(m.w, "  unlink %s\n", name)
	if _, ok := m.queues[name]; !ok {
		return linuxerr.ENOENT
	}
	delete(m.queues, name)
	return nil
}

func (m *mqFakeImpl) Destroy(ctx context.Context) {
	fmt.Fprintf(m.w, "  destroy %d\n", len(m.queues))
}

func goldenSysvIpc(dir string) error {
	r := rand.New(rand.NewPCG(81, 82))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 40; sc++ {
			ipcScenario(w, r, sc)
		}
		ipcStaleScenario(w)
	})
}

// ipcStaleScenario uses objects after IPC_RMID (EIDRM) and fills the
// registries until they run out of IDs (ENOSPC). Its inputs are fixed.
//
//	semopstale <ops>, msgsndstale, msgrcvstale   act on the last removed object
//	semfill, msgfill                             create private objects until an error
func ipcStaleScenario(w *bufio.Writer) {
	creds := ipcMakeCreds()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	ctx := &ipcCtx{Context: context.Background(), creds: creds[0], clock: clock}
	fmt.Fprintf(w, "scenario stale %d\n", clock.Now().Nanoseconds())
	ns := creds[0].UserNamespace
	semReg := semaphore.NewRegistry(ns)
	msgReg := msgqueue.NewRegistry(ns)

	fmt.Fprintf(w, "semget 0 2 600 1 1 0\n")
	set, err := semReg.FindOrCreate(ctx, 0, 2, 0o600, true, true, false)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "= id=%d size=%d\n", set.ID(), set.Size())
	fmt.Fprintf(w, "semop %d 7 0:-1:0\n", set.ID())
	ch, num, _ := set.ExecuteOps(ctx, []linux.Sembuf{{SemNum: 0, SemOp: -1}}, ctx.creds, 7)
	fmt.Fprintf(w, "= wait %d w0\n", num)
	fmt.Fprintf(w, "semrm %d\n", set.ID())
	fmt.Fprintf(w, "= %s\n", ipcErr(semReg.Remove(set.ID(), ctx.creds)))
	select {
	case <-ch:
		fmt.Fprintf(w, "woken\n= true\n")
	default:
		fmt.Fprintf(w, "woken\n= false\n")
	}
	fmt.Fprintf(w, "semopstale 0:1:0\n")
	_, _, err = set.ExecuteOps(ctx, []linux.Sembuf{{SemNum: 0, SemOp: 1}}, ctx.creds, 7)
	fmt.Fprintf(w, "= %s\n", ipcErr(err))

	fmt.Fprintf(w, "msgget 0 600 1 1 0\n")
	q, err := msgReg.FindOrCreate(ctx, 0, 0o600, true, true, false)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "= id=%d\n", q.ID())
	fmt.Fprintf(w, "msgrm %d\n", q.ID())
	fmt.Fprintf(w, "= %s\n", ipcErr(msgReg.Remove(q.ID(), ctx.creds)))
	fmt.Fprintf(w, "msgsndstale\n")
	fmt.Fprintf(w, "= %s\n", ipcErr(q.Send(ctx, msgqueue.Message{Type: 1, Text: []byte("x")}, true, 7)))
	fmt.Fprintf(w, "msgrcvstale\n")
	_, err = q.Receive(ctx, 0, 100, 0, 7)
	fmt.Fprintf(w, "= %s\n", ipcErr(err))

	fmt.Fprintf(w, "semfill\n")
	n := 0
	for {
		if _, err := semReg.FindOrCreate(ctx, 0, 1, 0o600, true, true, false); err != nil {
			fmt.Fprintf(w, "= %d %s\n", n, ipcErr(err))
			break
		}
		n++
	}
	fmt.Fprintf(w, "msgfill\n")
	n = 0
	for {
		if _, err := msgReg.FindOrCreate(ctx, 0, 0o600, true, true, false); err != nil {
			fmt.Fprintf(w, "= %d %s\n", n, ipcErr(err))
			break
		}
		n++
	}
	fmt.Fprintf(w, "seminfo\n")
	fmt.Fprintf(w, "= %s / %s highest=%d\n", ipcSemInfo(semReg.SemInfo()), ipcSemInfo(semReg.IPCInfo()), semReg.HighestIndex())
	fmt.Fprintf(w, "msginfo\n")
	fmt.Fprintf(w, "= %s / %s\n", ipcMsgInfo(msgReg.MsgInfo(ctx)), ipcMsgInfo(msgReg.IPCInfo(ctx)))
}

func ipcScenario(w *bufio.Writer, r *rand.Rand, sc int) {
	creds := ipcMakeCreds()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000 + r.Int64N(1<<40)))
	ctx := &ipcCtx{Context: context.Background(), creds: creds[0], clock: clock}
	fmt.Fprintf(w, "scenario %d %d\n", sc, clock.Now().Nanoseconds())
	ns := creds[0].UserNamespace
	semReg := semaphore.NewRegistry(ns)
	msgReg := msgqueue.NewRegistry(ns)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		panic(err)
	}
	impl := &mqFakeImpl{w: w, vfsObj: vfsObj, queues: map[string]*mq.Queue{}}
	mqReg := mq.NewRegistry(ns, impl)

	var semIDs, msgIDs []ipc.ID
	var waits []*ipcSemWait
	keys := []ipc.Key{linux.IPC_PRIVATE, 1, 2, 3, 42}
	modes := []linux.FileMode{0o600, 0o666, 0o640, 0o644, 0o604, 0o060, 0o400, 0o200, 0o000, 0o1777}
	pickID := func(ids []ipc.ID) ipc.ID {
		if len(ids) == 0 || r.IntN(8) == 0 {
			return ipc.ID(r.IntN(5) - 1)
		}
		return ids[r.IntN(len(ids))]
	}
	flags := func() (bool, bool, bool) {
		return r.IntN(4) == 0, r.IntN(3) != 0, r.IntN(3) == 0
	}
	b := func(x bool) int {
		if x {
			return 1
		}
		return 0
	}
	semSet := func(id ipc.ID) *semaphore.Set {
		return semReg.FindByID(id)
	}

	for op := 0; op < 250; op++ {
		c := creds[0]
		switch k := r.IntN(100); {
		case k < 3:
			i := r.IntN(len(creds))
			ctx.creds = creds[i]
			fmt.Fprintf(w, "as %s\n", ipcCredNames[i])
			continue
		case k < 10:
			d := r.Int64N(5_000_000_000)
			clock.Add(time.Duration(d))
			fmt.Fprintf(w, "tick %d\n", d)
			continue
		}
		c = ctx.creds
		k := r.IntN(34)
		if k >= 30 {
			k = []int{12, 22, 25, 19}[k-30]
		}
		switch k {
		case 0, 1, 2:
			key := keys[r.IntN(len(keys))]
			nsems := []int32{-1, 0, 1, 1, 2, 3, 5, 32000, 32001}[r.IntN(9)]
			mode := modes[r.IntN(len(modes))]
			priv, create, excl := flags()
			fmt.Fprintf(w, "semget %d %d %o %d %d %d\n", key, nsems, mode, b(priv), b(create), b(excl))
			set, err := semReg.FindOrCreate(ctx, key, nsems, mode, priv, create, excl)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				semIDs = append(semIDs, set.ID())
				fmt.Fprintf(w, "= id=%d size=%d\n", set.ID(), set.Size())
			}
		case 3:
			id := pickID(semIDs)
			fmt.Fprintf(w, "semrm %d\n", id)
			fmt.Fprintf(w, "= %s\n", ipcErr(semReg.Remove(id, c)))
		case 4:
			id := pickID(semIDs)
			anyS := r.IntN(3) == 0
			fmt.Fprintf(w, "semstat %d %d\n", id, b(anyS))
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			var ds *linux.SemidDS
			var err error
			if anyS {
				ds, err = set.GetStatAny(c)
			} else {
				ds, err = set.GetStat(c)
			}
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				fmt.Fprintf(w, "= %s otime=%d ctime=%d nsems=%d\n", ipcPerm(ds.SemPerm), ds.SemOTime, ds.SemCTime, ds.SemNSems)
			}
		case 5:
			id := pickID(semIDs)
			uid, gid := []uint32{0, 1000, 2000, 5, 4000}[r.IntN(5)], []uint32{0, 1000, 3000, 5}[r.IntN(4)]
			mode := uint16(r.IntN(0o10000))
			fmt.Fprintf(w, "semset %d %d %d %o\n", id, uid, gid, mode)
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			ds := &linux.SemidDS{SemPerm: linux.IPCPerm{UID: uid, GID: gid, Mode: mode}}
			fmt.Fprintf(w, "= %s\n", ipcErr(set.Set(ctx, ds)))
		case 6, 7:
			id := pickID(semIDs)
			num := int32(r.IntN(4) - 1)
			val := int16([]int{-1, 0, 1, 2, 3, 32767, 32768}[r.IntN(7)])
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "setval %d %d %d %d\n", id, num, val, pid)
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			fmt.Fprintf(w, "= %s\n", ipcErr(set.SetVal(ctx, num, val, c, pid)))
		case 8:
			id := pickID(semIDs)
			num := int32(r.IntN(4) - 1)
			fmt.Fprintf(w, "getval %d %d\n", id, num)
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			v, err := set.GetVal(num, c)
			fmt.Fprintf(w, "= %d %s\n", v, ipcErr(err))
		case 9:
			id := pickID(semIDs)
			fmt.Fprintf(w, "getall %d\n", id)
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			vals, err := set.GetValAll(c)
			if len(vals) > 8 {
				vals = vals[:8]
			}
			fmt.Fprintf(w, "= %v %s\n", vals, ipcErr(err))
		case 10:
			id := pickID(semIDs)
			set := semSet(id)
			n := 0
			if set != nil {
				n = set.Size()
			}
			vals := make([]uint16, n)
			var sb []string
			for i := range vals {
				vals[i] = uint16([]int{0, 1, 2, 5, 32767, 32768}[r.IntN(6)])
				if n > 8 {
					vals[i] = uint16(i % 3)
				}
				if i < 8 {
					sb = append(sb, fmt.Sprint(vals[i]))
				}
			}
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "setall %d %d %s\n", id, pid, strings.Join(append([]string{"v"}, sb...), ","))
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			fmt.Fprintf(w, "= %s\n", ipcErr(set.SetValAll(ctx, vals, c, pid)))
		case 11:
			id := pickID(semIDs)
			num := int32(r.IntN(4) - 1)
			what := r.IntN(3)
			fmt.Fprintf(w, "semcount %d %d %d\n", id, num, what)
			set := semSet(id)
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			var v any
			var err error
			switch what {
			case 0:
				v, err = set.GetPID(num, c)
			case 1:
				v, err = set.CountNegativeWaiters(num, c)
			default:
				v, err = set.CountZeroWaiters(num, c)
			}
			fmt.Fprintf(w, "= %v %s\n", v, ipcErr(err))
		case 12, 13, 14, 15:
			id := pickID(semIDs)
			set := semSet(id)
			nops := 1 + r.IntN(3)
			ops := make([]linux.Sembuf, nops)
			var parts []string
			for i := range ops {
				ops[i] = linux.Sembuf{
					SemNum: uint16([]int{0, 0, 0, 0, 1, 1, 2, 3}[r.IntN(8)]),
					SemOp:  int16([]int{-2, -1, -1, 0, 1, 1, 2, 32767}[r.IntN(8)]),
				}
				if r.IntN(3) == 0 {
					ops[i].SemFlg = linux.IPC_NOWAIT
				}
				parts = append(parts, fmt.Sprintf("%d:%d:%d", ops[i].SemNum, ops[i].SemOp, ops[i].SemFlg))
			}
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "semop %d %d %s\n", id, pid, strings.Join(parts, ","))
			if set == nil {
				fmt.Fprintf(w, "= nil\n")
				break
			}
			ch, num, err := set.ExecuteOps(ctx, ops, c, pid)
			if ch != nil {
				waits = append(waits, &ipcSemWait{set: set, num: num, ch: ch})
				fmt.Fprintf(w, "= wait %d w%d\n", num, len(waits)-1)
			} else {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			}
		case 16:
			fmt.Fprintf(w, "waiters\n")
			var parts []string
			for i, wt := range waits {
				if wt == nil {
					continue
				}
				select {
				case <-wt.ch:
					parts = append(parts, fmt.Sprintf("w%d:woken", i))
					waits[i] = nil
				default:
					parts = append(parts, fmt.Sprintf("w%d:wait", i))
				}
			}
			fmt.Fprintf(w, "= %s\n", strings.Join(parts, " "))
		case 17:
			var live []int
			for i, wt := range waits {
				if wt != nil {
					live = append(live, i)
				}
			}
			if len(live) == 0 {
				break
			}
			i := live[r.IntN(len(live))]
			fmt.Fprintf(w, "abort w%d\n", i)
			waits[i].set.AbortWait(waits[i].num, waits[i].ch)
			waits[i] = nil
			fmt.Fprintf(w, "= ok\n")
		case 18:
			fmt.Fprintf(w, "seminfo\n")
			si := semReg.SemInfo()
			ii := semReg.IPCInfo()
			fmt.Fprintf(w, "= %s / %s highest=%d\n", ipcSemInfo(si), ipcSemInfo(ii), semReg.HighestIndex())
			idx := int32(r.IntN(4) - 1)
			fmt.Fprintf(w, "semindex %d\n", idx)
			if set := semReg.FindByIndex(idx); set != nil {
				fmt.Fprintf(w, "= id=%d\n", set.ID())
			} else {
				fmt.Fprintf(w, "= nil\n")
			}
		case 19, 20:
			key := keys[r.IntN(len(keys))]
			mode := modes[r.IntN(len(modes))]
			priv, create, excl := flags()
			fmt.Fprintf(w, "msgget %d %o %d %d %d\n", key, mode, b(priv), b(create), b(excl))
			q, err := msgReg.FindOrCreate(ctx, key, mode, priv, create, excl)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				msgIDs = append(msgIDs, q.ID())
				fmt.Fprintf(w, "= id=%d\n", q.ID())
			}
		case 21:
			id := pickID(msgIDs)
			fmt.Fprintf(w, "msgrm %d\n", id)
			fmt.Fprintf(w, "= %s\n", ipcErr(msgReg.Remove(id, c)))
		case 22, 23, 24:
			id := pickID(msgIDs)
			mtype := []int64{-1, 0, 1, 1, 2, 3, 7, 1, 2, 3}[r.IntN(10)]
			size := []int{0, 1, 5, 16, 100, 4000, 8192, 16384, 16385}[r.IntN(9)]
			seed := r.Uint32() & 0xff
			wait := r.IntN(2) == 0
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "msgsnd %d %d %d %d %d %d\n", id, mtype, size, seed, b(wait), pid)
			q, err := msgReg.FindByID(id)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
				break
			}
			fmt.Fprintf(w, "= %s\n", ipcErr(q.Send(ctx, msgqueue.Message{Type: mtype, Text: ipcText(size, seed)}, wait, pid)))
		case 25, 26:
			id := pickID(msgIDs)
			mtype := []int64{-3, -1, 0, 0, 1, 2, 3, 7}[r.IntN(8)]
			max := []uint64{0, 4, 16, 100, 8192, 1 << 20, 1 << 63}[r.IntN(7)]
			var fl int32
			for _, f := range []int32{linux.IPC_NOWAIT, linux.MSG_EXCEPT, linux.MSG_NOERROR, linux.MSG_COPY} {
				if r.IntN(4) == 0 {
					fl |= f
				}
			}
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "msgrcv %d %d %d %#x %d\n", id, mtype, max, fl, pid)
			q, err := msgReg.FindByID(id)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
				break
			}
			m, err := q.Receive(ctx, mtype, max, fl, pid)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				fmt.Fprintf(w, "= type=%d len=%d fnv=%x\n", m.Type, len(m.Text), ipcFnv(m.Text))
			}
		case 27:
			id := pickID(msgIDs)
			what := r.IntN(3)
			uid, gid := []uint32{0, 1000, 2000, 5}[r.IntN(4)], []uint32{0, 1000, 3000}[r.IntN(3)]
			mode := uint16(r.IntN(0o10000))
			qbytes := []uint64{0, 10, 100, 16384, 16385, 1 << 20}[r.IntN(6)]
			fmt.Fprintf(w, "msgctl %d %d %d %d %o %d\n", id, what, uid, gid, mode, qbytes)
			q, err := msgReg.FindByID(id)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
				break
			}
			switch what {
			case 0, 1:
				var ds *linux.MsqidDS
				if what == 0 {
					ds, err = q.Stat(ctx)
				} else {
					ds, err = q.StatAny(ctx)
				}
				if err != nil {
					fmt.Fprintf(w, "= %s\n", ipcErr(err))
				} else {
					fmt.Fprintf(w, "= %s stime=%d rtime=%d ctime=%d cbytes=%d qnum=%d qbytes=%d lspid=%d lrpid=%d\n",
						ipcPerm(ds.MsgPerm), ds.MsgStime, ds.MsgRtime, ds.MsgCtime, ds.MsgCbytes, ds.MsgQnum, ds.MsgQbytes, ds.MsgLspid, ds.MsgLrpid)
				}
			default:
				ds := &linux.MsqidDS{MsgPerm: linux.IPCPerm{UID: uid, GID: gid, Mode: mode}, MsgQbytes: qbytes}
				fmt.Fprintf(w, "= %s\n", ipcErr(q.Set(ctx, ds)))
			}
		case 28:
			fmt.Fprintf(w, "msginfo\n")
			fmt.Fprintf(w, "= %s / %s\n", ipcMsgInfo(msgReg.MsgInfo(ctx)), ipcMsgInfo(msgReg.IPCInfo(ctx)))
		default:
			ipcMqOp(w, r, ctx, mqReg, impl)
		}
	}
	fmt.Fprintf(w, "mqdestroy\n")
	mqReg.Destroy(ctx)
	fmt.Fprintf(w, "= ok\n")
}

func ipcMqOp(w *bufio.Writer, r *rand.Rand, ctx *ipcCtx, reg *mq.Registry, impl *mqFakeImpl) {
	names := []string{"", "a", "b", "q1", ".", "..", "x/y", strings.Repeat("n", 255), strings.Repeat("n", 256), "eacces", "a", "b", "q1", "a", "b", "q1"}
	name := names[r.IntN(len(names))]
	shown := name
	if len(name) > 20 {
		shown = fmt.Sprintf("n*%d", len(name))
	}
	if shown == "" {
		shown = "''"
	}
	switch r.IntN(6) {
	case 0, 1, 2:
		access := mq.AccessType(r.IntN(4))
		create, excl, block := r.IntN(3) != 0, r.IntN(3) == 0, r.IntN(2) == 0
		mode := linux.FileMode([]int{0o600, 0o644, 0o7777, 0o100600}[r.IntN(4)])
		var attr *linux.MqAttr
		attrS := "nil"
		if r.IntN(2) == 0 {
			attr = &linux.MqAttr{
				MqMaxmsg:  []int64{-1, 0, 1, 10, 11, 65536, 65537, 5, 5, 5}[r.IntN(10)],
				MqMsgsize: []int64{-1, 0, 1, 8192, 8193, 16777216, 16777217, 64, 64, 64}[r.IntN(10)],
			}
			attrS = fmt.Sprintf("%d:%d", attr.MqMaxmsg, attr.MqMsgsize)
		}
		fmt.Fprintf(w, "mqopen %s %d %v %v %v %o %s\n", shown, access, create, excl, block, mode, attrS)
		fd, err := reg.FindOrCreate(ctx, mq.OpenOpts{Name: name, Access: access, Create: create, Exclusive: excl, Block: block}, mode, attr)
		if err != nil {
			fmt.Fprintf(w, "= %s\n", ipcErr(err))
		} else {
			fmt.Fprintf(w, "= flags=%#x\n", fd.StatusFlags())
			fd.DecRef(ctx)
		}
	case 3:
		fmt.Fprintf(w, "mqunlink %s\n", shown)
		fmt.Fprintf(w, "= %s\n", ipcErr(reg.Remove(ctx, name)))
	case 4:
		q, ok := impl.queues[name]
		if !ok {
			return
		}
		access := mq.AccessType(r.IntN(4))
		fmt.Fprintf(w, "mqview %s %d\n", shown, access)
		v, err := mq.NewView(q, access, r.IntN(2) == 0)
		if err != nil {
			fmt.Fprintf(w, "= %s\n", ipcErr(err))
		} else {
			fmt.Fprintf(w, "= %T ready=%#x\n", v, v.Readiness(waiter.EventMask(0xffff)))
		}
	default:
		q, ok := impl.queues[name]
		if !ok {
			return
		}
		tg := int32(r.IntN(3))
		ctx.tgid, ctx.hasTgid = tg, tg != 0
		fmt.Fprintf(w, "mqflush %s %d\n", shown, tg)
		q.Flush(ctx)
		var b bytes.Buffer
		q.Generate(ctx, &b)
		fmt.Fprintf(w, "= %s\n", strings.TrimSuffix(b.String(), "\n"))
		ctx.hasTgid = false
	}
}
