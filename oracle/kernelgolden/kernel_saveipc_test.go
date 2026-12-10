package kernelgolden

// SysV IPC operations of the kernelsave scenarios ("ipc <op>" lines of
// kernel_save_test.go), on task 1:
//
//	ipc shmget <key> <size> <flag>   shmget(2); print the segment ID or the errno
//	ipc shmat                        shmat(2) of the segment of the last shmget at an address the kernel picks; print the index of the attachment
//	ipc poke <n> <hex>               write hex at attachment n
//	ipc peek <n> <len>               read len bytes at attachment n
//	ipc semget <key> <nsems> <flag>  semget(2); print the set ID or the errno
//	ipc semop <id> <num> <op>        semop(2) of one operation with IPC_NOWAIT; print the errno
//	ipc semset <id> <num> <val>      semctl(SETVAL); print the errno
//	ipc semget1 <id> <num>           semctl(GETVAL) and semctl(GETPID); print both or the errno
//	ipc msgget <key> <flag>          msgget(2); print the queue ID or the errno
//	ipc msgsnd <id> <type> <hex>     msgsnd(2) with IPC_NOWAIT; print the errno
//	ipc msgrcv <id> <type> <max>     msgrcv(2) with IPC_NOWAIT; print the type and text or the errno
//	ipc msgstat <id>                 msgctl(IPC_STAT); print the message and byte counts and the PIDs
//
// The attachment addresses are kept by scenario, not by fixture, so a
// restored kernel's tasks use the addresses of the original.

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/kernel/msgqueue"
	"z.gfire.dev/gvx/pkg/sentry/kernel/shm"
)

// kernelShmAddrs holds the addresses of the attachments of the scenario.
var kernelShmAddrs []hostarch.Addr

// kernelShmLastID is the segment ID of the last shmget.
var kernelShmLastID ipc.ID

// kernelIpcOp runs one "ipc" operation.
func kernelIpcOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> ipc %s\n", line)
	fs := strings.Fields(line)
	n := func(i int) int64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number %q in %q", fs[i], line)
		}
		return v
	}
	var out string
	f.run(1, func(t *kernel.Task) {
		switch fs[0] {
		case "shmget":
			flag := int32(n(3))
			key := ipc.Key(n(1))
			r := t.IPCNamespace().ShmRegistry()
			seg, err := r.FindOrCreate(t, int32(t.ThreadGroup().ID()), key, uint64(n(2)), linux.FileMode(flag&0o777),
				key == linux.IPC_PRIVATE, flag&linux.IPC_CREAT != 0, flag&linux.IPC_EXCL != 0)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			defer seg.DecRef(t)
			kernelShmLastID = seg.ID()
			out = strconv.Itoa(int(seg.ID()))
		case "shmat":
			seg := t.IPCNamespace().ShmRegistry().FindByID(kernelShmLastID)
			if seg == nil {
				out = "-22"
				return
			}
			defer seg.DecRef(t)
			opts, err := seg.ConfigureAttach(t, 0, shm.AttachOpts{})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			addr, err := t.MemoryManager().MMap(t, opts)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			kernelShmAddrs = append(kernelShmAddrs, addr)
			out = strconv.Itoa(len(kernelShmAddrs) - 1)
		case "poke":
			b, _ := hex.DecodeString(fs[2])
			_, err := t.CopyOutBytes(kernelShmAddrs[n(1)], b)
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "peek":
			b := make([]byte, n(2))
			_, err := t.CopyInBytes(kernelShmAddrs[n(1)], b)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = hex.EncodeToString(b)
		case "semget":
			flag := int32(n(3))
			key := ipc.Key(n(1))
			set, err := t.IPCNamespace().SemaphoreRegistry().FindOrCreate(t, key, int32(n(2)), linux.FileMode(flag&0o777),
				key == linux.IPC_PRIVATE, flag&linux.IPC_CREAT != 0, flag&linux.IPC_EXCL != 0)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = strconv.Itoa(int(set.ID()))
		case "semop":
			set := t.IPCNamespace().SemaphoreRegistry().FindByID(ipc.ID(n(1)))
			ops := []linux.Sembuf{{SemNum: uint16(n(2)), SemOp: int16(n(3)), SemFlg: linux.IPC_NOWAIT}}
			_, _, err := set.ExecuteOps(t, ops, t.Credentials(), int32(t.ThreadGroup().ID()))
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "semset":
			set := t.IPCNamespace().SemaphoreRegistry().FindByID(ipc.ID(n(1)))
			err := set.SetVal(t, int32(n(2)), int16(n(3)), t.Credentials(), int32(t.ThreadGroup().ID()))
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "semget1":
			set := t.IPCNamespace().SemaphoreRegistry().FindByID(ipc.ID(n(1)))
			v, err := set.GetVal(int32(n(2)), t.Credentials())
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			pid, err := set.GetPID(int32(n(2)), t.Credentials())
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = fmt.Sprintf("%d %d", v, pid)
		case "msgget":
			flag := int32(n(2))
			key := ipc.Key(n(1))
			q, err := t.IPCNamespace().MsgqueueRegistry().FindOrCreate(t, key, linux.FileMode(flag&0o777),
				key == linux.IPC_PRIVATE, flag&linux.IPC_CREAT != 0, flag&linux.IPC_EXCL != 0)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = strconv.Itoa(int(q.ID()))
		case "msgsnd":
			q, err := t.IPCNamespace().MsgqueueRegistry().FindByID(ipc.ID(n(1)))
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			b, _ := hex.DecodeString(fs[3])
			text := make([]byte, len(b))
			copy(text, b)
			err = q.Send(t, msgqueue.Message{Type: n(2), Text: text}, false, int32(t.ThreadGroup().ID()))
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "msgrcv":
			q, err := t.IPCNamespace().MsgqueueRegistry().FindByID(ipc.ID(n(1)))
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			m, err := q.Receive(t, n(2), uint64(n(3)), linux.IPC_NOWAIT, int32(t.ThreadGroup().ID()))
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = fmt.Sprintf("%d %s", m.Type, hex.EncodeToString(m.Text))
		case "msgstat":
			q, err := t.IPCNamespace().MsgqueueRegistry().FindByID(ipc.ID(n(1)))
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			ds, err := q.Stat(t)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = fmt.Sprintf("qnum=%d cbytes=%d qbytes=%d lspid=%d lrpid=%d", ds.MsgQnum, ds.MsgCbytes, ds.MsgQbytes, ds.MsgLspid, ds.MsgLrpid)
		default:
			f.t.Fatalf("unknown ipc op %q", line)
		}
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}
