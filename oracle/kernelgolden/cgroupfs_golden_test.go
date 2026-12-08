package kernelgolden

// cgroupfs.txt drives cgroup v2 (pkg/sentry/fsimpl/cgroup2fs), cgroup v1
// hierarchies (pkg/sentry/fsimpl/cgroupfs), the kernel cgroup registry and
// task membership (pkg/sentry/kernel/cgroup.go, task_cgroup.go), and the
// cgroup files of procfs on the kernel fixture of kernel_golden_test.go.
// File operations run on task goroutines through VFS; kernel operations
// (fork, wait, clone) go through the fixture and print the task states.
// tests/Gvx.Tests/CgroupfsGoldenTests.cs replays it.
//
// Child cgroups of a v1 hierarchy create their control files in Go map
// order, so their inode numbers are not printed; "lsi" (with inode
// numbers) is used only where creation order is fixed.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// cgroupfsScript is the operation list. Data arguments of write and ctlw
// map '_' to a space and "\n" to a newline.
var cgroupfsScript = []string{
	"read 1 /proc/cgroups",
	"read 1 /proc/1/cgroup",
	"ls 1 /proc/1/ns",
	// cgroup v2.
	"mount 1 cgroup2 /cg2 -",
	"lsi 1 /cg2",
	"stat 1 /cg2",
	"read 1 /cg2/cgroup.controllers",
	"read 1 /cg2/cgroup.subtree_control",
	"read 1 /cg2/cgroup.procs",
	"read 1 /cg2/cgroup.stat",
	"read 1 /cg2/cpuset.cpus.effective",
	"read 1 /cg2/cpuset.mems.effective",
	"read 1 /cg2/io.stat",
	"read 1 /proc/1/cgroup",
	"ls 1 /proc/1/ns",
	"write 1 /cg2/cgroup.subtree_control +bogus",
	"write 1 /cg2/cgroup.subtree_control +",
	"write 1 /cg2/cgroup.subtree_control +pids_+memory_+cpu_+cpuset_+io",
	"read 1 /cg2/cgroup.subtree_control",
	"write 1 /cg2/cgroup.controllers cpu",
	"mkdir 1 /cg2/a 0755",
	"mkdir 1 /cg2/bad\\nname 0755",
	"lsi 1 /cg2/a",
	"stat 1 /cg2/a",
	"read 1 /cg2/a/cgroup.controllers",
	"read 1 /cg2/a/cgroup.subtree_control",
	"read 1 /cg2/a/cgroup.type",
	"read 1 /cg2/a/cgroup.events",
	"read 1 /cg2/a/cgroup.freeze",
	"read 1 /cg2/a/cgroup.max.depth",
	"read 1 /cg2/a/pids.max",
	"read 1 /cg2/a/memory.max",
	"read 1 /cg2/a/memory.events",
	"read 1 /cg2/a/memory.swap.events",
	"read 1 /cg2/a/cpu.max",
	"read 1 /cg2/a/cpu.weight",
	"read 1 /cg2/a/io.weight",
	"read 1 /cg2/a/cpuset.cpus",
	"write 1 /cg2/a/pids.max 2",
	"write 1 /cg2/a/pids.max -1",
	"write 1 /cg2/a/pids.max 9999999",
	"read 1 /cg2/a/pids.max",
	"write 1 /cg2/a/memory.max 1G",
	"read 1 /cg2/a/memory.max",
	"write 1 /cg2/a/memory.max 4097",
	"read 1 /cg2/a/memory.max",
	"write 1 /cg2/a/memory.max 3kib",
	"read 1 /cg2/a/memory.max",
	"write 1 /cg2/a/memory.max 1x",
	"write 1 /cg2/a/memory.high 99999999999999999999999",
	"read 1 /cg2/a/memory.high",
	"write 1 /cg2/a/memory.oom.group 1",
	"read 1 /cg2/a/memory.oom.group",
	"write 1 /cg2/a/memory.min 2m",
	"read 1 /cg2/a/memory.min",
	"write 1 /cg2/a/cpu.max 50000_100000",
	"read 1 /cg2/a/cpu.max",
	"write 1 /cg2/a/cpu.max 10",
	"write 1 /cg2/a/cpu.max max",
	"read 1 /cg2/a/cpu.max",
	"write 1 /cg2/a/cpu.max.burst 1000",
	"read 1 /cg2/a/cpu.max.burst",
	"write 1 /cg2/a/cpu.weight 0",
	"write 1 /cg2/a/cpu.weight 300",
	"read 1 /cg2/a/cpu.weight",
	"write 1 /cg2/a/cpu.idle 2",
	"write 1 /cg2/a/cpu.idle 1",
	"read 1 /cg2/a/cpu.idle",
	"write 1 /cg2/a/cpuset.cpus 0-1,3",
	"read 1 /cg2/a/cpuset.cpus",
	"read 1 /cg2/a/cpuset.cpus.effective",
	"write 1 /cg2/a/cpuset.cpus 9",
	"write 1 /cg2/a/cpuset.mems 0",
	"read 1 /cg2/a/cpuset.mems",
	"write 1 /cg2/a/io.weight default_50",
	"write 1 /cg2/a/io.weight 8:0_200",
	"write 1 /cg2/a/io.weight 8:0_0",
	"read 1 /cg2/a/io.weight",
	"write 1 /cg2/a/io.max 8:0_rbps=100_wiops=max",
	"write 1 /cg2/a/io.max 8:1_bogus=1",
	"read 1 /cg2/a/io.max",
	"write 1 /cg2/a/cgroup.procs 0",
	"read 1 /cg2/a/cgroup.procs",
	"read 1 /cg2/cgroup.procs",
	"read 1 /cg2/a/cgroup.events",
	"read 1 /cg2/a/pids.current",
	"read 1 /cg2/a/cgroup.stat",
	"memcg 1",
	"read 1 /proc/1/cgroup",
	"fork 1",
	"fork 1",
	"read 1 /cg2/a/pids.current",
	"read 1 /cg2/a/pids.peak",
	"read 1 /cg2/a/pids.events",
	"read 1 /cg2/a/pids.events.local",
	"read 1 /proc/2/cgroup",
	"memcg 2",
	"mkdir 1 /cg2/a/b 0755",
	"read 1 /cg2/a/cgroup.stat",
	"read 1 /cg2/cgroup.stat",
	"write 1 /cg2/a/cgroup.subtree_control +pids",
	"write 1 /cg2/a/b/cgroup.procs 2",
	"write 1 /cg2/a/b/cgroup.procs 77",
	"write 1 /cg2/a/b/cgroup.procs x",
	"read 1 /cg2/a/b/cgroup.procs",
	"read 1 /cg2/a/cgroup.procs",
	"read 1 /cg2/a/b/cgroup.events",
	"read 1 /cg2/a/pids.current",
	"read 1 /proc/2/cgroup",
	"rmdir 1 /cg2/a/b",
	"rmdir 1 /cg2/a/b/cgroup.procs",
	"rename 1 /cg2/a/b /cg2/a/c",
	"write 1 /cg2/a/cgroup.max.depth 1",
	"mkdir 1 /cg2/a/b/d 0755",
	"write 1 /cg2/a/cgroup.max.depth max",
	"write 1 /cg2/a/cgroup.max.descendants 1",
	"mkdir 1 /cg2/a/e 0755",
	"write 1 /cg2/a/cgroup.max.descendants max",
	"mkdir 1 /cg2/a/b/d 0755",
	"rmdir 1 /cg2/a/b/d",
	"write 1 /cg2/a/b/cgroup.freeze 2",
	"write 1 /cg2/a/b/cgroup.freeze 1",
	"quiesce",
	"read 1 /cg2/a/b/cgroup.freeze",
	"read 1 /cg2/a/b/cgroup.events",
	"read 1 /cg2/a/cgroup.events",
	"write 1 /cg2/a/b/cgroup.freeze 0",
	"quiesce",
	"read 1 /cg2/a/b/cgroup.events",
	"write 1 /cg2/a/b/cgroup.kill 2",
	"write 1 /cg2/a/b/cgroup.kill 1",
	"quiesce",
	"dump",
	"wait 1 -1 0x0",
	"read 1 /cg2/a/b/cgroup.events",
	"read 1 /cg2/a/pids.current",
	"rmdir 1 /cg2/a/b",
	"read 1 /cg2/a/b/cgroup.events",
	"read 1 /cg2/cgroup.stat",
	"ctlr 1 v2 /a pids.max",
	"ctlw 1 v2 /a pids.max max",
	"ctlr 1 v2 /a pids.max",
	"ctlr 1 v2 /a nope",
	"ctlr 1 v2 /nope pids.max",
	"ctlr 1 v2 a pids.max",
	"ctlw 1 v2 /a cgroup.events 1",
	"ctlr 1 v2 /a cgroup.events",
	"setxattr 1 /cg2/a user.k v1",
	"setxattr 1 /cg2/a other.k v1",
	"getxattr 1 /cg2/a user.k",
	"getxattr 1 /cg2/a user.none",
	"listxattr 1 /cg2/a",
	"removexattr 1 /cg2/a user.k",
	"listxattr 1 /cg2/a",
	// A cgroup namespace rooted at /a.
	"clone 1 0x02000011 0",
	"read 1 /proc/3/cgroup",
	"read 3 /proc/3/cgroup",
	"read 3 /proc/1/cgroup",
	"write 1 /cg2/cgroup.procs 0",
	"read 3 /proc/1/cgroup",
	"read 1 /cg2/a/cgroup.procs",
	"exit 3 0",
	"wait 1 -1 0x0",
	// cgroup v1, and stealing controllers from v2.
	"mount 1 cgroup /cpu cpu,cpuacct",
	"write 1 /cg2/a/cgroup.subtree_control -cpu",
	"write 1 /cg2/cgroup.subtree_control -cpu",
	"read 1 /cg2/cgroup.subtree_control",
	"mount 1 cgroup /cpu cpu,cpuacct",
	"lsi 1 /cpu",
	"stat 1 /cpu",
	"ls 1 /cg2",
	"read 1 /cg2/cgroup.controllers",
	"write 1 /cg2/cgroup.subtree_control +cpu",
	"read 1 /proc/cgroups",
	"read 1 /proc/1/cgroup",
	"read 1 /cpu/cpu.shares",
	"write 1 /cpu/cpu.shares 512",
	"read 1 /cpu/cpu.shares",
	"write 1 /cpu/cpu.shares x",
	"read 1 /cpu/cpu.cfs_quota_us",
	"read 1 /cpu/tasks",
	"read 1 /cpu/cgroup.procs",
	"mkdir 1 /cpu/x 0755",
	"ls 1 /cpu/x",
	"read 1 /cpu/x/cpu.shares",
	"write 1 /cpu/x/tasks 1",
	"write 1 /cpu/x/tasks 77",
	"read 1 /cpu/x/tasks",
	"read 1 /cpu/tasks",
	"read 1 /proc/1/cgroup",
	"rename 1 /cpu/x /cpu/y",
	"rename 1 /cpu/y/cpu.shares /cpu/y/z",
	"read 1 /proc/1/cgroup",
	"rmdir 1 /cpu/y",
	"write 1 /cpu/cgroup.procs 1",
	"rmdir 1 /cpu/y",
	"read 1 /proc/cgroups",
	"mount 1 cgroup /multi cpu",
	"mount 1 cgroup /multi cpuacct,cpu",
	"ls 1 /multi",
	"umount 1 /multi",
	"mount 1 cgroup /multi all",
	"mount 1 cgroup /multi all,cpu",
	"mount 1 cgroup /multi none",
	"mount 1 cgroup /multi none,cpu,name=x",
	"mount 1 cgroup /multi bogus",
	"mount 1 cgroup /named none,name=foo",
	"ls 1 /named",
	"read 1 /proc/1/cgroup",
	"mount 1 cgroup /multi name=foo,cpu",
	"mount 1 cgroup /pids pids",
	"write 1 /cg2/cgroup.subtree_control -pids",
	"mount 1 cgroup /pids pids",
	"ls 1 /cg2/a",
	"lsi 1 /pids",
	"read 1 /pids/pids.current",
	"mkdir 1 /pids/p 0755",
	"write 1 /pids/p/pids.max 1",
	"read 1 /pids/p/pids.max",
	"write 1 /pids/p/cgroup.procs 1",
	"read 1 /pids/p/pids.current",
	"fork 1",
	"write 1 /pids/p/pids.max max",
	"fork 1",
	"read 1 /pids/p/pids.current",
	"read 1 /pids/p/tasks",
	"read 1 /proc/4/cgroup",
	"exit 4 0",
	"wait 1 -1 0x0",
	"read 1 /pids/p/pids.current",
	"mount 1 cgroup /dev devices,memory,cpuset,job",
	"write 1 /cg2/cgroup.subtree_control -memory",
	"memcg 1",
	"mount 1 cgroup /dev devices,memory,cpuset,job",
	"lsi 1 /dev",
	"read 1 /dev/devices.list",
	"write 1 /dev/devices.deny a",
	"read 1 /dev/devices.list",
	"write 1 /dev/devices.allow c_1:3_rwm",
	"write 1 /dev/devices.allow b_8:*_r",
	"write 1 /dev/devices.allow c_1:3_x",
	"write 1 /dev/devices.allow q_1:3_r",
	"write 1 /dev/devices.allow c_1",
	"reads 1 /dev/devices.list",
	"write 1 /dev/devices.deny c_1:3_w",
	"reads 1 /dev/devices.list",
	"write 1 /dev/devices.allow a",
	"write 1 /dev/devices.deny c_5:*_rw",
	"write 1 /dev/devices.deny c_5:1_r",
	"reads 1 /dev/devices.list",
	"read 1 /dev/cpuset.cpus",
	"write 1 /dev/cpuset.cpus 1-2",
	"read 1 /dev/cpuset.cpus",
	"write 1 /dev/cpuset.mems 1",
	"read 1 /dev/cpuset.mems",
	"read 1 /dev/memory.limit_in_bytes",
	"read 1 /dev/memory.pressure_level",
	"write 1 /dev/memory.pressure_level 1",
	"write 1 /dev/job.id 42",
	"mkdir 1 /dev/k 0700",
	"stat 1 /dev/k",
	"read 1 /dev/k/job.id",
	"read 1 /dev/k/cpuset.cpus",
	"reads 1 /dev/k/devices.list",
	"write 1 /dev/k/cgroup.procs 1",
	"memcg 1",
	"read 1 /proc/1/cgroup",
	"read 1 /proc/cgroups",
	"ctlr 1 cpu / cpu.shares",
	"ctlw 1 cpu / cpu.shares 100",
	"ctlr 1 cpu / cpu.shares",
	"ctlr 1 pids /p cgroup.procs",
	"ctlr 1 pids /p pids.max",
	"ctlw 1 pids /p pids.max 3",
	"ctlw 1 cpuset / cpuset.cpus 0",
	"ctlr 1 job /k job.id",
	"ctlr 1 job /nope job.id",
	"ctlr 1 job k job.id",
	"ctlr 1 memory /k memory.nope",
	"write 1 /dev/cgroup.procs 1",
	"memcg 1",
	"umount 1 /pids",
	"read 1 /proc/cgroups",
	"read 1 /proc/1/cgroup",
	"ls 1 /cg2/a",
	"ctlr 1 pids /p pids.max",
	"umount 1 /cpu",
	"read 1 /proc/cgroups",
	"read 1 /cg2/cgroup.subtree_control",
	"ls 1 /cg2",
	// Cgroup namespaces through unshare and setns.
	"write 1 /cg2/a/cgroup.procs 0",
	"openfd 1 /proc/1/task/1/ns/cgroup 0x0",
	"unshare 1 0x2000000",
	"read 1 /proc/1/cgroup",
	"write 1 /cg2/cgroup.procs 0",
	"read 1 /proc/1/cgroup",
	"setns 1 0 0x20000000",
	"setns 1 0 0x2000000",
	"read 1 /proc/1/cgroup",
	// CLONE_INTO_CGROUP.
	"openfd 1 /cg2/a 0x10000",
	"cloneinto 1 1",
	"read 1 /proc/5/cgroup",
	"read 1 /cg2/a/cgroup.procs",
	"exit 5 0",
	"wait 1 -1 0x0",
	"cloneinto 1 99",
	"openfd 1 /cg2/cgroup.procs 0x0",
	"cloneinto 1 2",
	"mkdir 1 /cg2/a/n 0755",
	"write 1 /cg2/a/cgroup.subtree_control +io",
	"cloneinto 1 1",
	"write 1 /cg2/a/cgroup.subtree_control -io",
	"rmdir 1 /cg2/a",
}

type cgroupfsDriver struct {
	f *kernelFixture
	d *procfsDumper
	w *bufio.Writer
}

func cgroupfsDecode(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "_", " "), "\\n", "\n")
}

func cgroupfsType(mode uint16) string {
	switch mode & linux.S_IFMT {
	case linux.S_IFDIR:
		return "d"
	case linux.S_IFREG:
		return "f"
	case linux.S_IFLNK:
		return "l"
	default:
		return "?"
	}
}

func (c *cgroupfsDriver) stat(t *kernel.Task, path string, ino bool) string {
	pop, done := c.d.pop(t, path, false)
	defer done()
	st, err := t.Kernel().VFS().StatAt(t, t.Credentials(), pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		return fmt.Sprintf("err %d", procfsErrno(err))
	}
	s := fmt.Sprintf("%s %04o %d %d %d", cgroupfsType(st.Mode), st.Mode&0o7777, st.Nlink, st.UID, st.GID)
	if ino {
		s += fmt.Sprintf(" %d:%d %d", st.DevMajor, st.DevMinor, st.Ino)
	}
	return s
}

func (c *cgroupfsDriver) read(t *kernel.Task, path string) (string, error) {
	pop, done := c.d.pop(t, path, true)
	defer done()
	fd, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return "", err
	}
	defer fd.DecRef(t)
	var data []byte
	buf := make([]byte, 4096)
	for {
		n, err := fd.Read(t, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		data = append(data, buf[:n]...)
		if err == io.EOF || (err == nil && n == 0) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return string(data), nil
}

func (c *cgroupfsDriver) write(t *kernel.Task, path, data string) string {
	pop, done := c.d.pop(t, path, true)
	defer done()
	fd, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		return fmt.Sprintf("err %d", procfsErrno(err))
	}
	defer fd.DecRef(t)
	n, err := fd.Write(t, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	if err != nil {
		return fmt.Sprintf("%d err %d", n, procfsErrno(err))
	}
	return fmt.Sprintf("%d", n)
}

func (c *cgroupfsDriver) errnoLine(err error) string {
	if err != nil {
		return fmt.Sprintf("err %d", procfsErrno(err))
	}
	return "ok"
}

// findCgroup resolves a background cgroup handle: v2, or a v1 controller.
func (c *cgroupfsDriver) ctl(t *kernel.Task, hier, path string, fn func(read func(string) (string, error), write func(string, string) error)) error {
	k := t.Kernel()
	ctx := k.SupervisorContext()
	if hier == "v2" {
		cg, err := k.Cgroup2FS().FindCgroup(ctx, path)
		if err != nil {
			return err
		}
		fn(func(n string) (string, error) { return cg.ReadControl(ctx, n) }, func(n, v string) error { return cg.WriteControl(ctx, n, v) })
		return nil
	}
	ctype, err := kernel.ParseCgroupController(hier)
	if err != nil {
		return err
	}
	cg, err := k.CgroupRegistry().FindCgroup(ctx, ctype, path)
	if err != nil {
		return err
	}
	fn(func(n string) (string, error) { return cg.ReadControl(ctx, n) }, func(n, v string) error { return cg.WriteControl(ctx, n, v) })
	return nil
}

func (c *cgroupfsDriver) op(line string) {
	fs := strings.Fields(line)
	switch fs[0] {
	case "fork", "clone", "exit", "wait", "setns", "unshare":
		c.f.op(line)
		return
	}
	fmt.Fprintf(c.w, "> %s\n", line)
	if fs[0] == "quiesce" {
		c.f.quiesce()
		return
	}
	if fs[0] == "dump" {
		c.f.dump()
		return
	}
	tid, err := strconv.Atoi(fs[1])
	if err != nil {
		c.f.t.Fatalf("bad tid in %q", line)
	}
	var out []string
	c.f.run(tid, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		creds := t.Credentials()
		switch fs[0] {
		case "mount", "umount", "mkdir", "rmdir", "rename":
			pop, done := c.d.pop(t, fs[2], false)
			defer done()
			var err error
			switch fs[0] {
			case "mount":
				data := fs[4]
				if data == "-" {
					data = ""
				}
				pop.Path = fspath.Parse(fs[3])
				_, err = vfsObj.MountAt(t, creds, "none", pop, fs[2], &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data}})
			case "umount":
				err = vfsObj.UmountAt(t, creds, pop, &vfs.UmountOptions{})
			case "mkdir":
				mode, _ := strconv.ParseUint(fs[3], 8, 16)
				pop.Path = fspath.Parse(cgroupfsDecode(fs[2]))
				err = vfsObj.MkdirAt(t, creds, pop, &vfs.MkdirOptions{Mode: linux.FileMode(mode)})
			case "rmdir":
				err = vfsObj.RmdirAt(t, creds, pop)
			case "rename":
				newpop, done2 := c.d.pop(t, fs[3], false)
				defer done2()
				err = vfsObj.RenameAt(t, creds, pop, newpop, &vfs.RenameOptions{})
			}
			out = append(out, "= "+c.errnoLine(err))
		case "read", "reads":
			s, err := c.read(t, fs[2])
			if err != nil {
				out = append(out, fmt.Sprintf("= err %d", procfsErrno(err)))
				break
			}
			if fs[0] == "reads" {
				lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
				sort.Strings(lines)
				s = strings.Join(lines, "\n")
			}
			out = append(out, fmt.Sprintf("= %q", s))
		case "write":
			out = append(out, "= "+c.write(t, fs[2], cgroupfsDecode(fs[3])))
		case "ls", "lsi":
			names, err := c.d.list(t, fs[2])
			if err != nil {
				out = append(out, fmt.Sprintf("= err %d", procfsErrno(err)))
				break
			}
			for _, n := range names {
				out = append(out, fmt.Sprintf("  %s %s", n, c.stat(t, fs[2]+"/"+n, fs[0] == "lsi")))
			}
			out = append(out, fmt.Sprintf("= %d", len(names)))
		case "stat":
			out = append(out, "= "+c.stat(t, fs[2], true))
		case "openfd":
			pop, done := c.d.pop(t, fs[2], true)
			defer done()
			flags, _ := strconv.ParseUint(fs[3], 0, 32)
			fd, err := vfsObj.OpenAt(t, creds, pop, &vfs.OpenOptions{Flags: uint32(flags)})
			if err != nil {
				out = append(out, "= "+c.errnoLine(err))
				break
			}
			defer fd.DecRef(t)
			n, err := t.NewFDFrom(0, fd, kernel.FDFlags{})
			if err != nil {
				out = append(out, "= "+c.errnoLine(err))
				break
			}
			out = append(out, fmt.Sprintf("= %d", n))
		case "cloneinto":
			cfd, _ := strconv.ParseUint(fs[2], 0, 64)
			ntid, _, err := t.Clone(&linux.CloneArgs{Flags: linux.CLONE_INTO_CGROUP, ExitSignal: uint64(linux.SIGCHLD), Cgroup: cfd})
			if err != nil {
				out = append(out, "= "+c.errnoLine(err))
				break
			}
			out = append(out, fmt.Sprintf("= %d", ntid))
		case "memcg":
			out = append(out, fmt.Sprintf("= %d", t.Value(pgalloc.CtxMemoryCgroupID).(uint32)))
		case "ctlr", "ctlw":
			err := c.ctl(t, fs[2], fs[3], func(read func(string) (string, error), write func(string, string) error) {
				if fs[0] == "ctlr" {
					v, err := read(fs[4])
					if err != nil {
						out = append(out, fmt.Sprintf("= err %q", err.Error()))
						return
					}
					out = append(out, fmt.Sprintf("= %q", v))
					return
				}
				if err := write(fs[4], cgroupfsDecode(fs[5])); err != nil {
					out = append(out, fmt.Sprintf("= err %q", err.Error()))
					return
				}
				out = append(out, "= ok")
			})
			if err != nil {
				out = append(out, fmt.Sprintf("= find err %q", err.Error()))
			}
		case "setxattr", "getxattr", "listxattr", "removexattr":
			pop, done := c.d.pop(t, fs[2], false)
			defer done()
			switch fs[0] {
			case "setxattr":
				err := vfsObj.SetXattrAt(t, creds, pop, &vfs.SetXattrOptions{Name: fs[3], Value: fs[4]})
				out = append(out, "= "+c.errnoLine(err))
			case "getxattr":
				v, err := vfsObj.GetXattrAt(t, creds, pop, &vfs.GetXattrOptions{Name: fs[3], Size: 64})
				if err != nil {
					out = append(out, "= "+c.errnoLine(err))
				} else {
					out = append(out, fmt.Sprintf("= %q", v))
				}
			case "listxattr":
				names, err := vfsObj.ListXattrAt(t, creds, pop, 256)
				if err != nil {
					out = append(out, "= "+c.errnoLine(err))
				} else {
					sort.Strings(names)
					out = append(out, fmt.Sprintf("= %s", strings.Join(names, " ")))
				}
			case "removexattr":
				err := vfsObj.RemoveXattrAt(t, creds, pop, fs[3])
				out = append(out, "= "+c.errnoLine(err))
			}
		default:
			c.f.t.Fatalf("unknown op %q", line)
		}
	})
	for _, l := range out {
		fmt.Fprintln(c.w, l)
	}
	if fs[0] == "cloneinto" {
		c.f.dump()
	}
}

// cgroupfsSetup registers the file system types and mounts proc, as the
// launcher does, and makes the mount points.
func cgroupfsSetup(f *kernelFixture) {
	f.run(1, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		vfsObj.MustRegisterFilesystemType(proc.Name, &proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(cgroupfs.Name, &cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(cgroup2fs.Name, &cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		for _, p := range []string{"/proc", "/cg2", "/cpu", "/multi", "/named", "/pids", "/dev"} {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
			if err := vfsObj.MkdirAt(t, t.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				f.t.Fatalf("MkdirAt(%s): %v", p, err)
			}
		}
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/proc")}
		if _, err := vfsObj.MountAt(t, t.Credentials(), "none", pop, proc.Name, &vfs.MountOptions{}); err != nil {
			f.t.Fatalf("MountAt(/proc): %v", err)
		}
	})
}

func TestGoldenCgroupfs(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_CGROUPFS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_CGROUPFS is not set")
	}
	file, err := os.Create(filepath.Join(dir, "cgroupfs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixture(t, w)
	c := &cgroupfsDriver{f: f, d: &procfsDumper{f: f, w: w}, w: w}
	cgroupfsSetup(f)
	for _, line := range cgroupfsScript {
		c.op(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	f.op("killall 0")
}
