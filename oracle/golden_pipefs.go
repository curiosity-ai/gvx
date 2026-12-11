package main

// Golden data for pkg/sentry/fsimpl/pipefs. pfState adds pipefs commands to
// the sentry filesystem interpreter (golden_sentryfs.go), which falls back
// to the vfs interpreter (golden_vfs.go), so the scripts drive the real VFS.
// The step runs its scripts several times and fails unless the runs agree.
// The C# replay lives in tests/Gvx.Tests/PipefsGoldenTests.cs.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("pipefs", goldenPipefs) }

// pfState is the pipefs interpreter state.
type pfState struct {
	sf  *sfState
	mnt *vfs.Mount
}

func pipefsStatString(s linux.Statx) string {
	return fmt.Sprintf("mask=%x blksize=%d nlink=%d uid=%d gid=%d mode=%o ino=%d size=%d blocks=%d a=%d c=%d m=%d dev=%d:%d",
		s.Mask, s.Blksize, s.Nlink, s.UID, s.GID, s.Mode, s.Ino, s.Size, s.Blocks,
		s.Atime.ToNsecCapped(), s.Ctime.ToNsecCapped(), s.Mtime.ToNsecCapped(), s.DevMajor, s.DevMinor)
}

// run executes one command. Commands it does not add go to the sentry
// filesystem interpreter.
func (pf *pfState) run(line string) string {
	f := strings.Fields(line)
	if f[0] == "newpf" {
		pf.sf = &sfState{}
		pf.sf.reset()
		pf.mnt = nil
		return "ok"
	}
	st := pf.sf.vt
	ctx := st.ctx
	fd := func(name string) *vfs.FileDescription { return st.fds[name] }
	switch f[0] {
	case "pfclock":
		ctx.(*ktCtx).clock.now += vtInt(f[1])
		return "ok"
	case "pipefs":
		fs, err := pipefs.NewFilesystem(st.vfs)
		if err != nil {
			return sfErr(err)
		}
		pf.mnt = st.vfs.NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
		fs.DecRef(ctx)
		return fmt.Sprintf("ok mnt=%d name=%s opts=%q", pf.mnt.ID, fs.FilesystemType().Name(), fs.Impl().MountOptions())
	case "pfput":
		pf.mnt.DecRef(ctx)
		pf.mnt = nil
		return "ok"
	case "pfminor":
		m, err := st.vfs.GetAnonBlockDevMinor()
		if err != nil {
			return sfErr(err)
		}
		st.vfs.PutAnonBlockDevMinor(m)
		return fmt.Sprintf("ok %d", m)
	case "pipe":
		// pipe <r> <w> [flags]
		var flags uint32
		if len(f) > 3 {
			flags, _ = vtParseOpenFlags(f[3])
		}
		r, w, err := pipefs.NewConnectedPipeFDs(ctx, pf.mnt, flags)
		if err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = r
		st.fds[f[2]] = w
		return fmt.Sprintf("ok r=%x/%t/%t w=%x/%t/%t %s", r.StatusFlags(), r.IsReadable(), r.IsWritable(),
			w.StatusFlags(), w.IsReadable(), w.IsWritable(), st.vdString(r.VirtualDentry()))
	case "preopen":
		// preopen <new> <fd> <flags>
		flags, _ := vtParseOpenFlags(f[3])
		vd := fd(f[2]).VirtualDentry()
		nfd, err := st.vfs.OpenAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, &vfs.OpenOptions{Flags: flags})
		if err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok flags=%x r=%t w=%t %s", nfd.StatusFlags(), nfd.IsReadable(), nfd.IsWritable(), st.vdString(nfd.VirtualDentry()))
	case "pstat":
		s, err := fd(f[1]).Stat(ctx, vfs.StatOptions{Mask: linux.STATX_ALL})
		if err != nil {
			return sfErr(err)
		}
		return "ok " + pipefsStatString(s)
	case "pstatat":
		// pstatat <fd>: stats the dentry by path operation.
		vd := fd(f[1]).VirtualDentry()
		pop := &vfs.PathOperation{Root: vd, Start: vd}
		s, err := st.vfs.StatAt(ctx, st.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return sfErr(err)
		}
		sfs, err := st.vfs.StatFSAt(ctx, st.creds, pop)
		return fmt.Sprintf("%s %s fstype=%x namelen=%d bsize=%d", sfErr(err), pipefsStatString(s), sfs.Type, sfs.NameLength, sfs.BlockSize)
	case "psetstat":
		// psetstat <fd> key=value...
		opts := vfs.SetStatOptions{}
		for _, t := range f[2:] {
			k, v, _ := strings.Cut(t, "=")
			switch k {
			case "uid":
				opts.Stat.Mask |= linux.STATX_UID
				opts.Stat.UID = uint32(vtInt(v))
			case "gid":
				opts.Stat.Mask |= linux.STATX_GID
				opts.Stat.GID = uint32(vtInt(v))
			case "mode":
				opts.Stat.Mask |= linux.STATX_MODE
				opts.Stat.Mode = uint16(vtOct(v))
			case "size":
				opts.Stat.Mask |= linux.STATX_SIZE
				opts.Stat.Size = uint64(vtInt(v))
			case "atime":
				opts.Stat.Mask |= linux.STATX_ATIME
				opts.Stat.Atime = linux.NsecToStatxTimestamp(vtInt(v))
			}
		}
		return sfErr(fd(f[1]).SetStat(ctx, opts))
	case "ppath":
		vd := fd(f[1]).VirtualDentry()
		p, err := st.vfs.PathnameWithDeleted(ctx, st.roots[st.cur], vd)
		if err != nil {
			return sfErr(err)
		}
		p2, err := st.vfs.PathnameForGetcwd(ctx, st.roots[st.cur], vd)
		return fmt.Sprintf("ok %s getcwd=%s %s", p, sfErr(err), p2)
	case "pmappedname":
		return "ok " + fd(f[1]).MappedName(ctx)
	}
	return pf.sf.run(line)
}

var pipefsScripts = []string{
	// Pipe pairs, I/O, metadata, and the filesystem lifecycle.
	`newpf
pfminor
pipefs
pfminor
pipe r w
pipe r2 w2 nonblock|cloexec
pipe r3 w3 direct
pstat r
pstat w
pstat r2
fstat r
pstatat r
fstatfs w
ppath r
ppath w2
pmappedname r
readiness r 1
readiness w 4
write w hello
readiness r 1
read r 3
read r 10
read r2 4
write r nope
read w 4
pfclock 5000
pstat r
pipe r4 w4
pstat r4
psetstat r4 uid=7
psetstat r4 gid=8
psetstat r4 uid=9 gid=10
pstat r4
psetstat r4 mode=0644
psetstat r4 size=0
psetstat r4 atime=5
pstat r4
fchmod r4 0600
as user
psetstat r uid=1000
psetstat r gid=1000
pipe r5 w5
pstat r5
psetstat r5 uid=1000
psetstat r5 gid=1000
psetstat r5 uid=0
pstat r5
as root
close r
close w
close r2
close w2
close r3
close w3
close r4
close w4
close r5
close w5
pfput
pfminor
`,
	// Reopening a pipe through its dentry, as /proc/self/fd does.
	`newpf
pipefs
pipe r w
preopen r2 r rdonly
preopen w2 w wronly|nonblock
preopen rw r rdwr
preopen x r rdonly|nonblock|creat|excl|trunc|append|sync
preopen d r rdonly|directory
write w2 abc
read r2 8
read rw 8
write rw xyz
read r 8
as user
preopen u r rdonly
preopen u2 r wronly|nonblock
as root
psetstat r uid=1000 gid=1000
as user
preopen u3 r rdonly
preopen u4 w wronly
pstat u3
as root
close r
close w
close r2
close w2
close rw
close u3
close u4
pfput
`,
}

func goldenPipefs(dir string) error {
	var outs []string
	for run := 0; run < 4; run++ {
		var b strings.Builder
		for _, script := range pipefsScripts {
			pf := &pfState{}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, pf.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("pipefs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
