package main

// Golden data for pkg/sentry/fsimpl/devtmpfs, fsconfigfd, mountfd, and
// ebpffd, and pkg/sentry/fdcollector. fdhState adds commands to the tmpfs
// interpreter (golden_tmpfs.go), which runs the real VFS. The C# replay is
// tests/Gvx.Tests/FdhelpersGoldenTests.cs. Commands:
//
//	dtreg                         register a new devtmpfs type
//	dtmount <path>                mount devtmpfs at path
//	fscnew <name> <fstype>        fsopen: an fsconfig file
//	fscset <name> <key> <value>   fsconfig set: flag, s:<str>, p:<path>, b:<hex>
//	fsccreate <name>              FSCONFIG_CMD_CREATE
//	fscreconf <name>              FSCONFIG_CMD_RECONFIGURE
//	fscpeek <name>                PeekFilesystem
//	fscmount <name> <mfd>         fsmount: anonymous namespace plus mount file
//	mfdinfo <mfd>                 the mount file's namespace and root
//	mfdattach <mfd> <path>        move the anonymous root mount to path
//	ebpf <name> <ninsns> <type>   load a program and make its file
//	collect <path>                fdcollector over a file opened at path
//
// fsconfigfd joins options from a Go map, so the scripts set at most one
// option besides ro before a create.

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/ebpf"
	"z.gfire.dev/gvx/pkg/sentry/fdcollector"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devtmpfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ebpffd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsconfigfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mountfd"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("fdhelpers", goldenFdhelpers) }

type fdhState struct {
	tf *tmpfsState
}

func (s *fdhState) run(line string) string {
	res := s.run1(line)
	s.tf.idle()
	return res
}

func fdhFile(st *vtState, name string) *vfs.FileDescription {
	fd, ok := st.fds[name]
	if !ok {
		panic("no fd " + name)
	}
	return fd
}

func (s *fdhState) run1(line string) string {
	f := strings.Fields(line)
	st := s.tf.vt
	if st == nil {
		return s.tf.run1(line)
	}
	ctx := st.ctx
	switch f[0] {
	case "dtreg":
		st.vfs.MustRegisterFilesystemType(devtmpfs.Name, &devtmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		return "ok"
	case "dtmount":
		_, err := st.vfs.MountAt(ctx, st.creds, "devtmpfs", st.vtPop(f[1], true, nil), devtmpfs.Name, &vfs.MountOptions{})
		return vtErr(err)
	case "fscnew":
		fd, err := fsconfigfd.New(ctx, st.vfs, f[2], linux.O_RDWR)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = fd
		return fmt.Sprintf("ok flags=%x", fd.StatusFlags())
	case "fscset":
		fsfd := fdhFile(st, f[1]).Impl().(*fsconfigfd.Fd)
		var v fsconfigfd.FSValue
		switch kind, val, _ := strings.Cut(f[3], ":"); kind {
		case "flag":
			v = fsconfigfd.FSValueFlag{}
		case "s":
			v = fsconfigfd.FSValueString(tmpfsValue(val))
		case "p":
			v = fsconfigfd.FSValuePath(val)
		case "b":
			v = fsconfigfd.FSValueBlob(tmpfsValue("hex:" + val))
		default:
			panic(f[3])
		}
		return vtErr(fsfd.SetParam(f[2], fsconfigfd.FSParameter{Value: v, DirFd: -100}))
	case "fsccreate":
		fsfd := fdhFile(st, f[1]).Impl().(*fsconfigfd.Fd)
		return vtErr(fsfd.DoCmdCreate(ctx, st.vfs))
	case "fscreconf":
		fsfd := fdhFile(st, f[1]).Impl().(*fsconfigfd.Fd)
		return vtErr(fsfd.DoCmdReconfigure(ctx, st.vfs))
	case "fscpeek":
		fsfd := fdhFile(st, f[1]).Impl().(*fsconfigfd.Fd)
		name, opts, err := fsfd.PeekFilesystem()
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok %s ro=%t", name, opts.ReadOnly)
	case "fscmount":
		fsfd := fdhFile(st, f[1]).Impl().(*fsconfigfd.Fd)
		_, opts, err := fsfd.PeekFilesystem()
		if err != nil {
			return vtErr(err)
		}
		fs, root, err := fsfd.GetFilesystem()
		if err != nil {
			return vtErr(err)
		}
		ns := st.vfs.NewMountNamespaceFrom(ctx, st.creds, fs, root, &opts, nil, true)
		mfd, err := mountfd.New(ctx, ns, linux.O_RDONLY)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[2]] = mfd
		return fmt.Sprintf("ok flags=%x", mfd.StatusFlags())
	case "mfdinfo":
		mfd := fdhFile(st, f[1])
		ns := mfd.Impl().(*mountfd.Fd)
		_ = ns
		stat, err := mfd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE})
		if err != nil {
			return vtErr(err)
		}
		vd := mfd.VirtualDentry()
		return fmt.Sprintf("ok mode=%o root=%t ro=%t", stat.Mode, vd.Dentry() == vd.Mount().Root(), vd.Mount().ReadOnly())
	case "ebpf":
		n := int(vtInt(f[2]))
		insns := make([]linux.EBPFInstruction, n)
		for i := range insns {
			insns[i] = linux.EBPFInstruction{Code: 0xb7, Registers: uint8(i), Immediate: int32(i)}
		}
		if n > 0 {
			insns[n-1] = linux.EBPFInstruction{Code: 0x95}
		}
		up := ebpf.NewUnverifiedProgram(insns)
		prog, err := up.Validate(0, linux.BPFProgramType(vtInt(f[3])))
		if err != nil {
			return vtErr(err)
		}
		fd, err := ebpffd.New(ctx, st.vfs, linux.O_RDWR, &prog)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = fd
		p := fd.Impl().(*ebpffd.ProgramFD).Program()
		stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE})
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok flags=%x id=%d type=%d mode=%o pread=%s", fd.StatusFlags(), p.ID(), p.ProgType(), stat.Mode, vtErr(func() error {
			_, err := fd.PRead(ctx, usermem.BytesIOSequence(make([]byte, 1)), 0, vfs.ReadOptions{})
			return err
		}()))
	case "collect":
		fd, err := st.vfs.OpenAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			return vtErr(err)
		}
		a := fdcollector.NewAgent(ctx, fd, f[1])
		a.Stop()
		return "ok " + tmpfsRuns([]byte(a.String()))
	}
	return s.tf.run1(line)
}

// fdhelpersScripts are the command scripts. Each starts with newtf.
var fdhelpersScripts = []string{
	`
newtf 1073741824
mkdir /dev1 0755
mkdir /dev2 0755
dtreg
dtmount /dev1
dtmount /dev2
stat /dev1
stat /dev2
mknod /dev1/zz 0100644
stat /dev2/zz
dtmount /missing
`,
	`
newtf 1073741824
fscnew c1 tmpfs
fscpeek c1
fscset c1 source s:mysrc
fscset c1 source s:again
fscset c1 ro flag
fscset c1 rw flag
fscset c1 ro flag
fscset c1 mode s:700
fsccreate c1
fscpeek c1
fsccreate c1
fscset c1 size s:1m
fscreconf c1
fscmount c1 m1
mfdinfo m1
fscpeek c1
fscset c1 size s:1m
fscset c1 source s:x
fscreconf c1
fscmount c1 m2
close m1
close c1
fscnew c2 nosuchfs
fsccreate c2
fscpeek c2
fscset c2 ro flag
fscnew c3 tmpfs
fscset c3 path p:/x
fsccreate c3
fscnew c4 tmpfs
fscset c4 blob b:0001
fsccreate c4
fscnew c5 tmpfs
fscset c5 source p:/notastring
fscnew c6 tmpfs
fscset c6 mode s:1777
fsccreate c6
fscmount c6 m6
mfdinfo m6
fscreconf c6
close c6
close m6
`,
	`
newtf 1073741824
ebpf p1 3 1
ebpf p2 0 6
ebpf p3 1 0
close p1
`,
	`
newtf 1073741824
mkdir /t 0755
tmount /t ''
open f /t/data creat|rdwr 0644
write f hello-world
close f
collect /t/data
collect /t/missing
open g /t/big creat|rdwr 0644
setstat /t/big size=10000
close g
collect /t/big
`,
}

func goldenFdhelpers(dir string) error {
	var outs []string
	for run := 0; run < 3; run++ {
		var b strings.Builder
		s := &fdhState{tf: &tmpfsState{}}
		for _, script := range fdhelpersScripts {
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fmt.Fprintf(&b, "%s => %s\n", line, s.run(line))
			}
		}
		if s.tf.mf != nil {
			s.tf.mf.Destroy()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("fdhelpers scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
