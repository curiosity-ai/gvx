package main

// Golden data for pkg/sentry/fsimpl/overlay. overlayState adds overlay
// commands to the tmpfs interpreter (golden_tmpfs.go), which adds tmpfs
// commands to the vfs interpreter (golden_vfs.go). The scripts mount real
// tmpfs layers and drive the overlay through the VFS. The step runs every
// script several times and fails unless the runs agree. The C# replay lives
// in tests/Gvx.Tests/OverlayTestState.cs.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("overlay", goldenOverlay) }

// overlayState is the interpreter state.
type overlayState struct {
	tf *tmpfsState
}

func (ov *overlayState) run(line string) string {
	res := ov.run1(line)
	ov.tf.idle()
	return res
}

// overlayUnused returns the unused dentry cache of the overlay mounted at
// vd. It reads unexported fields through reflect and unsafe.
func overlayUnused(vd vfs.VirtualDentry) (reflect.Value, bool) {
	impl := reflect.ValueOf(vd.Mount().Filesystem().Impl())
	if impl.Type().String() != "*overlay.filesystem" {
		return reflect.Value{}, false
	}
	return overlayField(impl.Elem(), "unused"), true
}

// overlayField returns a settable view of an unexported field.
func overlayField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

func (ov *overlayState) getVD(p string) (vfs.VirtualDentry, error) {
	st := ov.tf.vt
	return st.vfs.GetDentryAt(st.ctx, st.creds, st.vtPop(p, true, nil), &vfs.GetDentryOptions{})
}

func (ov *overlayState) run1(line string) string {
	f := strings.Fields(line)
	tf := ov.tf
	switch f[0] {
	case "newov":
		tf.reset(uint64(vtInt(f[1])))
		tf.vt.vfs.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		return "ok"
	}
	st := tf.vt
	ctx := st.ctx
	switch f[0] {
	case "omount":
		// omount <path> <data> [ro]
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.Data = vtPathArg(f[2])
		if vtHas(f[3:], "ro") {
			opts.ReadOnly = true
		}
		_, err := st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), overlay.Name, opts)
		return vtErr(err)
	case "oimount":
		// oimount <path> <upper|-> <lower,...> [scratch] [dirdev=M:m]:
		// passes the layers as FilesystemOptions.
		var fsopts overlay.FilesystemOptions
		var held []vfs.VirtualDentry
		defer func() {
			for _, vd := range held {
				vd.DecRef(ctx)
			}
		}()
		if f[2] != "-" {
			vd, err := ov.getVD(f[2])
			if err != nil {
				return vtErr(err)
			}
			held = append(held, vd)
			fsopts.UpperRoot = vd
		}
		for _, p := range strings.Split(f[3], ",") {
			vd, err := ov.getVD(p)
			if err != nil {
				return vtErr(err)
			}
			held = append(held, vd)
			fsopts.LowerRoots = append(fsopts.LowerRoots, vd)
		}
		for _, t := range f[4:] {
			switch {
			case t == "scratch":
				fsopts.Scratch = true
			case strings.HasPrefix(t, "dirdev="):
				maj, min, _ := strings.Cut(t[7:], ":")
				fsopts.DirDevMajor = uint32(vtInt(maj))
				fsopts.DirDevMinor = uint32(vtInt(min))
			}
		}
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.InternalData = fsopts
		_, err := st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), overlay.Name, opts)
		return vtErr(err)
	case "ostate":
		// ostate <path>: overlay.IsCopiedUp and overlay.IsOnLower.
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], false, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return fmt.Sprintf("ok copiedup=%t onlower=%t", overlay.IsCopiedUp(vd.Dentry()), overlay.IsOnLower(vd.Dentry()))
	case "oupper":
		// oupper <path>: overlay.UpperRoot of the filesystem at path.
		vd, err := ov.getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		up, ok := overlay.UpperRoot(vd.Mount().Filesystem())
		if !ok {
			return "ok none"
		}
		defer up.DecRef(ctx)
		return fmt.Sprintf("ok fs=%s root=%t", up.Mount().Filesystem().FilesystemType().Name(), up.Dentry() == up.Mount().Root())
	case "olimit":
		// olimit <path> <n>: sets the unused dentry cache limit.
		vd, err := ov.getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		u, ok := overlayUnused(vd)
		if !ok {
			return "notoverlay"
		}
		overlayField(u, "maxLen").SetInt(vtInt(f[2]))
		return "ok"
	case "ocache":
		// ocache <path>: the length of the unused dentry cache.
		vd, err := ov.getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		u, ok := overlayUnused(vd)
		if !ok {
			return "notoverlay"
		}
		return fmt.Sprintf("ok len=%d", overlayField(u, "len").Int())
	case "odrain":
		// odrain <path>: PrepareSave, which drains the unused dentry cache.
		vd, err := ov.getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		ext, ok := vd.Mount().Filesystem().Impl().(vfs.FilesystemImplSaveRestoreExtension)
		if !ok {
			return "notsupported"
		}
		return vtErr(ext.PrepareSave(ctx, vfs.PrepareSaveOptions{}))
	case "owhiteout":
		// owhiteout <path>: overlay.CreateWhiteout.
		return vtErr(overlay.CreateWhiteout(ctx, st.vfs, st.creds, st.vtPop(f[1], false, nil)))
	case "osync":
		// osync <path>: Sync of the filesystem at path.
		vd, err := ov.getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return vtErr(vd.Mount().Filesystem().Impl().Sync(ctx))
	case "fsync":
		// fsync <fd>: Sync and SyncData of a file description.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return fmt.Sprintf("sync=%s data=%s", vtErr(fd.Sync(ctx)), vtErr(fd.SyncData(ctx)))
	case "fready":
		// fready <fd> <mask>: Readiness and Epollable.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return fmt.Sprintf("ok %x epollable=%t", fd.Readiness(0xffff), fd.Epollable())
	case "fclose":
		// fclose <fd>: OnClose, then DecRef.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		err := fd.OnClose(ctx)
		fd.DecRef(ctx)
		delete(st.fds, f[1])
		return vtErr(err)
	case "fsetfl":
		// fsetfl <fd> <flags>: SetStatusFlags with raw hex flags.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		err := fd.SetStatusFlags(ctx, st.creds, uint32(vtHex(f[2])))
		return fmt.Sprintf("%s flags=%x", vtErr(err), fd.StatusFlags())
	case "fstatx":
		// fstatx <fd> <mask>: Stat with a chosen mask.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: uint32(vtHex(f[2]))})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatString(stat)
	case "tstatx":
		// tstatx <path> <mask> [toks]: StatAt with a chosen mask.
		stat, err := st.vfs.StatAt(ctx, st.creds, st.vtPop(f[1], true, f[3:]), &vfs.StatOptions{Mask: uint32(vtHex(f[2]))})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatString(stat)
	case "facl2":
		// facl2 <fd> <mode>: SetPosixACL(nil) through a file description.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		acl, mode, err := fd.SetPosixACL(ctx, vfs.AccessACL, nil, false)
		return fmt.Sprintf("%s nil=%t mode=%o", vtErr(err), acl == nil, mode)
	}
	return tf.run1(line)
}

func goldenOverlay(dir string) error {
	if hostarch.PageSize != 4096 {
		return fmt.Errorf("overlay golden needs 4 KiB pages")
	}
	var outs []string
	for run := 0; run < 3; run++ {
		var b strings.Builder
		ov := &overlayState{tf: &tmpfsState{}}
		for _, script := range overlayScripts {
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, ov.run(line))
			}
		}
		if ov.tf.mf != nil {
			ov.tf.mf.Destroy()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("overlay scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
