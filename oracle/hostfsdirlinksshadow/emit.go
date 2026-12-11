//go:build ignore

package main

// Emitter for the hostfsdirlinks golden step (oracle/golden_hostfsdirlinks.go).
// It runs inside the hostfs shadow module, opens a workspace with
// countDirLinks, which makes hostfs count directory links as it does on
// NTFS (dirlinks.go), mounts it, and prints the link counts that StatAt and
// a directory FD report across guest and host changes.
// tests/Gvx.Tests/HostfsDirLinksGoldenTests.cs replays it.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func main() {
	out, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(out)
	if err := dirLinksEmit(w); err != nil {
		panic(err)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := out.Close(); err != nil {
		panic(err)
	}
}

func dirLinksEmit(w *bufio.Writer) error {
	base, err := os.MkdirTemp("", "hostfs-dirlinks-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "ws")
	for _, d := range []string{"", "a", "a/b", "a/c", "d"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "f"), []byte("x"), 0o644); err != nil {
		return err
	}
	ws, err := openWorkspace(dir, false, workspaceOptions{countDirLinks: true, noOrphanGC: true})
	if err != nil {
		return err
	}
	defer ws.Close()

	ctx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		return err
	}
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalData: InternalFilesystemOptions{Workspace: ws}},
	}, nil)
	if err != nil {
		return err
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	ctx = vfs.WithMountNamespace(ctx, mntns)
	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}
	const full = linux.STATX_BASIC_STATS
	const noNlink = linux.STATX_BASIC_STATS &^ linux.STATX_NLINK
	show := func(st linux.Statx, err error) string {
		if err != nil {
			return fmt.Sprintf("err %v", err)
		}
		return fmt.Sprintf("nlink=%d hasnlink=%t", st.Nlink, st.Mask&linux.STATX_NLINK != 0)
	}
	stat := func(p string, mask uint32) {
		st, err := vfsObj.StatAt(ctx, creds, pop(p), &vfs.StatOptions{Mask: mask})
		fmt.Fprintf(w, "stat %s %#x %s\n", p, mask&linux.STATX_NLINK, show(st, err))
	}
	errText := func(err error) string {
		if err == nil {
			return "ok"
		}
		return err.Error()
	}

	for _, p := range []string{".", "a", "a/b", "a/c", "a/f", "d"} {
		stat(p, full)
	}
	stat(".", noNlink)
	stat("a", noNlink)

	fmt.Fprintf(w, "mkdir a/e %s\n", errText(vfsObj.MkdirAt(ctx, creds, pop("a/e"), &vfs.MkdirOptions{Mode: 0o755})))
	stat("a", full)
	stat("a/e", full)
	fmt.Fprintf(w, "mkdir a/e/g %s\n", errText(vfsObj.MkdirAt(ctx, creds, pop("a/e/g"), &vfs.MkdirOptions{Mode: 0o755})))
	stat("a/e", full)
	stat("a", full)

	if err := os.Mkdir(filepath.Join(dir, "d", "h"), 0o755); err != nil {
		return err
	}
	stat("d", full)
	stat("d/h", full)

	fmt.Fprintf(w, "rmdir a/b %s\n", errText(vfsObj.RmdirAt(ctx, creds, pop("a/b"))))
	stat("a", full)

	fd, err := vfsObj.OpenAt(ctx, creds, pop("a"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return err
	}
	st, err := fd.Stat(ctx, vfs.StatOptions{Mask: full})
	fmt.Fprintf(w, "fdstat a full %s\n", show(st, err))
	st, err = fd.Stat(ctx, vfs.StatOptions{Mask: noNlink})
	fmt.Fprintf(w, "fdstat a nonlink %s\n", show(st, err))
	fd.DecRef(ctx)

	gone, err := vfsObj.OpenAt(ctx, creds, pop("a/c"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "rmdir a/c %s\n", errText(vfsObj.RmdirAt(ctx, creds, pop("a/c"))))
	st, err = gone.Stat(ctx, vfs.StatOptions{Mask: full})
	fmt.Fprintf(w, "fdstat removed %s\n", show(st, err))
	gone.DecRef(ctx)
	stat("a", full)
	stat(".", full)
	return nil
}
