package kernelgolden

// Hostfs workspaces of the kernelsave scenarios ("hostfs <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	hostfs mount  make a host directory (kernelGoferHostTree), open a
//	              workspace on it, and mount it disconnected with the unique
//	              ID {ContainerName: "kernelsave", Path: "/hostfs<n>"};
//	              print the index of the mount among the fixture's "fs
//	              mount" mounts
//
// PrepareSave copies each open unlinked file into a hidden .gvx_tmp_* file
// of the workspace, whose name holds the process ID, the time, and a
// process-wide counter. After the save, kernelHostfsAfterSave closes the
// workspaces and renames those files to the names that the committed stream
// holds (a stream that differs only in masked fields is kept). A restore
// opens a workspace in restore mode on the same directory
// (kernelHostfsRestoreContext), as runsc reopens the host directories of a
// checkpoint. tests/Gvx.Tests/KernelSaveHostfs.cs is the C# twin; it stages
// its files under the names of the committed stream.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelHostfsMount is one hostfs mount of a fixture.
type kernelHostfsMount struct {
	dir      string
	uniqueID checkpoint.ResourceID
}

// kernelHostfsMounts holds the hostfs mounts of each fixture, in "hostfs
// mount" order.
var kernelHostfsMounts = map[*kernelFixture][]*kernelHostfsMount{}

// kernelHostfsOpen holds the workspaces that the current scenario opened;
// kernelHostfsShutdown closes them.
var kernelHostfsOpen []*hostfs.Workspace

// kernelHostfsShutdown closes every open workspace of the scenario, which
// ends its goroutines before the bubble ends.
func kernelHostfsShutdown() {
	for _, ws := range kernelHostfsOpen {
		_ = ws.Close()
	}
	kernelHostfsOpen = nil
}

// kernelHostfsOp runs one "hostfs" operation.
func kernelHostfsOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> hostfs %s\n", line)
	if line != "mount" {
		f.t.Fatalf("unknown hostfs op %q", line)
	}
	vfsObj := f.k.VFS()
	if !kernelFSTypes[f][hostfs.Name] {
		if kernelFSTypes[f] == nil {
			kernelFSTypes[f] = map[string]bool{}
		}
		kernelFSTypes[f][hostfs.Name] = true
		// By value, as pkg/gvx's boot code registers it.
		vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserList: true})
	}
	n := len(kernelHostfsMounts[f])
	m := &kernelHostfsMount{
		dir:      kernelGoferHostTree(f, f.t.TempDir()),
		uniqueID: checkpoint.ResourceID{ContainerName: "kernelsave", Path: fmt.Sprintf("/hostfs%d", n)},
	}
	ws, err := hostfs.OpenWorkspace(m.dir, false)
	if err != nil {
		f.t.Fatalf("OpenWorkspace: %v", err)
	}
	kernelHostfsOpen = append(kernelHostfsOpen, ws)
	kernelHostfsMounts[f] = append(kernelHostfsMounts[f], m)
	var out string
	f.run(1, func(t *kernel.Task) {
		mnt, err := vfsObj.MountDisconnected(t, t.Credentials(), "", hostfs.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				InternalData:  hostfs.InternalFilesystemOptions{Workspace: ws, UniqueID: m.uniqueID},
			},
		})
		if err != nil {
			out = strconv.FormatInt(kernelErrno(err), 10)
			return
		}
		kernelMounts[f] = append(kernelMounts[f], mnt)
		out = strconv.Itoa(len(kernelMounts[f]) - 1)
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelHostfsTmpName matches the name of a staged unlinked file.
var kernelHostfsTmpName = regexp.MustCompile(`\.gvx_tmp_[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+`)

// kernelHostfsTmpNames returns the sorted staged file names that state holds.
func kernelHostfsTmpNames(state []byte) []string {
	seen := map[string]bool{}
	var names []string
	for _, b := range kernelHostfsTmpName.FindAll(state, -1) {
		if s := string(b); !seen[s] {
			seen[s] = true
			names = append(names, s)
		}
	}
	sort.Strings(names)
	return names
}

// kernelHostfsAfterSave closes the workspaces of the save, as the saved
// sandbox exits, and renames the staged files of f's host directories from
// the names in saved, the stream the save wrote, to the names in kept, the
// stream that the golden keeps.
func kernelHostfsAfterSave(f *kernelFixture, saved, kept []byte) {
	mounts := kernelHostfsMounts[f]
	if len(mounts) == 0 {
		return
	}
	kernelHostfsShutdown()
	from, to := kernelHostfsTmpNames(saved), kernelHostfsTmpNames(kept)
	if len(from) != len(to) {
		f.t.Fatalf("hostfs: the save staged %v, the golden holds %v", from, to)
	}
	for _, m := range mounts {
		for j := range from {
			if from[j] == to[j] {
				continue
			}
			if err := os.Rename(filepath.Join(m.dir, from[j]), filepath.Join(m.dir, to[j])); err != nil && !os.IsNotExist(err) {
				f.t.Fatalf("hostfs: rename %s: %v", from[j], err)
			}
		}
	}
}

// kernelHostfsRestoreContext returns ctx with a workspace for each of f's
// hostfs mounts, opened in restore mode on the host directory that the
// save left.
func kernelHostfsRestoreContext(f *kernelFixture, ctx context.Context) context.Context {
	mounts := kernelHostfsMounts[f]
	if len(mounts) == 0 {
		return ctx
	}
	wsMap := make(map[checkpoint.ResourceID]*hostfs.Workspace)
	for _, m := range mounts {
		ws, err := hostfs.OpenWorkspaceForRestore(m.dir, false)
		if err != nil {
			f.t.Fatalf("OpenWorkspaceForRestore: %v", err)
		}
		kernelHostfsOpen = append(kernelHostfsOpen, ws)
		wsMap[m.uniqueID] = ws
	}
	return hostfs.WithRestoreWorkspacesContext(ctx, wsMap)
}

// kernelHostfsHostMask names the saved fields of a hostfs mount that the
// host gives: the identity, inode number, times, sizes in blocks, and link
// counts of each host file, the record keys that name identities, and the
// names of staged unlinked files, which hold the process ID.
// A golden stream is kept while only these fields change.
func kernelHostfsHostMask(typ, field string) bool {
	switch typ {
	case "pkg/sentry/fsimpl/hostfs.hostID", "pkg/sentry/fsimpl/hostfs.fileKey":
		return true
	case "pkg/sentry/fsimpl/hostfs.hostInfo":
		switch field {
		case "atime", "mtime", "ctime", "btime", "blocks", "nlink":
			return true
		}
	case "pkg/sentry/fsimpl/hostfs.inode":
		return field == "ino" || field == "savedTmpRel"
	}
	return false
}
