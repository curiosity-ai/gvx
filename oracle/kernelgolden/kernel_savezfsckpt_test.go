package kernelgolden

// The file name sorts after the other kernel_save*_test.go files, so these
// tests run after TestGoldenKernelSave and leave its global counters alone.

// TestGoldenKernelSaveFSCkpt writes the golden data of filesystem
// checkpoints (Kernel.FSSave, tmpfs.FSCheckpointWrite, and the tmpfs
// SourceTar restore of runsc's configureOverlay) to $GVX_GOLDEN_KERNELSAVE:
//
//	fsckpt.manifest, .multitar, .pagesmeta, .pages  the four files of one bundle
//	fsckpt.restore.txt                              a fresh kernel's mounts of the
//	                                                checkpoint ("fs ckptmount") and reads
//
// The scenario's kernel saves the tmpfs on the private MemoryFile of
// c1:/ (paths "/"). tmpfs writes directory children in Go's map order;
// the step saves again until the archive lists them in creation order,
// which is the order the port writes.
//
// "fs ckptmount <path>" mounts, as runsc does for a filestore overlay, a
// tmpfs on a new private MemoryFile that loads the MemoryFile of c1:<path>
// from kernelFSCkptBundle, with that filesystem's tar archive as SourceTar.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	fspb "z.gfire.dev/gvx/pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelFSCkptBundle holds the files of the bundle that "fs ckptmount"
// restores.
var kernelFSCkptBundle struct {
	manifest, multiTar, pagesMeta, pages []byte
}

// kernelFSCkptScript builds the checkpointed tree: a file with data, a
// directory with xattrs holding a symbolic link, a FIFO, a device node,
// a hard link, and a sparse file.
var kernelFSCkptScript = []string{
	"fs pmount /",
	"fs open 0 a 0x42",
	"sock fwrite 0 68656c6c6f",
	"fs mkdir 0 d 0o750",
	"fs symlink 0 d/l ../a",
	"fs mknod 0 p 0o10640 0 0",
	"fs mknod 0 n 0o20600 1 3",
}

// kernelFSCkptOrder is the archive order of the port: children in
// creation order.
var kernelFSCkptOrder = []string{"./", "./a", "./d/", "./d/l", "./p", "./n"}

// kernelFSCkptDents is the root listing of a restore that creates the
// archive's entries in archive order.
const kernelFSCkptDents = "= .:4:1 ..:4:2 d:4:3 a:8:4 p:1:5 n:2:6\n"

// kernelFSCkptRestore is the script of the restored kernel.
var kernelFSCkptRestore = []string{
	"fs ckptmount /",
	"fs open 0 / 0x10000",
	"fs getdents 0",
	"fs stat 0 a",
	"fs stat 0 d",
	"fs stat 0 d/l",
	"fs readlink 0 d/l",
	"fs stat 0 p",
	"fs stat 0 n",
	"fs open 0 a 0x2",
	"sock fread 1 16",
	"sock fwrite 1 21",
	"fs stat 0 a",
}

func TestGoldenKernelSaveFSCkpt(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	// As TestGoldenKernelSave: a random source of zeros.
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelKeyNext = 0x100
	kernelStartFdnotifier(t)
	kernelBubble(t, func(t *testing.T) {
		fs := procfsFeatureSet()
		f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{bubble: true, featureSet: &fs})
		var sf *sockFixture
		for _, line := range kernelFSCkptScript {
			kernelSaveOp(f, &sf, line)
		}
		f.quiesce()
		var files [4]bytes.Buffer
		for try := 0; ; try++ {
			for i := range files {
				files[i].Reset()
			}
			opts := &kernel.FSSaveOpts{
				RunscVersion: "golden",
				Bundles: []kernel.FSSaveBundle{{
					ManifestFile:      kernelNopWriteCloser{&files[0]},
					MultiTarFile:      kernelNopWriteCloser{&files[1]},
					PagesMetadataFile: kernelNopWriteCloser{&files[2]},
					PagesFile:         stateio.NewIOWriter(&files[3], 1<<20, 16, 4),
					Paths:             []checkpoint.ResourceID{{Path: "/"}},
				}},
			}
			if err := f.k.FSSave(f.k.SupervisorContext(), opts); err != nil {
				t.Fatalf("FSSave: %v", err)
			}
			if slices.Equal(kernelTarNames(t, files[1].Bytes()), kernelFSCkptOrder) {
				break
			}
			if try == 200 {
				t.Fatalf("no save in creation order: %v", kernelTarNames(t, files[1].Bytes()))
			}
		}
		for i, ext := range []string{"manifest", "multitar", "pagesmeta", "pages"} {
			if err := os.WriteFile(filepath.Join(dir, "fsckpt."+ext), files[i].Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		kernelFSCkptBundle.manifest = files[0].Bytes()
		kernelFSCkptBundle.multiTar = files[1].Bytes()
		kernelFSCkptBundle.pagesMeta = files[2].Bytes()
		kernelFSCkptBundle.pages = files[3].Bytes()

		// The tar reader creates files, FIFOs, and devices in map order,
		// which sets their inode numbers and directory order; restore
		// until they follow the archive, as in the port.
		var out bytes.Buffer
		for try := 0; ; try++ {
			out.Reset()
			r := newKernelFixtureOpts(t, bufio.NewWriter(&out), kernelFixtureOpts{bubble: true, featureSet: &fs})
			var rsf *sockFixture
			for _, line := range kernelFSCkptRestore {
				kernelSaveOp(r, &rsf, line)
			}
			r.w.Flush()
			if bytes.Contains(out.Bytes(), []byte(kernelFSCkptDents)) {
				break
			}
			if try == 200 {
				t.Fatalf("no restore in archive order:\n%s", out.Bytes())
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "fsckpt.restore.txt"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	})
}

// kernelFSCkptSplit makes kernelPrivateRestoreContext load the private
// MemoryFiles that kernelFSCkptBundle holds (a split restore).
var kernelFSCkptSplit bool

// kernelFSCkptLoadMF loads mf with the MemoryFile of c1:path from
// kernelFSCkptBundle, if the bundle holds one.
func kernelFSCkptLoadMF(ctx context.Context, mf *pgalloc.MemoryFile, path string) (bool, error) {
	var pb fspb.Manifest
	if err := proto.Unmarshal(kernelFSCkptBundle.manifest, &pb); err != nil {
		return false, err
	}
	var mmf *fspb.MemoryFile
	for _, m := range pb.MemoryFiles {
		if m.ResourceId.GetPath() == path {
			mmf = m
		}
	}
	if mmf == nil {
		return false, nil
	}
	apfl, err := pgalloc.StartAsyncPagesFileLoad(stateio.NewIOReader(bytes.NewReader(kernelFSCkptBundle.pages), 1<<20, 16, 4), nil, nil, pgalloc.AsyncPagesFileLoadOpts{})
	if err != nil {
		return false, err
	}
	meta := kernelFSCkptBundle.pagesMeta[mmf.PagesMetadataStart:mmf.PagesMetadataEnd]
	if err := mf.LoadFrom(ctx, bytes.NewReader(meta), &pgalloc.LoadOpts{PagesFile: apfl, PagesFileOffset: mmf.PagesStart}); err != nil {
		return false, err
	}
	apfl.MemoryFilesDone()
	return true, mf.AwaitLoadAll()
}

// kernelFSSplitScript builds two tmpfs filesystems on private MemoryFiles;
// a split checkpoint saves c1:/ in a filesystem checkpoint and c1:/data in
// the Sentry checkpoint.
var kernelFSSplitScript = []string{
	"fs pmount /",
	"fs open 0 a 0x42",
	"sock fwrite 0 6869",
	"fs pmount /data",
	"fs open 1 b 0x42",
	"sock fwrite 1 6a6b6c",
	"fs open 0 / 0x10000",
	"fs open 1 / 0x10000",
}

// kernelFSSplitRestore is the script of the restored kernel.
var kernelFSSplitRestore = []string{
	"fs openat 2 a 0x2",
	"sock fread 4 16",
	"fs openat 3 b 0",
	"sock fread 5 16",
	"sock fwrite 4 21",
	"fs stat 2 a",
}

// TestGoldenKernelSaveFSSplit writes the golden data of a split checkpoint
// (Kernel.SaveTo with FSSaveOpts) to $GVX_GOLDEN_KERNELSAVE:
//
//	fssplit.state                                    the SaveTo output (wire engine)
//	fssplit.manifest, .multitar, .pagesmeta, .pages  the filesystem checkpoint of c1:/
//	fssplit.restore.txt                              the task dump of the restored kernel and its script
//
// The restore loads c1:/ from the filesystem checkpoint and c1:/data from
// the state, as runsc's split restore does (kernel.WithFSRestore).
func TestGoldenKernelSaveFSSplit(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	// As TestGoldenKernelSave: a random source of zeros.
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelKeyNext = 0x100
	kernelStartFdnotifier(t)
	kernelBubble(t, func(t *testing.T) {
		fs := procfsFeatureSet()
		f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{bubble: true, featureSet: &fs})
		var sf *sockFixture
		for _, line := range kernelFSSplitScript {
			kernelSaveOp(f, &sf, line)
		}
		f.quiesce()
		var state bytes.Buffer
		var files [4]bytes.Buffer
		f.k.Pause()
		f.k.ReceiveTaskStates()
		kernelSortCgroupSlots(f.k)
		graph := false
		fsOpts := &kernel.FSSaveOpts{
			RunscVersion: "golden",
			Bundles: []kernel.FSSaveBundle{{
				ManifestFile:      kernelNopWriteCloser{&files[0]},
				MultiTarFile:      kernelNopWriteCloser{&files[1]},
				PagesMetadataFile: kernelNopWriteCloser{&files[2]},
				PagesFile:         stateio.NewIOWriter(&files[3], 1<<20, 16, 4),
				Paths:             []checkpoint.ResourceID{{Path: "/"}},
			}},
		}
		if err := f.k.SaveTo(f.k.SupervisorContext(), kernelNopWriteCloser{&state}, nil, nil, false, true, fsOpts, vfs.PrepareSaveOptions{}, &graph); err != nil {
			t.Fatalf("SaveTo: %v", err)
		}
		f.k.Unpause()
		st := kernelWriteState(t, dir, "fssplit.state", state.Bytes())
		for i, ext := range []string{"manifest", "multitar", "pagesmeta", "pages"} {
			if err := os.WriteFile(filepath.Join(dir, "fssplit."+ext), files[i].Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		kernelFSCkptBundle.manifest = files[0].Bytes()
		kernelFSCkptBundle.multiTar = files[1].Bytes()
		kernelFSCkptBundle.pagesMeta = files[2].Bytes()
		kernelFSCkptBundle.pages = files[3].Bytes()
		kernelFSCkptSplit = true
		r := kernelRestore(t, f, st)
		kernelFSCkptSplit = false
		var out bytes.Buffer
		r.w = bufio.NewWriter(&out)
		if err := r.k.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		r.dump()
		var rsf *sockFixture
		for _, line := range kernelFSSplitRestore {
			kernelSaveOp(r, &rsf, line)
		}
		r.w.Flush()
		if err := os.WriteFile(filepath.Join(dir, "fssplit.restore.txt"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	})
}

// kernelTarNames returns the entry names of a tar archive.
func kernelTarNames(t *testing.T, b []byte) []string {
	var names []string
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		names = append(names, hdr.Name)
	}
}

// kernelFSCkptMount mounts the tmpfs of c1:path from kernelFSCkptBundle, as
// runsc's configureOverlay does for a filestore overlay restored from a
// filesystem checkpoint.
func kernelFSCkptMount(f *kernelFixture, ctx context.Context, creds *auth.Credentials, path string) (*vfs.Mount, error) {
	var pb fspb.Manifest
	if err := proto.Unmarshal(kernelFSCkptBundle.manifest, &pb); err != nil {
		return nil, err
	}
	id := &fspb.ResourceID{ContainerName: "c1", Path: path}
	var mmf *fspb.MemoryFile
	for _, m := range pb.MemoryFiles {
		if m.ResourceId.GetPath() == path {
			mmf = m
		}
	}
	var mt *fspb.Tmpfs
	for _, x := range pb.Tmpfs {
		if x.ResourceId.GetPath() == path {
			mt = x
		}
	}
	if mmf == nil || mt == nil {
		return nil, fmt.Errorf("no checkpoint of %v", id)
	}
	mf := kernelNewPrivateMF(f, path)
	if _, err := kernelFSCkptLoadMF(ctx, mf, path); err != nil {
		return nil, err
	}
	tarBytes := kernelFSCkptBundle.multiTar[mt.TarStart:mt.TarEnd]
	return f.k.VFS().MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		InternalMount: true,
		InternalData: tmpfs.FilesystemOpts{
			RootFileType:            linux.S_IFDIR,
			DisableDefaultSizeLimit: true,
			MemoryFile:              mf,
			SourceTar:               io.NopCloser(bytes.NewReader(tarBytes)),
			SourceTarFSCheckpoint:   true,
		},
	}})
}
