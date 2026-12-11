package kernelgolden

// Ext4lite volumes of the kernelsave scenarios ("ext4 <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	ext4 mount    format a volume in a new temporary file and mount it
//	              disconnected with the unique ID "ext4vol<n>"; print the
//	              index of the mount among the fixture's "fs mount" mounts
//
// mkfs draws the UUID and the hash seed from crypto/rand, which the
// operation replaces with a source of zeros, and the volume's clock is the
// bubble's. After the save, kernelExt4WriteImages writes the image of each
// volume to <scenario>.ext4.<n>.zz (zlib), and kernelRestoreContext opens a
// copy of each image for the restore (ext4lite.CtxRestoreVolumeMap), as
// runsc reopens the volumes of a checkpoint before it restores.
// tests/Gvx.Tests/KernelSaveExt4.cs restores from the same images.

import (
	"bytes"
	"compress/zlib"
	crand "crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelExt4Vol is one volume of a fixture.
type kernelExt4Vol struct {
	path     string
	uniqueID string
}

// kernelExt4Vols holds the volumes of each fixture, in "ext4 mount" order.
var kernelExt4Vols = map[*kernelFixture][]kernelExt4Vol{}

// kernelExt4MaxBytes is the size limit of every volume: the smallest one.
const kernelExt4MaxBytes = 16 << 20

// kernelExt4Open opens the volume file path.
func kernelExt4Open(f *kernelFixture, path string, opts ext4lite.VolumeOptions) *ext4lite.Volume {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		f.t.Fatalf("open %s: %v", path, err)
	}
	vol, err := ext4lite.OpenVolume(file, opts)
	if err != nil {
		file.Close()
		f.t.Fatalf("OpenVolume: %v", err)
	}
	return vol
}

// kernelExt4Op runs one "ext4" operation.
func kernelExt4Op(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> ext4 %s\n", line)
	if line != "mount" {
		f.t.Fatalf("unknown ext4 op %q", line)
	}
	kernelRegisterFS(f, ext4lite.Name)
	n := len(kernelExt4Vols[f])
	v := kernelExt4Vol{
		path:     filepath.Join(f.t.TempDir(), fmt.Sprintf("ext4vol%d.img", n)),
		uniqueID: fmt.Sprintf("ext4vol%d", n),
	}
	oldReader := crand.Reader
	crand.Reader = kernelZeroReader{}
	vol := kernelExt4Open(f, v.path, ext4lite.VolumeOptions{MaxBytes: kernelExt4MaxBytes})
	crand.Reader = oldReader
	kernelExt4Vols[f] = append(kernelExt4Vols[f], v)
	var out string
	f.run(1, func(t *kernel.Task) {
		mnt, err := f.k.VFS().MountDisconnected(t, t.Credentials(), "", ext4lite.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: ext4lite.InternalFilesystemOptions{Volume: vol, UniqueID: v.uniqueID},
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

// kernelExt4WriteImages writes the image of each of f's volumes to
// dir/<name>.ext4.<n>.zz. The save has flushed and checkpointed them.
func kernelExt4WriteImages(f *kernelFixture, dir, name string) {
	for i, v := range kernelExt4Vols[f] {
		img, err := os.ReadFile(v.path)
		if err != nil {
			f.t.Fatalf("read %s: %v", v.path, err)
		}
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		if _, err := zw.Write(img); err != nil {
			f.t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s.ext4.%d.zz", name, i)), b.Bytes(), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

// kernelExt4RestoreContext returns ctx with the restore volume map of f's
// volumes: each volume is a copy of the image that the save left, opened
// with DeferOrphanCleanup, as runsc opens the volumes of a checkpoint.
func kernelExt4RestoreContext(f *kernelFixture, ctx context.Context) context.Context {
	vols := kernelExt4Vols[f]
	if len(vols) == 0 {
		return ctx
	}
	var mounts []ext4lite.RestoreVolumeMount
	for _, v := range vols {
		src, err := os.Open(v.path)
		if err != nil {
			f.t.Fatalf("open %s: %v", v.path, err)
		}
		cp := filepath.Join(f.t.TempDir(), filepath.Base(v.path))
		dst, err := os.Create(cp)
		if err != nil {
			f.t.Fatal(err)
		}
		if _, err := io.Copy(dst, src); err != nil {
			f.t.Fatal(err)
		}
		src.Close()
		dst.Close()
		vol := kernelExt4Open(f, cp, ext4lite.VolumeOptions{DeferOrphanCleanup: true})
		mounts = append(mounts, ext4lite.RestoreVolumeMount{UniqueID: v.uniqueID, Volume: vol})
	}
	vmap, err := ext4lite.BuildRestoreVolumeMap(mounts)
	if err != nil {
		f.t.Fatalf("BuildRestoreVolumeMap: %v", err)
	}
	return ext4lite.WithRestoreVolumeMap(ctx, vmap)
}
