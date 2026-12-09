package main

// Golden data for pkg/sentry/fsimpl/ext4lite. The engine runs inside a copy
// of the package (oracle/ext4liteshadow) so the emitter reaches formatVolume,
// openVolume, and the node API. The copy keeps the Linux storage files; the
// package imports internal/xsys/unix, so it builds as a nested module. The
// random UUID and hash seed of mkfs come from a deterministic source, and
// every volume lives in an in-memory host file that records each host call.

import (
	"path/filepath"
)

func init() { registerGolden("ext4lite", goldenExt4lite) }

func goldenExt4lite(dir string) error {
	return runOSShadow(osShadow{
		src: "pkg/sentry/fsimpl/ext4lite",
		pkg: "ext4lite",
		files: []string{"alloc.go", "bitmap.go", "blockstats.go", "compact.go", "data.go", "dentry.go", "dir.go",
			"directory.go", "errors.go", "errors_vfs.go", "ext4lite_state_autogen.go", "extent.go", "fallocate.go",
			"filesystem.go", "flush.go", "flusher.go", "fsck.go", "gate.go", "geometry.go", "hostfile.go", "jbd2.go",
			"journal.go", "mkfs.go", "mmap.go", "namespace.go", "node.go", "ondisk.go", "open.go", "orphan.go",
			"regular_file.go", "save_restore.go", "setstat.go", "special.go", "storage.go", "storage_linux.go",
			"storage_unix.go", "symlink.go", "tmpfile.go", "trim.go", "volume.go", "volume_api.go", "xattr.go",
			"xattr_vfs.go"},
		emitDir: "ext4liteshadow",
		rewrite: map[string][][2]string{
			"mkfs.go": {
				{"_, _ = rand.Read(sb[sbUUID : sbUUID+16])", "shadowRand(sb[sbUUID : sbUUID+16])"},
				{"_, _ = rand.Read(sb[sbHashSeed : sbHashSeed+16])", "shadowRand(sb[sbHashSeed : sbHashSeed+16])"},
			},
		},
		module: "z.gfire.dev/gvx/ext4liteshadow",
	}, filepath.Join(dir, "engine.txt"))
}
