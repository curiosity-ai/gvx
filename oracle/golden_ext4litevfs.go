package main

// VFS-level golden data for pkg/sentry/fsimpl/ext4lite. e4vState adds the
// ext4lite commands to the tmpfs interpreter (golden_tmpfs.go), which in turn
// runs the vfs interpreter (golden_vfs.go), so the scripts drive the real
// VFS with ext4lite volumes in host files of a temporary directory. The
// public API formats with the host clock and a random UUID, so no output
// holds a time, and statfs runs only on volumes capped at one group. The
// step runs the scripts twice and fails unless the runs agree. The C#
// replay lives in tests/Gvx.Tests/Ext4liteVfsGoldenTests.cs.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("ext4litevfs", goldenExt4liteVfs) }

type e4vState struct {
	tf      *tmpfsState
	dir     string
	regVFS  *vfs.VirtualFilesystem
	volumes map[string]*ext4lite.Volume
}

func (s *e4vState) run(line string) string {
	f := strings.Fields(line)
	switch f[0] {
	case "newtf":
		s.volumes = map[string]*ext4lite.Volume{}
		return s.tf.run(line)
	case "e4mount":
		// e4mount <path> <image> [ro] [size=<bytes>]
		st := s.tf.vt
		if s.regVFS != st.vfs {
			st.vfs.MustRegisterFilesystemType(ext4lite.Name, &ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			s.regVFS = st.vfs
		}
		ro := vtHas(f[3:], "ro")
		var maxBytes int64
		for _, t := range f[3:] {
			if v, ok := strings.CutPrefix(t, "size="); ok {
				maxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		}
		flags := os.O_RDWR | os.O_CREATE
		if ro {
			flags = os.O_RDONLY
		}
		file, err := os.OpenFile(filepath.Join(s.dir, f[2]), flags, 0o600)
		if err != nil {
			return "openfail"
		}
		vol, err := ext4lite.OpenVolume(file, ext4lite.VolumeOptions{ReadOnly: ro, MaxBytes: maxBytes})
		if err != nil {
			return "volume " + vtErr(err)
		}
		s.volumes[f[1]] = vol
		opts := &vfs.MountOptions{ReadOnly: ro}
		opts.GetFilesystemOptions.InternalData = ext4lite.InternalFilesystemOptions{Volume: vol, UniqueID: f[2]}
		_, err = st.vfs.MountAt(st.ctx, st.creds, f[2], st.vtPop(f[1], true, nil), ext4lite.Name, opts)
		if err != nil {
			_ = vol.Close()
		}
		return vtErr(err)
	case "e4stat":
		st := s.tf.vt
		stat, err := st.vfs.StatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[2:]), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok ino=%d mode=%o nlink=%d uid=%d gid=%d size=%d blocks=%d blksize=%d", stat.Ino, stat.Mode, stat.Nlink, stat.UID, stat.GID, stat.Size, stat.Blocks, stat.Blksize)
	case "e4statfs":
		st := s.tf.vt
		sf, err := st.vfs.StatFSAt(st.ctx, st.creds, st.vtPop(f[1], true, nil))
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok type=%x bsize=%d blocks=%d bfree=%d bavail=%d files=%d ffree=%d namelen=%d", sf.Type, sf.BlockSize, sf.Blocks, sf.BlocksFree, sf.BlocksAvailable, sf.Files, sf.FilesFree, sf.NameLength)
	case "e4fsync":
		fd, ok := s.tf.vt.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return vtErr(fd.Sync(s.tf.vt.ctx))
	case "e4alloc":
		// e4alloc <mount>: the allocated block runs of the volume.
		vol := s.volumes[f[1]]
		if vol == nil {
			return "novol"
		}
		var b strings.Builder
		for _, e := range vol.AllocatedBlocks() {
			fmt.Fprintf(&b, " %d+%d", e.Block, e.Count)
		}
		return "ok" + b.String()
	}
	return s.tf.run(line)
}

var e4vScripts = []string{`
# Files, directories, links, and persistence across remounts.
newtf 8589934592
mkdir /m 0755
e4mount /m a.img
e4stat /m
mkdir /m/d 0755
mkdir /m/d/e 0700
open f /m/d/x creat|rdwr 0644
write f hello
wbytes f 9000 q
seek f 0 0
read f 5
rsum f 0 20000
fstat f
e4fsync f
close f
link /m/d/x /m/y
e4stat /m/d/x
e4stat /m/y
symlink d/x /m/s
readlink /m/s
e4stat /m/s
open g /m/s rdonly 0
read g 5
close g
open d /m/d rdonly|directory 0
dirents d
close d
unlink /m/y
e4stat /m/d/x
rmdir /m/d
rmdir /m/d/e
e4stat /m/d
umount /m
e4mount /m a.img
e4stat /m/d/x
open f /m/d/x rdonly 0
rsum f 0 20000
close f
readlink /m/s
open d /m/d rdonly|directory 0
dirents d
close d
umount /m
`, `
# Renames: replace, exchange, noreplace, directories across parents.
newtf 8589934592
mkdir /m 0755
e4mount /m b.img
mkdir /m/a 0755
mkdir /m/b 0755
open f /m/a/1 creat|rdwr 0644
write f one
close f
open f /m/b/2 creat|rdwr 0644
write f two
close f
rename2 /m/a/1 /m/b/2
e4stat /m/b/2
e4stat /m/a/1
mkdir /m/a/sub 0755
open f /m/a/sub/z creat|rdwr 0644
close f
rename2 /m/a/sub /m/b/sub
e4stat /m/a
e4stat /m/b
e4stat /m/b/sub/z
rename2 /m/b/sub /m/a exchange
e4stat /m/a
rename2 /m/b/2 /m/b/sub noreplace
rename2 /m/b /m/b/sub/x
open d /m/b rdonly|directory 0
dirents d
close d
umount /m
e4mount /m b.img ro
e4stat /m/b/2
open f /m/b/2 rdonly 0
read f 3
close f
open f /m/b/new creat|rdwr 0644
mkdir /m/c 0755
umount /m
`, `
# Extended attributes, set-stat, fallocate, and seek.
newtf 8589934592
mkdir /m 0755
e4mount /m c.img size=16777216
open f /m/f creat|rdwr 0644
setx /m/f user.a hello 0
setx /m/f user.a world 1
setx /m/f user.b x 2
setx /m/f user.b x 0
getx /m/f user.a 100
listx /m/f 100
rmx /m/f user.a
rmx /m/f user.a
listx /m/f 100
wbytes f 20000 z
fallocate f 0 40960 8192
e4stat /m/f
fallocate f 1 0 4096
seek f 0 3
seek f 0 4
fallocate f 3 4096 8192
rsum f 0 50000
fallocate f 16 0 4096
fallocate f 32 0 8192
e4stat /m/f
setstat /m/f size=3
e4stat /m/f
setstat /m/f mode=0600
e4stat /m/f
e4statfs /m
close f
umount /m
e4mount /m c.img
getx /m/f user.b 100
e4stat /m/f
umount /m
`, `
# Many entries: directory growth, readdir across unlinks, O_TMPFILE.
newtf 8589934592
mkdir /m 0755
e4mount /m d.img
mkdir /m/big 0755
` + e4vManyEntries() + `
open d /m/big rdonly|directory 0
dirents d 40
close d
open t /m tmpfile|rdwr 0600
write t temp
close t
umount /m
e4mount /m d.img
open d /m/big rdonly|directory 0
dirents d
close d
umount /m
`}

// e4vManyEntries creates 300 files with long names and unlinks every third.
func e4vManyEntries() string {
	var b strings.Builder
	for i := range 300 {
		fmt.Fprintf(&b, "open f /m/big/entry-with-a-long-name-%03d creat|rdwr 0644\nclose f\n", i)
	}
	for i := 0; i < 300; i += 3 {
		fmt.Fprintf(&b, "unlink /m/big/entry-with-a-long-name-%03d\n", i)
	}
	return b.String()
}

func goldenExt4liteVfs(dir string) error {
	var outs []string
	for run := range 2 {
		tmp, err := os.MkdirTemp("", "e4vgolden")
		if err != nil {
			return err
		}
		s := &e4vState{tf: &tmpfsState{}, dir: tmp}
		var b strings.Builder
		for _, script := range e4vScripts {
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
		os.RemoveAll(tmp)
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			if d := os.Getenv("E4V_DUMP"); d != "" {
				_ = os.WriteFile(filepath.Join(d, "e4v-run0.txt"), []byte(outs[0]), 0o644)
				_ = os.WriteFile(filepath.Join(d, "e4v-run1.txt"), []byte(outs[run]), 0o644)
			}
			return fmt.Errorf("ext4lite vfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
