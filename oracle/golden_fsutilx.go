package main

// Golden data for pkg/sentry/fsimpl/fsutilx. checks.txt walks the pure
// helpers over fixed tables (the credential, mode, and owner tables of
// golden_vfsperm.go and the values of golden_memxattr.go); xattrmap.txt and
// seek.txt replay random inputs, printing each one. The C# replay lives in
// tests/Gvx.Tests/FsutilxGoldenTests.cs.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("fsutilx", goldenFsutilx) }

// fsutilxCtx is a context that carries a LimitSet, or none when ls is nil.
type fsutilxCtx struct {
	context.Context
	ls *limits.LimitSet
}

func (c fsutilxCtx) Value(key any) any {
	if key == limits.CtxLimits {
		if c.ls == nil {
			return nil
		}
		return c.ls
	}
	return c.Context.Value(key)
}

// fsutilxLimitCtx returns a context whose RLIMIT_FSIZE is limit.
func fsutilxLimitCtx(limit uint64) context.Context {
	ls := limits.NewLimitSet()
	ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: limit, Max: limit})
	return fsutilxCtx{Context: context.Background(), ls: ls}
}

var fsutilxNames = []string{
	"user.a", "user.", "trusted.t", "security.selinux", "security.capability", "system.posix_acl_access",
	"other.x", "", "user", "USER.a", "trusted.", "security.",
	"user." + strings.Repeat("n", 250), "user." + strings.Repeat("n", 251),
}

var fsutilxFileModes = []uint32{
	0, 0644, 04755, 02755, 02745, 06777, 06111, linux.S_IFREG | 06755, linux.S_IFREG | 02710, linux.S_IFDIR | 06777,
	linux.S_IFLNK | 0777, linux.S_IFCHR | 04666, linux.S_IFIFO | 02620, linux.S_IFSOCK | 0755, linux.S_IFBLK | 0660, 0170000 | 06777,
}

func goldenFsutilx(dir string) error {
	if err := fsutilxChecks(dir); err != nil {
		return err
	}
	if err := fsutilxXattrMap(dir); err != nil {
		return err
	}
	return fsutilxSeek(dir)
}

func fsutilxChecks(dir string) error {
	creds := vpCreds()
	values := mxValues()
	return createText(filepath.Join(dir, "checks.txt"), func(w *bufio.Writer) {
		for i, name := range fsutilxNames {
			fmt.Fprintf(w, "name %d => %s %s\n", i, mxErr(fsutilx.CheckXattrPrefix(name)), mxErr(fsutilx.CheckXattrName(name)))
		}
		for flags := uint32(0); flags < 8; flags++ {
			for _, exists := range []bool{false, true} {
				fmt.Fprintf(w, "setflags %d %t => %s\n", flags, exists, mxErr(fsutilx.CheckSetXattrFlags(flags, exists)))
			}
		}
		for ci, c := range creds {
			for mi, m := range vpModes {
				for oi, o := range vpOwners {
					kuid, kgid := auth.KUID(o[0]), auth.KGID(o[1])
					for ni, name := range fsutilxNames[:8] {
						fmt.Fprintf(w, "xperm %d %d %d %d => %s %s %s\n", ci, mi, oi, ni,
							mxErr(fsutilx.CheckGetXattr(c, m, kuid, kgid, name)),
							mxErr(fsutilx.CheckSetXattr(c, m, kuid, kgid, name)),
							mxErr(fsutilx.CheckRemoveXattr(c, m, kuid, kgid, name)))
					}
				}
			}
			for _, size := range []uint64{0, 1, 7, 20, 40, 70, 1000} {
				names, err := fsutilx.FilterXattrList(fsutilxNames, c, size)
				fmt.Fprintf(w, "filter %d %d => %s [%s] %t\n", ci, size, mxErr(err), strings.Join(names, ","), names == nil)
			}
			for vi, v := range values {
				for _, name := range []string{"user.a", linux.XATTR_SECURITY_CAPABILITY} {
					for _, raw := range []bool{false, true} {
						for _, size := range []uint64{0, 3, 20, 24} {
							opts := vfs.GetXattrOptions{Name: name, Size: size, RawCapability: raw}
							got, err := fsutilx.FinishGetXattr(c, &opts, v)
							fmt.Fprintf(w, "finish %d %d %s %t %d => %s %s\n", ci, vi, name, raw, size, mxErr(err), hex.EncodeToString([]byte(got)))
						}
					}
					for oi, o := range vpOwners {
						opts := vfs.SetXattrOptions{Name: name, Value: string(v)}
						got, err := fsutilx.PrepareSetXattrValue(c, auth.KUID(o[0]), auth.KGID(o[1]), &opts)
						fmt.Fprintf(w, "prepare %d %d %s %d => %s %s\n", ci, vi, name, oi, mxErr(err), hex.EncodeToString([]byte(got)))
					}
				}
			}
			for mi, m := range vpModes {
				for oi, o := range vpOwners {
					kuid, kgid := auth.KUID(o[0]), auth.KGID(o[1])
					for _, mask := range []uint32{linux.STATX_MODE, linux.STATX_UID, linux.STATX_GID, linux.STATX_ATIME | linux.STATX_MTIME,
						linux.STATX_CTIME, linux.STATX_SIZE, linux.STATX_INO, linux.STATX_BTIME | linux.STATX_MODE} {
						for _, nsec := range []uint32{0, linux.UTIME_NOW} {
							opts := vfs.SetStatOptions{Stat: linux.Statx{Mask: mask, Mode: uint16(m) | linux.S_ISGID, UID: 1000, GID: 2000, Size: 5000,
								Atime: linux.StatxTimestamp{Nsec: nsec}, Mtime: linux.StatxTimestamp{Nsec: nsec}, Ctime: linux.StatxTimestamp{Nsec: nsec}}}
							opts.NeedWritePerm = nsec == 0
							ctx := fsutilxLimitCtx(4096)
							err := fsutilx.CheckSetStat(ctx, c, &opts, m, kuid, kgid)
							fmt.Fprintf(w, "setstat %d %d %d %d %d => %s %o\n", ci, mi, oi, mask, nsec, mxErr(err), opts.Stat.Mode)
						}
					}
				}
			}
			for _, mode := range fsutilxFileModes {
				for oi, o := range vpOwners {
					fmt.Fprintf(w, "clearprivs %d %o %d => %o\n", ci, mode, oi, fsutilx.ClearPrivsMode(c, mode, o[0], o[1]))
				}
			}
		}
		for _, mode := range fsutilxFileModes {
			fmt.Fprintf(w, "mode %o => %s %o %o\n", mode, mxErr(fsutilx.CheckTruncateFileType(mode)), fsutilx.ClearSUIDAndSGID(mode), fsutilx.ClearPrivsMode(nil, mode, 0, 0))
		}
		for _, supported := range []uint64{fsutilx.HostfsFallocateModes, fsutilx.Ext4FallocateModes} {
			for mode := uint64(0); mode < 0x80; mode++ {
				op, keep, err := fsutilx.ParseFallocateMode(mode, supported)
				fmt.Fprintf(w, "falloc %d %d => %d %t %s\n", supported, mode, op, keep, mxErr(err))
			}
			for _, mode := range []uint64{0x80, 0x100, 1 << 40, 1<<63 | 1} {
				op, keep, err := fsutilx.ParseFallocateMode(mode, supported)
				fmt.Fprintf(w, "falloc %d %d => %d %t %s\n", supported, mode, op, keep, mxErr(err))
			}
		}
		edges := []uint64{0, 1, 4096, 1 << 40, math.MaxInt64 - 1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64 - 1, math.MaxUint64}
		for _, off := range edges {
			for _, length := range edges {
				for _, maxEnd := range []uint64{0, 8192, 1 << 41, math.MaxInt64, math.MaxUint64} {
					end, err := fsutilx.CheckFallocateRange(off, length, maxEnd)
					fmt.Fprintf(w, "frange %d %d %d => %d %s\n", off, length, maxEnd, end, mxErr(err))
				}
			}
		}
		limitsOf := []uint64{0, 4096, 1 << 20, math.MaxInt64, limits.Infinity}
		for _, off := range []uint64{0, 100, 4096, 1 << 20, 1 << 30} {
			for _, length := range []uint64{1, 100, 4096, 1 << 21} {
				for _, check := range []bool{false, true} {
					fmt.Fprintf(w, "flimit none %d %d %t => %s\n", off, length, check,
						mxErr(fsutilx.CheckFallocateLimit(fsutilxCtx{Context: context.Background()}, off, length, check)))
					for li, l := range limitsOf {
						fmt.Fprintf(w, "flimit %d %d %d %t => %s\n", li, off, length, check, mxErr(fsutilx.CheckFallocateLimit(fsutilxLimitCtx(l), off, length, check)))
					}
				}
			}
		}
		for _, flags := range []uint32{0, linux.RWF_HIPRI, linux.RWF_DSYNC, linux.RWF_SYNC, fsutilx.RWFNoWait, fsutilx.RWFAppend, fsutilx.RWFNoAppend,
			fsutilx.RWFAppend | fsutilx.RWFNoAppend, fsutilx.SupportedRWFlags, 0x40, 0x80, 1 << 31} {
			fmt.Fprintf(w, "rwf %d => %s\n", flags, mxErr(fsutilx.CheckRWFlags(flags)))
			for _, status := range []uint32{0, linux.O_APPEND, linux.O_APPEND | linux.O_RDWR} {
				fmt.Fprintf(w, "appends %d %d => %t\n", status, flags, fsutilx.AppendsWrite(status, flags))
			}
		}
		r := rand.New(rand.NewPCG(1201, 1202))
		for i := 0; i < 200; i++ {
			a := fsutilx.StatxAttr{
				Blksize: r.Uint32(), Nlink: r.Uint32(), UID: r.Uint32(), GID: r.Uint32(), Mode: uint16(r.Uint32()),
				Ino: r.Uint64(), Size: r.Uint64(), Blocks: r.Uint64(),
				Atime:    linux.StatxTimestamp{Sec: r.Int64(), Nsec: r.Uint32()},
				Mtime:    linux.StatxTimestamp{Sec: r.Int64(), Nsec: r.Uint32()},
				Ctime:    linux.StatxTimestamp{Sec: r.Int64(), Nsec: r.Uint32()},
				Btime:    linux.StatxTimestamp{Sec: r.Int64(), Nsec: r.Uint32()},
				DevMajor: r.Uint32(), DevMinor: r.Uint32(), RdevMajor: r.Uint32(), RdevMinor: r.Uint32(),
			}
			s := fsutilx.NewStatx(a)
			raw := make([]byte, s.SizeBytes())
			s.MarshalBytes(raw)
			fmt.Fprintf(w, "statx %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d => %s\n",
				a.Blksize, a.Nlink, a.UID, a.GID, a.Mode, a.Ino, a.Size, a.Blocks,
				a.Atime.Sec, a.Atime.Nsec, a.Mtime.Sec, a.Mtime.Nsec, a.Ctime.Sec, a.Ctime.Nsec, a.Btime.Sec, a.Btime.Nsec,
				a.DevMajor, a.DevMinor, a.RdevMajor, a.RdevMinor, hex.EncodeToString(raw))
		}
		now := time.Unix(1700000000, 123456789)
		nowTS := fsutilx.StatxTimestampFromTime(now)
		for i := 0; i < 100; i++ {
			sec := r.Int64N(1<<40) - 1<<39
			nsec := r.Int64N(3e9) - 1e9
			if i%10 == 0 {
				nsec = linux.UTIME_NOW
			}
			if i%10 == 1 {
				nsec = linux.UTIME_OMIT
			}
			ts := fsutilx.StatxTimestampFromTime(time.Unix(sec, nsec))
			fmt.Fprintf(w, "ts %d %d => %d %d\n", sec, nsec, ts.Sec, ts.Nsec)
			in := linux.StatxTimestamp{Sec: sec, Nsec: uint32(nsec)}
			res := fsutilx.ResolveStatxTime(in, now)
			rts := fsutilx.ResolveStatxTimestamp(in, nowTS)
			fmt.Fprintf(w, "resolve %d %d => %d %d %d %d\n", sec, uint32(nsec), res.Unix(), res.Nanosecond(), rts.Sec, rts.Nsec)
		}
	})
}

func fsutilxXattrMap(dir string) error {
	r := rand.New(rand.NewPCG(1203, 1204))
	names := []string{"user.a", "user.bb", "trusted.c", "security.d"}
	return createText(filepath.Join(dir, "xattrmap.txt"), func(w *bufio.Writer) {
		for script := 0; script < 40; script++ {
			var cur map[string][]byte
			fmt.Fprintln(w, "new")
			for step := 0; step < 30; step++ {
				name := names[r.IntN(len(names))]
				if r.IntN(3) == 0 {
					next, err := fsutilx.RemoveXattrMap(cur, name)
					if err == nil {
						cur = next
					}
					fmt.Fprintf(w, "remove %s => %s\n", name, mxErr(err))
				} else {
					var n int
					switch r.IntN(6) {
					case 0:
						n = linux.XATTR_SIZE_MAX + r.IntN(2)
					default:
						n = r.IntN(40)
					}
					flags := uint32(r.IntN(4))
					if r.IntN(2) == 0 {
						flags = 0
					}
					maxBytes := 0
					if r.IntN(2) == 0 {
						maxBytes = r.IntN(150)
					}
					next, err := fsutilx.SetXattrMap(cur, name, patternBytes(n, uint64(step)), flags, maxBytes)
					if err == nil {
						cur = next
					}
					fmt.Fprintf(w, "set %s %d %d %d %d => %s\n", name, n, step, flags, maxBytes, mxErr(err))
				}
				keys := make([]string, 0, len(cur))
				for k := range cur {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := make([]string, len(keys))
				for i, k := range keys {
					parts[i] = fmt.Sprintf("%s=%d:%s", k, len(cur[k]), fsutilxHash(cur[k]))
				}
				fmt.Fprintf(w, "state %t %d {%s}\n", cur == nil, fsutilx.XattrMapBytes(cur), strings.Join(parts, ","))
			}
		}
	})
}

var errFsutilxSize = errors.New("size failed")

func fsutilxSeek(dir string) error {
	r := rand.New(rand.NewPCG(1205, 1206))
	vals := []int64{0, 1, -1, 100, 4096, -4096, math.MaxInt64, math.MinInt64, 1 << 40}
	pick := func() int64 {
		if r.IntN(3) == 0 {
			return r.Int64N(1<<20) - 1<<19
		}
		return vals[r.IntN(len(vals))]
	}
	return createText(filepath.Join(dir, "seek.txt"), func(w *bufio.Writer) {
		for i := 0; i < 3000; i++ {
			cur, offset := pick(), pick()
			whence := int32(r.IntN(7)) - 1
			size := pick()
			sizeFails := r.IntN(8) == 0
			sizeFn := func() (int64, error) {
				if sizeFails {
					return 0, errFsutilxSize
				}
				return size, nil
			}
			// dh: 0 nil, 1 returns a value, 2 fails with ENXIO, 3 returns -5.
			dh := r.IntN(4)
			dhVal := pick()
			var dataHoleFn func(int64, bool) (int64, error)
			switch dh {
			case 1:
				dataHoleFn = func(off int64, data bool) (int64, error) {
					if data {
						return dhVal, nil
					}
					return dhVal + off, nil
				}
			case 2:
				dataHoleFn = func(int64, bool) (int64, error) { return 0, fsutilxENXIO() }
			case 3:
				dataHoleFn = func(int64, bool) (int64, error) { return -5, nil }
			}
			b, berr := fsutilx.SeekBasic(cur, offset, whence, sizeFn)
			o, oerr := fsutilx.SeekOffset(cur, offset, whence, sizeFn, dataHoleFn)
			g, gerr := fsutilx.SeekRegular(cur, offset, whence, sizeFn)
			fmt.Fprintf(w, "seek %d %d %d %d %t %d %d => %d %s %d %s %d %s\n", cur, offset, whence, size, sizeFails, dh, dhVal,
				b, fsutilxErr(berr), o, fsutilxErr(oerr), g, fsutilxErr(gerr))
		}
	})
}

// fsutilxHash returns the FNV-1a 64 hash of b as 16 hex digits.
func fsutilxHash(b []byte) string {
	h := fnv.New64a()
	h.Write(b)
	return fmt.Sprintf("%016x", h.Sum64())
}

func fsutilxENXIO() error { return fsutilxNXIO }

var fsutilxNXIO = func() error {
	_, err := fsutilx.SeekOffset(0, 0, linux.SEEK_DATA, func() (int64, error) { return 0, nil }, nil)
	return err
}()

func fsutilxErr(err error) string {
	if errors.Is(err, errFsutilxSize) {
		return "size"
	}
	return mxErr(err)
}
