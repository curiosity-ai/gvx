package main

// Golden data for pkg/sentry/vfs/memxattr. ops.txt replays random operations
// on SimpleExtendedAttributes objects with the credential, mode, and owner
// tables of golden_vfsperm.go. tests/Gvx.Tests/MemxattrGoldenTests.cs
// mirrors the tables and replays the lines.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs/memxattr"
)

func init() { registerGolden("memxattr", goldenMemxattr) }

// mxErr prints an error as its errno number, 0 for nil.
func mxErr(err error) string {
	if err == nil {
		return "0"
	}
	if e, ok := err.(*gerrors.Error); ok {
		return fmt.Sprint(uint32(e.Errno()))
	}
	return "other:" + err.Error()
}

var mxNames = []string{
	"user.a", "user.b", "user.long.name.for.size", "trusted.t", "security.selinux",
	"security.capability", "system.posix_acl_access", "other.x",
}

// mxValues are value candidates: plain bytes, then capability blobs.
func mxValues() [][]byte {
	v2 := make([]byte, linux.XATTR_CAPS_SZ_2)
	putU32 := func(b []byte, off int, v uint32) {
		b[off], b[off+1], b[off+2], b[off+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	putU32(v2, 0, linux.VFS_CAP_REVISION_2|linux.VFS_CAP_FLAGS_EFFECTIVE)
	putU32(v2, 4, 0x3000)
	putU32(v2, 8, 0x1)
	v3 := make([]byte, linux.XATTR_CAPS_SZ_3)
	putU32(v3, 0, linux.VFS_CAP_REVISION_3)
	putU32(v3, 4, 0x20)
	putU32(v3, 20, 1000)
	v3root := make([]byte, linux.XATTR_CAPS_SZ_3)
	copy(v3root, v3)
	putU32(v3root, 20, 0)
	return [][]byte{nil, []byte("v"), []byte("value-two"), []byte{0, 0xff, 0x80, 'x'}, v2, v3, v3root, {1, 2, 3}}
}

func goldenMemxattr(dir string) error {
	r := rand.New(rand.NewPCG(901, 902))
	creds := vpCreds()
	values := mxValues()
	return createText(filepath.Join(dir, "ops.txt"), func(w *bufio.Writer) {
		for script := 0; script < 60; script++ {
			var x memxattr.SimpleExtendedAttributes
			fmt.Fprintln(w, "new")
			for step := 0; step < 80; step++ {
				ci := r.IntN(len(creds))
				c := creds[ci]
				mi := r.IntN(len(vpModes))
				m := vpModes[mi]
				oi := r.IntN(len(vpOwners))
				o := vpOwners[oi]
				name := mxNames[r.IntN(len(mxNames))]
				switch op := r.IntN(12); {
				case op < 4:
					size := uint64(0)
					if r.IntN(3) == 0 {
						size = uint64(r.IntN(30))
					}
					raw := r.IntN(4) == 0
					v, err := x.GetXattr(c, m, auth.KUID(o[0]), &vfs.GetXattrOptions{Name: name, Size: size, RawCapability: raw})
					fmt.Fprintf(w, "get %d %d %d %s %d %t => %s %s\n", ci, mi, oi, name, size, raw, mxErr(err), hex.EncodeToString([]byte(v)))
				case op < 8:
					vi := r.IntN(len(values))
					flags := uint32(0)
					switch r.IntN(5) {
					case 0:
						flags = linux.XATTR_CREATE
					case 1:
						flags = linux.XATTR_REPLACE
					case 2:
						flags = linux.XATTR_CREATE | linux.XATTR_REPLACE
					}
					opts := vfs.SetXattrOptions{Name: name, Value: string(values[vi]), Flags: flags}
					err := x.SetXattr(c, m, auth.KUID(o[0]), auth.KGID(o[1]), &opts)
					// SetXattr rewrites opts.Value for capabilities.
					fmt.Fprintf(w, "set %d %d %d %s %d %d => %s %s\n", ci, mi, oi, name, vi, flags, mxErr(err), hex.EncodeToString([]byte(opts.Value)))
				case op < 10:
					size := uint64(0)
					if r.IntN(2) == 0 {
						size = uint64(r.IntN(80))
					}
					names, err := x.ListXattr(c, size)
					sort.Strings(names)
					fmt.Fprintf(w, "list %d %d => %s [%s]\n", ci, size, mxErr(err), strings.Join(names, ","))
				case op < 11:
					err := x.RemoveXattr(c, m, auth.KUID(o[0]), name)
					fmt.Fprintf(w, "remove %d %d %d %s => %s\n", ci, mi, oi, name, mxErr(err))
				default:
					if r.IntN(2) == 0 {
						x.KillPriv()
						fmt.Fprintln(w, "killpriv")
					} else {
						fmt.Fprintf(w, "raw => %s\n", mxRaw(x.RawXattrs()))
					}
				}
			}
			fmt.Fprintf(w, "raw => %s\n", mxRaw(x.RawXattrs()))
		}
	})
}

// mxRaw prints a map as sorted name=hex pairs, "nil" for a nil map.
func mxRaw(m map[string]string) string {
	if m == nil {
		return "nil"
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+hex.EncodeToString([]byte(v)))
	}
	sort.Strings(parts)
	return "{" + strings.Join(parts, ",") + "}"
}
