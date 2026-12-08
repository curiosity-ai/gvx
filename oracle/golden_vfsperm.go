package main

// Golden data for the permission and POSIX ACL layer of pkg/sentry/vfs
// (permissions.go, posix_acl.go). The credential, mode, owner, and ACL
// tables here are mirrored by tests/Gvx.Tests/VfsPermissionsGoldenTests.cs.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("vfsperm", goldenVfsPerm) }

func vpCreds() []*auth.Credentials {
	ns := auth.NewRootUserNamespace()
	caps := func(cs ...linux.Capability) *auth.TaskCapabilities {
		set := auth.CapabilitySetOfMany(cs)
		return &auth.TaskCapabilities{PermittedCaps: set, EffectiveCaps: set, BoundingCaps: set}
	}
	return []*auth.Credentials{
		auth.NewRootCredentials(ns),
		auth.NewUserCredentials(1000, 1000, nil, nil, ns),
		auth.NewUserCredentials(1000, 1000, []auth.KGID{2000, 3000}, nil, ns),
		auth.NewUserCredentials(1001, 1001, nil, caps(linux.CAP_DAC_READ_SEARCH), ns),
		auth.NewUserCredentials(1001, 1001, nil, caps(linux.CAP_DAC_OVERRIDE), ns),
		auth.NewUserCredentials(1001, 2000, nil, caps(linux.CAP_FOWNER, linux.CAP_CHOWN, linux.CAP_FSETID), ns),
		auth.NewUserCredentials(1001, 1001, nil, caps(linux.CAP_SYS_ADMIN), ns),
	}
}

var vpModes = []linux.FileMode{
	linux.ModeRegular | 0644, linux.ModeRegular | 0755, linux.ModeRegular | 0600, linux.ModeRegular | 0070,
	linux.ModeRegular | 0007, linux.ModeRegular | 0000, linux.ModeRegular | 04755 | linux.S_ISGID, linux.ModeRegular | 02710,
	linux.ModeDirectory | 0755, linux.ModeDirectory | 01777, linux.ModeDirectory | 0700, linux.ModeDirectory | 0000,
	linux.ModeSymlink | 0777, linux.ModeCharacterDevice | 0666, linux.ModeNamedPipe | 0620,
}

var vpOwners = [][2]uint32{{0, 0}, {1000, 1000}, {1001, 2000}, {4000, 3000}}

func vpMask(m vfs.AccessTypes) *vfs.AccessTypes { return &m }

func vpACLs() []*vfs.PosixACL {
	return []*vfs.PosixACL{
		nil,
		{UGOPerms: 0640},
		{UGOPerms: 0750, Mask: vpMask(5), Users: []vfs.ACLUser{{UID: 1000, Perms: 7}}, Groups: []vfs.ACLGroup{{GID: 3000, Perms: 6}}},
		{UGOPerms: 0705, Mask: vpMask(2), Users: []vfs.ACLUser{{UID: 1001, Perms: 6}}, Groups: []vfs.ACLGroup{{GID: 2000, Perms: 4}, {GID: 1001, Perms: 1}}},
		{UGOPerms: 0007, Mask: vpMask(7), Groups: []vfs.ACLGroup{{GID: 1000, Perms: 2}}},
	}
}

func vpErr(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func vpACLString(a *vfs.PosixACL) string {
	if a == nil {
		return "nil"
	}
	mode, equiv := a.Mode()
	return fmt.Sprintf("%v mode=%o equiv=%t", *a, mode, equiv)
}

func goldenVfsPerm(dir string) error {
	creds := vpCreds()
	acls := vpACLs()
	ctx := context.Background()
	return createText(filepath.Join(dir, "perm.txt"), func(w *bufio.Writer) {
		for ci, c := range creds {
			for mi, m := range vpModes {
				for oi, o := range vpOwners {
					kuid, kgid := auth.KUID(o[0]), auth.KGID(o[1])
					for ai, a := range acls {
						var res []byte
						for ats := vfs.AccessTypes(0); ats <= 7; ats++ {
							if vfs.GenericCheckPermissions(c, ats, m, a, kuid, kgid) == nil {
								res = append(res, '1')
							} else {
								res = append(res, '0')
							}
						}
						fmt.Fprintf(w, "check %d %d %d %d => %s link=%s\n", ci, mi, oi, ai, res, vpErr(vfs.MayLink(c, m, a, kuid, kgid)))
					}
					fmt.Fprintf(w, "owner %d %d %d => act=%t sgid=%t sticky=%s\n", ci, mi, oi,
						vfs.CanActAsOwner(c, kuid), vfs.ShouldClearSGID(c, m, kuid, kgid), vpErr(vfs.CheckDeleteSticky(c, m, kuid, 1000, 1000)))
					for _, name := range []string{"trusted.x", "user.x", "security.selinux", "security.capability", "system.posix_acl_access", "other"} {
						fmt.Fprintf(w, "xattr %d %d %d %s => r=%s w=%s\n", ci, mi, oi, name,
							vpErr(vfs.CheckXattrPermissions(c, vfs.MayRead, m, kuid, name)), vpErr(vfs.CheckXattrPermissions(c, vfs.MayWrite, m, kuid, name)))
					}
					// CheckSetStat without STATX_SIZE, which needs limits in ctx.
					for _, mask := range []uint32{linux.STATX_MODE, linux.STATX_UID, linux.STATX_GID, linux.STATX_ATIME, linux.STATX_MTIME | linux.STATX_CTIME} {
						for _, nsec := range []uint32{0, linux.UTIME_NOW} {
							opts := vfs.SetStatOptions{Stat: linux.Statx{Mask: mask, Mode: uint16(m) | linux.S_ISGID, UID: 1000, GID: 2000,
								Atime: linux.StatxTimestamp{Nsec: nsec}, Mtime: linux.StatxTimestamp{Nsec: nsec}, Ctime: linux.StatxTimestamp{Nsec: nsec}}}
							opts.NeedWritePerm = nsec == 0 && mask == linux.STATX_UID
							err := vfs.CheckSetStat(ctx, c, &opts, m, nil, kuid, kgid)
							fmt.Fprintf(w, "setstat %d %d %d %d %d => %s mode=%o\n", ci, mi, oi, mask, nsec, vpErr(err), opts.Stat.Mode)
						}
					}
				}
			}
		}
		for flags := uint32(0); flags < 4; flags++ {
			for _, extra := range []uint32{0, linux.O_TRUNC} {
				for _, exec := range []bool{false, true} {
					opts := vfs.OpenOptions{Flags: flags | extra, FileExec: exec}
					fmt.Fprintf(w, "open %d %t => %d r=%t w=%t\n", flags|extra, exec, vfs.AccessTypesForOpenFlags(&opts),
						vfs.MayReadFileWithOpenFlags(flags|extra), vfs.MayWriteFileWithOpenFlags(flags|extra))
				}
			}
		}
		for _, mode := range []uint32{0, 04755, 02755, 02745, 06777, linux.ModeDirectory | 06777, 0100644} {
			fmt.Fprintf(w, "clear %o => %o\n", mode, vfs.ClearSUIDAndSGID(mode))
		}
		for _, name := range []string{"user.a", "security.a", "system.a", "trusted.a", "x"} {
			fmt.Fprintf(w, "needsperm %s => %t\n", name, vfs.XattrReadNeedsFilePermission(name))
		}
		ns := creds[0].UserNamespace
		for ai, a := range acls {
			if a == nil {
				continue
			}
			ser := a.Serialize(ns)
			p, err := vfs.ParsePosixACL(ser, ns)
			fmt.Fprintf(w, "acl %d => %s ser=%s parsed=%s %s\n", ai, vpACLString(a), hex.EncodeToString(ser), vpACLString(p), vpErr(err))
			for _, mode := range []uint16{0777, 0640, 0000, 0751} {
				ch := a.Chmod(mode)
				mk := a.MaskNewFileMode(mode)
				fmt.Fprintf(w, "aclmode %d %o => chmod=%s mask=%s u=%d g=%d o=%d\n", ai, mode, vpACLString(&ch), vpACLString(&mk), a.UserPerms(), a.GroupPerms(), a.OtherPerms())
			}
		}
		// Parse malformed and edge-case xattr values.
		entry := func(tag, perm uint16, id uint32) string {
			return fmt.Sprintf("%02x%02x%02x%02x%02x%02x%02x%02x", tag&0xff, tag>>8, perm&0xff, perm>>8, id&0xff, (id>>8)&0xff, (id>>16)&0xff, id>>24)
		}
		hdr := "02000000"
		und := uint32(linux.ACL_UNDEFINED_ID)
		inputs := []string{
			"", "0200", hdr, "03000000" + entry(1, 7, und),
			hdr + entry(1, 7, und) + entry(4, 5, und) + entry(32, 4, und),
			hdr + entry(1, 7, und) + entry(4, 5, und),
			hdr + entry(1, 7, und) + entry(1, 7, und) + entry(4, 5, und) + entry(32, 4, und),
			hdr + entry(1, 9, und) + entry(4, 5, und) + entry(32, 4, und),
			hdr + entry(1, 7, und) + entry(2, 6, 1000) + entry(4, 5, und) + entry(32, 4, und),
			hdr + entry(1, 7, und) + entry(2, 6, 1000) + entry(4, 5, und) + entry(8, 1, 5) + entry(16, 7, und) + entry(32, 4, und),
			hdr + entry(1, 7, und) + entry(4, 5, und) + entry(64, 4, und) + entry(32, 4, und),
			hdr + entry(1, 7, und) + entry(4, 5, und) + entry(32, 4, und) + "00",
			hdr + entry(1, 7, und) + entry(2, 6, 0xffffffff) + entry(4, 5, und) + entry(16, 7, und) + entry(32, 4, und),
		}
		for i, in := range inputs {
			b, _ := hex.DecodeString(in)
			p, err := vfs.ParsePosixACL(b, ns)
			fmt.Fprintf(w, "parse %d %s => %s %s\n", i, in, vpACLString(p), vpErr(err))
		}
		for ci, c := range creds {
			for mi, m := range vpModes {
				for _, name := range []string{linux.XATTR_NAME_POSIX_ACL_ACCESS, linux.XATTR_NAME_POSIX_ACL_DEFAULT, "user.x"} {
					v, err := vfs.ACLGetXattr(c, &vfs.GetXattrOptions{Name: name}, m, acls[2], nil)
					fmt.Fprintf(w, "aclget %d %d %s => %s %s\n", ci, mi, name, hex.EncodeToString([]byte(v)), vpErr(err))
					val := string(acls[3].Serialize(ns))
					for _, value := range []string{val, ""} {
						a, t, err := vfs.ACLSetXattr(c, &vfs.SetXattrOptions{Name: name, Value: value}, m, 1000)
						fmt.Fprintf(w, "aclset %d %d %s %d => %s type=%d %s\n", ci, mi, name, len(value), vpACLString(a), t, vpErr(err))
					}
					t, err := vfs.ACLRemoveXattr(c, name, m, 1000)
					fmt.Fprintf(w, "aclrm %d %d %s => type=%d %s\n", ci, mi, name, t, vpErr(err))
				}
			}
		}
	})
}
