package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

func init() { registerGolden("auth", goldenAuth) }

// authWorld holds the namespaces and credentials of one auth script.
// Scripts refer to them by index.
type authWorld struct {
	ns    []*auth.UserNamespace
	creds []*auth.Credentials
}

func (w *authWorld) nsIndex(ns *auth.UserNamespace) int {
	for i, n := range w.ns {
		if n == ns {
			return i
		}
	}
	return -1
}

func authErr(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + err.Error()
}

func (w *authWorld) credText(c *auth.Credentials) string {
	return fmt.Sprintf("%d,%d,%d,%d,%d,%d,%d,%d %x %x %x %x %x %t ns=%d groups=%v",
		c.RealKUID, c.EffectiveKUID, c.SavedKUID, c.RealKGID, c.EffectiveKGID, c.SavedKGID, c.FilesystemKUID, c.FilesystemKGID,
		uint64(c.PermittedCaps), uint64(c.InheritableCaps), uint64(c.EffectiveCaps), uint64(c.BoundingCaps), uint64(c.AmbientCaps),
		c.KeepCaps, w.nsIndex(c.UserNamespace), c.ExtraKGIDs)
}

func authEntries(es []auth.IDMapEntry) string {
	var parts []string
	for _, e := range es {
		parts = append(parts, fmt.Sprintf("%d:%d:%d", e.FirstID, e.FirstParentID, e.Length))
	}
	if parts == nil {
		return "-"
	}
	return strings.Join(parts, ",")
}

var authCaps = []linux.Capability{linux.CAP_CHOWN, linux.CAP_DAC_OVERRIDE, linux.CAP_SETUID, linux.CAP_SETGID, linux.CAP_SETFCAP, linux.CAP_SYS_ADMIN, linux.CAP_NET_ADMIN, linux.CAP_LAST_CAP}

// goldenAuth writes scripts.txt: one block per script starting with "new",
// then one operation per line, "<op> <args> => <result>". Operations:
//
//	ns c              child namespace of creds c (NewChildUserNamespace)
//	root n            NewRootCredentials(ns n)
//	user kuid kgid n caps|-  NewUserCredentials (caps: p,i,e,b,a hex or "-" for nil)
//	forkin c n        ForkIntoUserNamespace
//	uidmap n c entries / gidmap n c entries   SetUIDMap / SetGIDMap from creds c
//	setgroups n c 0|1 SetSetgroupsAllowed
//	map n id          MapToKUID MapFromKUID MapToKGID MapFromKGID, MaySetgroups
//	maps n            UIDMap and GIDMap
//	cap c cap n       HasCapabilityIn, HasSelfCapability, HasRootCapability
//	file c cap kuid kgid   HasCapabilityOnFile
//	use c uid gid     UseUID, UseGID
//	anc n kuid kgid   AncestorPrivilegedWrtIDs
//	group c kgid      InGroup
//	exec c suid sgid hascaps rootid perm inh eff nonew stop allowsuid   ComputeCredsForExec
//	vfs c hex         VfsCapDataOf, FixupVfsCapDataOnSet(kuid 0, kgid 0), FixupVfsCapDataOnGet
//	keyperm c owner kgid perms possessed perm   HasKeyPermission on a key from KeySet.Add
//	perms p           KeyPermissions.String
func goldenAuth(dir string) error {
	r := rand.New(rand.NewPCG(101, 102))
	return createText(filepath.Join(dir, "scripts.txt"), func(wr *bufio.Writer) {
		ids := func() uint32 {
			switch r.IntN(10) {
			case 0:
				return auth.NoID
			case 1:
				return 65534
			case 2:
				return uint32(r.IntN(3))
			}
			return uint32(r.IntN(3000))
		}
		capsV := func() uint64 {
			switch r.IntN(4) {
			case 0:
				return uint64(auth.AllCapabilities)
			case 1:
				return 0
			}
			return r.Uint64() & uint64(auth.AllCapabilities)
		}
		for script := 0; script < 60; script++ {
			w := &authWorld{}
			rootNS := auth.NewRootUserNamespace()
			w.ns = append(w.ns, rootNS)
			w.creds = append(w.creds, auth.NewRootCredentials(rootNS))
			fmt.Fprintln(wr, "new")
			for step := 0; step < 120; step++ {
				var line, res string
				c := r.IntN(len(w.creds))
				n := r.IntN(len(w.ns))
				ctx := auth.ContextWithCredentials(context.Background(), w.creds[c])
				switch op := r.IntN(19); op {
				case 0:
					line = fmt.Sprintf("ns %d", c)
					child, err := w.creds[c].NewChildUserNamespace()
					if err != nil {
						res = authErr(err)
					} else {
						w.ns = append(w.ns, child)
						res = fmt.Sprintf("ns %d", len(w.ns)-1)
					}
				case 1:
					line = fmt.Sprintf("root %d", n)
					w.creds = append(w.creds, auth.NewRootCredentials(w.ns[n]))
					res = w.credText(w.creds[len(w.creds)-1])
				case 2:
					kuid, kgid := ids(), ids()
					var tc *auth.TaskCapabilities
					capsText := "-"
					if r.IntN(2) == 0 {
						tc = &auth.TaskCapabilities{
							PermittedCaps: auth.CapabilitySet(capsV()), InheritableCaps: auth.CapabilitySet(capsV()),
							EffectiveCaps: auth.CapabilitySet(capsV()), BoundingCaps: auth.CapabilitySet(capsV()), AmbientCaps: auth.CapabilitySet(capsV()),
						}
						capsText = fmt.Sprintf("%x,%x,%x,%x,%x", uint64(tc.PermittedCaps), uint64(tc.InheritableCaps), uint64(tc.EffectiveCaps), uint64(tc.BoundingCaps), uint64(tc.AmbientCaps))
					}
					var extra []auth.KGID
					for k := r.IntN(3); k > 0; k-- {
						extra = append(extra, auth.KGID(ids()))
					}
					var es []string
					for _, e := range extra {
						es = append(es, fmt.Sprint(uint32(e)))
					}
					extraText := strings.Join(es, ",")
					if extraText == "" {
						extraText = "-"
					}
					line = fmt.Sprintf("user %d %d %d %s %s", kuid, kgid, n, capsText, extraText)
					w.creds = append(w.creds, auth.NewUserCredentials(auth.KUID(kuid), auth.KGID(kgid), extra, tc, w.ns[n]))
					res = w.credText(w.creds[len(w.creds)-1])
				case 3:
					line = fmt.Sprintf("forkin %d %d", c, n)
					w.creds = append(w.creds, w.creds[c].ForkIntoUserNamespace(w.ns[n]))
					res = w.credText(w.creds[len(w.creds)-1])
				case 4, 5, 6:
					var es []auth.IDMapEntry
					for k := r.IntN(4); k > 0; k-- {
						e := auth.IDMapEntry{FirstID: uint32(r.IntN(2000)), FirstParentID: ids(), Length: uint32(1 + r.IntN(1000))}
						switch r.IntN(8) {
						case 0:
							e.Length = 1
						case 1:
							e.Length = 0
						case 2:
							e.FirstParentID = 0
						}
						es = append(es, e)
					}
					if op == 6 {
						line = fmt.Sprintf("gidmap %d %d %s", n, c, authEntries(es))
						res = authErr(w.ns[n].SetGIDMap(ctx, es))
					} else {
						line = fmt.Sprintf("uidmap %d %d %s", n, c, authEntries(es))
						res = authErr(w.ns[n].SetUIDMap(ctx, es))
					}
				case 7:
					allow := r.IntN(2) == 0
					line = fmt.Sprintf("setgroups %d %d %t", n, c, allow)
					res = authErr(w.ns[n].SetSetgroupsAllowed(ctx, allow))
				case 8, 9:
					id := ids()
					ns := w.ns[n]
					// Aim at mapped ranges, and their edges, most of the time.
					if es := append(ns.UIDMap(), ns.GIDMap()...); len(es) > 0 && r.IntN(4) != 0 {
						e := es[r.IntN(len(es))]
						base := e.FirstID
						if r.IntN(2) == 0 {
							base = e.FirstParentID
						}
						id = base + uint32(r.IntN(int(min(e.Length, 1<<20))+2)) - 1
					}
					line = fmt.Sprintf("map %d %d", n, id)
					res = fmt.Sprintf("%d %d %d %d %t %t", ns.MapToKUID(auth.UID(id)), ns.MapFromKUID(auth.KUID(id)),
						ns.MapToKGID(auth.GID(id)), ns.MapFromKGID(auth.KGID(id)), ns.MaySetgroups(), ns.SetgroupsAllowed())
				case 10:
					line = fmt.Sprintf("maps %d", n)
					res = authEntries(w.ns[n].UIDMap()) + " " + authEntries(w.ns[n].GIDMap())
				case 11:
					cp := authCaps[r.IntN(len(authCaps))]
					line = fmt.Sprintf("cap %d %d %d", c, cp, n)
					res = fmt.Sprintf("%t %t %t", w.creds[c].HasCapabilityIn(cp, w.ns[n]), w.creds[c].HasSelfCapability(cp), w.creds[c].HasRootCapability(cp))
				case 12:
					cp := authCaps[r.IntN(len(authCaps))]
					kuid, kgid := ids(), ids()
					line = fmt.Sprintf("file %d %d %d %d", c, cp, kuid, kgid)
					res = fmt.Sprintf("%t", w.creds[c].HasCapabilityOnFile(cp, auth.KUID(kuid), auth.KGID(kgid)))
				case 13:
					uid, gid := ids(), ids()
					line = fmt.Sprintf("use %d %d %d", c, uid, gid)
					ku, err1 := w.creds[c].UseUID(auth.UID(uid))
					kg, err2 := w.creds[c].UseGID(auth.GID(gid))
					res = fmt.Sprintf("%d %s %d %s", ku, authErr(err1), kg, authErr(err2))
				case 14:
					kuid, kgid := ids(), ids()
					line = fmt.Sprintf("anc %d %d %d", n, kuid, kgid)
					res = fmt.Sprint(w.nsIndex(w.ns[n].AncestorPrivilegedWrtIDs(auth.KUID(kuid), auth.KGID(kgid))))
				case 15:
					kgid := ids()
					line = fmt.Sprintf("group %d %d", c, kgid)
					res = fmt.Sprintf("%t", w.creds[c].InGroup(auth.KGID(kgid)))
				case 16:
					f := auth.FilePrivileges{
						SetUserID: auth.KUID(ids()), SetGroupID: auth.KGID(ids()), HasCaps: r.IntN(2) == 0,
						CapRootID: auth.KUID(ids()), PermittedCaps: auth.CapabilitySet(capsV()), InheritableCaps: auth.CapabilitySet(capsV()),
						Effective: r.IntN(2) == 0,
					}
					if r.IntN(3) == 0 {
						f.SetUserID, f.SetGroupID = auth.NoID, auth.NoID
					}
					nonew, stop, allow := r.IntN(3) == 0, r.IntN(3) == 0, r.IntN(4) != 0
					line = fmt.Sprintf("exec %d %d %d %t %d %x %x %t %t %t %t", c, f.SetUserID, f.SetGroupID, f.HasCaps, f.CapRootID,
						uint64(f.PermittedCaps), uint64(f.InheritableCaps), f.Effective, nonew, stop, allow)
					nc, secure, err := auth.ComputeCredsForExec(w.creds[c], f, "file", nonew, stop, allow)
					if err != nil {
						res = authErr(err)
					} else {
						w.creds = append(w.creds, nc)
						res = fmt.Sprintf("%t %s", secure, w.credText(nc))
					}
				case 17:
					var b []byte
					switch r.IntN(4) {
					case 0:
						b = make([]byte, r.IntN(30))
						for i := range b {
							b[i] = byte(r.Uint32())
						}
					default:
						var d linux.VfsNsCapData
						d.MagicEtc = []uint32{linux.VFS_CAP_REVISION_2, linux.VFS_CAP_REVISION_3, linux.VFS_CAP_REVISION_2 | linux.VFS_CAP_FLAGS_EFFECTIVE, 0x01000000}[r.IntN(4)]
						d.PermittedLo, d.InheritableLo = r.Uint32(), r.Uint32()
						d.RootID = ids()
						b = make([]byte, d.SizeBytes())
						d.MarshalUnsafe(b)
						if r.IntN(2) == 0 {
							b = b[:linux.XATTR_CAPS_SZ_2]
						}
					}
					line = fmt.Sprintf("vfs %d %s", c, hex.EncodeToString(b))
					var parts []string
					if d, err := auth.VfsCapDataOf(b); err != nil {
						parts = append(parts, authErr(err))
					} else {
						bb := make([]byte, d.SizeBytes())
						d.MarshalUnsafe(bb)
						parts = append(parts, hex.EncodeToString(bb))
					}
					for _, f := range []func() (string, error){
						func() (string, error) { return auth.FixupVfsCapDataOnSet(w.creds[c], string(b), 0, 0) },
						func() (string, error) { return auth.FixupVfsCapDataOnGet(w.creds[c], string(b)) },
					} {
						s, err := f()
						if err != nil {
							parts = append(parts, authErr(err))
						} else {
							parts = append(parts, "ok "+hex.EncodeToString([]byte(s)))
						}
					}
					res = strings.Join(parts, " | ")
				default:
					owner := r.IntN(len(w.creds))
					perms := auth.KeyPermissions(r.Uint32() & 0x3f3f3f3f)
					if r.IntN(3) == 0 {
						perms = auth.DefaultUnnamedSessionKeyringPermissions
					}
					possessed := r.IntN(2) == 0
					perm := auth.KeyPermission(r.IntN(6))
					var ks auth.KeySet
					k, err := ks.Add("k", w.creds[owner], perms, 10)
					if err != nil {
						panic(err)
					}
					var pk *auth.PossessedKeys
					if possessed {
						pk = w.creds[c].PossessedKeys(k, nil, nil)
					} else {
						pk = w.creds[c].PossessedKeys(nil, nil, nil)
					}
					line = fmt.Sprintf("keyperm %d %d %d %t %d", c, owner, uint64(perms), possessed, perm)
					res = fmt.Sprintf("%t %s", w.creds[c].HasKeyPermission(k, pk, perm), perms)
				}
				fmt.Fprintf(wr, "%s => %s\n", line, res)
			}
		}
	})
}
