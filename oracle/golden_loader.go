package main

// Golden data for pkg/sentry/loader. ldState adds loader commands to the
// tmpfs golden interpreter (golden_tmpfs.go), so scripts write executables
// into a real tmpfs and load them with the real loader into a real
// mm.MemoryManager on the fake platform of the mm golden step
// (golden_mm.go). The ELF fixtures come from internal/testelf, which the
// step runs in a shadow package (oracle/testelfshadow); scripts patch them
// into malformed variants. A deterministic stream replaces pkg/rand.Reader
// during each load, so mmap and stack randomization and AT_RANDOM are
// fixed. The C# replay lives in tests/Gvx.Tests/LoaderGoldenTests.cs.
//
// The oracle host is amd64, so only amd64 images load fully; arm64 images
// stop at the host architecture check, as on an amd64 host.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("loader", goldenLoader) }

// loaderRand is a deterministic byte stream (a 64-bit LCG, top byte out).
type loaderRand struct{ s uint64 }

func (r *loaderRand) Read(p []byte) (int, error) {
	for i := range p {
		r.s = r.s*6364136223846793005 + 1442695040888963407
		p[i] = byte(r.s >> 56)
	}
	return len(p), nil
}

// ldState is the loader interpreter state.
type ldState struct {
	tf       *tmpfsState
	fixtures map[string][]byte
	elfs     map[string][]byte
	vdso     *loader.VDSO
	m        *mm.MemoryManager
	ac       *arch.Context64
	log      *mmLog
	names    *mmNames
	loads    int
}

func loaderFixtures(dir string) (map[string][]byte, error) {
	tmp, err := os.MkdirTemp("", "loader_fixtures_")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "fixtures.txt")
	if err := runPackageShadow("internal/testelf", "testelf", "testelfshadow", out); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(out)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "fixtures.txt"), b, 0o644); err != nil {
		return nil, err
	}
	fix := map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		name, h, _ := strings.Cut(line, " ")
		img, err := hex.DecodeString(h)
		if err != nil {
			return nil, err
		}
		fix[name] = img

	}
	return fix, nil
}

// patch applies one edit to img: "len:N" resizes the image, "OFF:uK:V"
// writes the K-bit little-endian value V, and "OFF:str:TEXT" writes TEXT.
// Offsets, lengths, and values are hex.
func loaderPatch(img []byte, p string) []byte {
	parts := strings.SplitN(p, ":", 3)
	if parts[0] == "len" {
		n := int(vtHex(parts[1]))
		if n <= len(img) {
			return img[:n]
		}
		return append(img, make([]byte, n-len(img))...)
	}
	off := int(vtHex(parts[0]))
	switch parts[1] {
	case "u8":
		img[off] = byte(vtHex(parts[2]))
	case "u16":
		binary.LittleEndian.PutUint16(img[off:], uint16(vtHex(parts[2])))
	case "u32":
		binary.LittleEndian.PutUint32(img[off:], uint32(vtHex(parts[2])))
	case "u64":
		binary.LittleEndian.PutUint64(img[off:], vtHex(parts[2]))
	case "str":
		copy(img[off:], parts[2])
	default:
		panic("bad patch " + p)
	}
	return img
}

// put writes data to a new file at path with mode. It drops the memory
// manager first, whose executable would make the write fail with ETXTBSY.
func (ld *ldState) put(path string, mode uint32, data []byte) string {
	ld.dropMM()
	st := ld.tf.vt
	ctx := st.ctx
	fd, err := st.vfs.OpenAt(ctx, st.creds, st.vtPop(path, true, nil), &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC, Mode: linux.FileMode(mode)})
	if err != nil {
		return sfErr(err)
	}
	defer fd.DecRef(ctx)
	if len(data) > 0 {
		if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil {
			return sfErr(err)
		}
	}
	return sfErr(fd.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(mode)}}))
}

func loaderList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func (ld *ldState) dropMM() {
	if ld.m != nil {
		ld.m.DecUsers(ld.tf.vt.ctx)
		ld.m = nil
		ld.ac = nil
		// Freed pages must be reusable before the next allocation.
		ld.tf.idle()
	}
}

// vmaEnd returns the end of the vma that holds addr.
func (ld *ldState) vmaEnd(addr hostarch.Addr) hostarch.Addr {
	vmas := mmField(ld.m, "vmas").Addr().MethodByName("ExportSlice").Call(nil)[0]
	for i := 0; i < vmas.Len(); i++ {
		seg := vmas.Index(i)
		start, end := hostarch.Addr(seg.FieldByName("Start").Uint()), hostarch.Addr(seg.FieldByName("End").Uint())
		if start <= addr && addr < end {
			return end
		}
	}
	return addr
}

func (ld *ldState) load(f []string) string {
	st := ld.tf.vt
	ctx := st.ctx
	ld.dropMM()
	m, err := mm.NewMemoryManager(&mmPlatform{log: ld.log, names: ld.names}, ld.tf.mf)
	if err != nil {
		panic(err)
	}
	ld.m = m
	trav := uint(7)
	args := loader.LoadArgs{
		MemoryManager:       m,
		RemainingTraversals: &trav,
		ResolveFinal:        true,
		Filename:            vtPathArg(f[1]),
		Root:                st.roots[st.cur],
		WorkingDir:          st.cwd,
		Argv:                []string{vtPathArg(f[1])},
		Envv:                []string{},
		AllowSUID:           true,
	}
	opened := 0
	args.AfterOpen = func(*vfs.FileDescription) { opened++ }
	seed := uint64(ld.loads)
	for _, t := range f[2:] {
		k, v, _ := strings.Cut(t, "=")
		switch k {
		case "nofinal":
			args.ResolveFinal = false
		case "cloexec":
			args.CloseOnExec = true
		case "nnp":
			args.NoNewPrivs = true
		case "stoppriv":
			args.StopPrivGain = true
		case "nosuid":
			args.AllowSUID = false
		case "fd":
			args.File = st.fds[v]
		case "argv":
			args.Argv = loaderList(v)
		case "env":
			args.Envv = loaderList(v)
		case "seed":
			seed = vtHex(v)
		default:
			panic("bad load option " + t)
		}
	}
	argv := args.Argv
	ld.loads++
	old := rand.Reader
	rand.Reader = &loaderRand{s: seed}
	info, creds, secure, serr := loader.Load(ctx, args, nil, ld.vdso)
	rand.Reader = old
	ld.tf.idle()
	argv0 := "-"
	if len(argv) > 0 {
		argv0 = argv[0]
	}
	tail := fmt.Sprintf("opened=%d trav=%d argv0=%s", opened, trav, argv0)
	if serr != nil {
		return fmt.Sprintf("err=%d %q %s", serr.ToLinux(), serr.String(), tail)
	}
	ld.ac = info.Arch
	userns := "same"
	if info.UserNamespace != st.creds.UserNamespace {
		userns = "other"
	}
	return fmt.Sprintf("ok name=%q os=%d nd=%t userns=%s secure=%t ip=%x sp=%x uid=%d/%d/%d gid=%d/%d/%d caps=%x/%x/%x/%x %s",
		info.Name, info.OS, info.NotDumpable, userns, secure, info.Arch.IP(), info.Arch.Stack(),
		creds.RealKUID, creds.EffectiveKUID, creds.SavedKUID, creds.RealKGID, creds.EffectiveKGID, creds.SavedKGID,
		creds.PermittedCaps, creds.InheritableCaps, creds.EffectiveCaps, creds.AmbientCaps, tail)
}

// run executes one command. Commands it does not add go to the tmpfs
// interpreter.
func (ld *ldState) run(line string) string {
	f := strings.Fields(line)
	if f[0] == "newld" {
		ld.dropMM()
		if ld.vdso != nil {
			ld.vdso.Release(ld.tf.vt.ctx)
			ld.vdso = nil
		}
		ld.tf.reset(8 << 30)
		ld.tf.vt.limits.SetUnchecked(limits.Stack, limits.Limit{Cur: 8 << 20, Max: limits.Infinity})
		ld.elfs = map[string][]byte{}
		ld.log = &mmLog{}
		ld.names = &mmNames{mf: ld.tf.mf, byObj: map[any]string{}}
		ld.loads = 0
		return "ok"
	}
	if ld.m == nil {
		switch f[0] {
		case "vmas", "maps", "auxv", "stack", "mminfo", "mem":
			return "nomm"
		}
	}
	st := ld.tf.vt
	ctx := st.ctx
	switch f[0] {
	case "rlimit":
		kinds := map[string]limits.LimitType{"stack": limits.Stack, "as": limits.AS, "data": limits.Data}
		v := vtHex(f[2])
		st.limits.SetUnchecked(kinds[f[1]], limits.Limit{Cur: v, Max: limits.Infinity})
		return "ok"
	case "vdso":
		v, err := loader.PrepareVDSO(ld.tf.mf)
		if err != nil {
			return sfErr(err)
		}
		ld.vdso = v
		ld.names.byObj[v.ParamPage] = "vvar"
		ld.names.byObj[mmField(v, "vdso").Interface().(*mm.SpecialMappable)] = "vdso"
		fr := v.ParamsFileRange()
		return fmt.Sprintf("ok params=%x-%x", fr.Start, fr.End)
	case "elf":
		img, ok := ld.fixtures[f[2]]
		if !ok {
			img, ok = ld.elfs[f[2]]
		}
		if !ok {
			return "nofixture"
		}
		img = append([]byte(nil), img...)
		for _, p := range f[3:] {
			img = loaderPatch(img, p)
		}
		ld.elfs[f[1]] = img
		return fmt.Sprintf("ok len=%x", len(img))
	case "put":
		return ld.put(f[1], vtOct(f[3]), ld.elfs[f[2]])
	case "putscript":
		text := strings.ReplaceAll(strings.Join(f[3:], " "), `\n`, "\n")
		text = strings.ReplaceAll(text, `\t`, "\t")
		return ld.put(f[1], vtOct(f[2]), []byte(text))
	case "putlong":
		// putlong <path> <mode> <interp> <n>: "#!<interp> " and n x's.
		text := "#!" + f[3] + " " + strings.Repeat("x", int(vtInt(f[4])))
		return ld.put(f[1], vtOct(f[2]), []byte(text))
	case "load":
		return ld.load(f)
	case "dropmm":
		ld.dropMM()
		return "ok"
	case "vmas":
		return "ok " + strings.Join(mmDumpState(ld.m, ld.names), " | ")
	case "maps":
		var lines []string
		ld.m.ReadMapsDataInto(ctx, func(start, end hostarch.Addr, permissions hostarch.AccessType, private string, offset uint64, devMajor, devMinor uint32, inode uint64, path string) {
			lines = append(lines, fmt.Sprintf("%x %x %s%s %x %d:%d %d %s", start, end, permissions, private, offset, devMajor, devMinor, inode, path))
		})
		return "ok " + strings.Join(lines, " | ")
	case "auxv":
		var parts []string
		for _, e := range ld.m.Auxv() {
			parts = append(parts, fmt.Sprintf("%d=%x", e.Key, e.Value))
		}
		return "ok " + strings.Join(parts, ",")
	case "stack":
		sp := hostarch.Addr(ld.ac.Stack())
		top := ld.vmaEnd(sp)
		buf := make([]byte, top-sp)
		n, err := ld.m.CopyIn(ctx, sp, buf, usermem.IOOpts{IgnorePermissions: true})
		ld.tf.idle()
		return fmt.Sprintf("%s top=%x %s", sfErr(err), top, hex.EncodeToString(buf[:n]))
	case "mem":
		buf := make([]byte, vtHex(f[2]))
		n, err := ld.m.CopyIn(ctx, hostarch.Addr(vtHex(f[1])), buf, usermem.IOOpts{IgnorePermissions: true})
		ld.tf.idle()
		return fmt.Sprintf("%s %s", sfErr(err), hex.EncodeToString(buf[:n]))
	case "mminfo":
		exe := "-"
		if fd := ld.m.Executable(); fd != nil {
			exe = fd.MappedName(ctx)
			fd.DecRef(ctx)
		}
		layout := mmField(ld.m, "layout").Interface().(arch.MmapLayout)
		return fmt.Sprintf("ok argv=%x-%x envv=%x-%x sigret=%x exe=%s layout=%x/%x/%x/%x/%d/%x",
			ld.m.ArgvStart(), ld.m.ArgvEnd(), ld.m.EnvvStart(), ld.m.EnvvEnd(), ld.m.VDSOSigReturn(), exe,
			layout.MinAddr, layout.MaxAddr, layout.BottomUpBase, layout.TopDownBase, layout.DefaultDirection, layout.MaxStackRand)
	}
	return ld.tf.run(line)
}

func goldenLoader(dir string) error {
	if hostarch.PageSize != 4096 || runtime.GOARCH != "amd64" {
		return fmt.Errorf("loader golden needs an amd64 host with 4 KiB pages")
	}
	cpuid.Initialize()
	fixtures, err := loaderFixtures(dir)
	if err != nil {
		return err
	}
	var outs []string
	for run := 0; run < 3; run++ {
		var b strings.Builder
		ld := &ldState{tf: &tmpfsState{}, fixtures: fixtures}
		for _, script := range loaderScripts {
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, ld.run(line))
			}
		}
		ld.dropMM()
		if ld.vdso != nil {
			ld.vdso.Release(ld.tf.vt.ctx)
		}
		if ld.tf.mf != nil {
			ld.tf.mf.Destroy()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("loader scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
