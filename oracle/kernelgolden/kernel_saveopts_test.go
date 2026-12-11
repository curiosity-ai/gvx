package kernelgolden

// TestGoldenKernelSaveOpts writes the golden data of state.SaveOpts.Save
// (pkg/sentry/state) and of the restore of its split checkpoint files to
// $GVX_GOLDEN_KERNELSAVE, and the checkpoint generation bookkeeping of
// pkg/sentry/kernel/kernel_restore.go.
//
// Each scenario builds the fixture kernel of a kernel_save_test.go
// scenario (base), then saves it with SaveOpts.Save:
//
//   - <name>.state is the state file. Its metadata values that depend on
//     the host or the run (CPU and wall times, timestamps, TSC readings) are
//     replaced by "*", and the file is rewritten with the same key.
//   - <name>.pagesmeta and <name>.pages are the pages metadata and pages
//     files, when the scenario splits them out.
//   - saveopts.txt holds one block per scenario: the Save error, the
//     masked metadata, the save status, and whether the tasks exit.
//
// <name>.restore.txt is the task dump of the checkpoint restored with an
// AsyncMFLoader over the pages files, after the base's restore script.
// The step keeps the committed files when a new run encodes the same
// graphs (statecanon.SameGraphMasked over the joined SaveTo layout, with
// the process-global counters of kernelProcessGlobalsMask left out).

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"gvx.oracle/statecanon"

	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	pgallocpb "z.gfire.dev/gvx/pkg/sentry/pgalloc/pgalloc_metadata_go_proto"
	sentrystate "z.gfire.dev/gvx/pkg/sentry/state"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sentry/watchdog"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/state/statefile"
	"z.gfire.dev/gvx/pkg/state/wire"
)

// kernelSaveOptsKey is the state file key of the keyed scenarios.
var kernelSaveOptsKey = []byte("kernel-saveopts-key")

// kernelSaveOptsScenarios lists the SaveOpts.Save scenarios. base names a
// kernelSaveScenarios or kernelSaveErrorScenarios entry.
var kernelSaveOptsScenarios = []struct {
	name     string
	base     string
	pages    bool
	key      bool
	resume   bool
	autosave bool
	fail     bool
}{
	// Pages files, a key, and a resumed sandbox.
	{name: "saveopts", base: "procs", pages: true, key: true, resume: true},
	// One state file without a key; the sandbox exits after an autosave.
	{name: "saveoptsexit", base: "signals", autosave: true},
	// A failing save records the error as the save status.
	{name: "saveoptserr", base: "landlock", resume: true, fail: true},
}

// kernelSaveOptsMasked lists the metadata keys whose values depend on the
// host or the run.
var kernelSaveOptsMasked = map[string]bool{
	"cpu_usage":                         true,
	"gvisor_cpu_usage":                  true,
	"gvisor_wall_time":                  true,
	"timestamp":                         true,
	"_timestamp":                        true,
	"gvisor_tsc_snapshot_cycle":         true,
	"gvisor_tsc_snapshot_frequency":     true,
	"gvisor_tsc_snapshot_realtime_nsec": true,
}

func TestGoldenKernelSaveOpts(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelStartFdnotifier(t)
	oldLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = oldLocal }()
	var out bytes.Buffer
	for _, sc := range kernelSaveOptsScenarios {
		kernelBubble(t, func(t *testing.T) {
			script, restore := kernelSaveOptsBase(t, sc.base)
			kernelKeyNext = 0x100
			fs := procfsFeatureSet()
			f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{bubble: true, featureSet: &fs})
			var sf *sockFixture
			for _, line := range script {
				kernelSaveOp(f, &sf, line)
			}
			f.quiesce()
			kernelSortCgroupSlots(f.k)

			var stateBuf, metaBuf, pagesBuf bytes.Buffer
			graph := false
			opts := &sentrystate.SaveOpts{
				Destination: &stateBuf,
				Metadata:    map[string]string{"container_name": "saveopts"},
				Resume:      sc.resume,
				Autosave:    sc.autosave,
				GraphEngine: &graph,
			}
			var key []byte
			if sc.key {
				key = kernelSaveOptsKey
				opts.Key = key
			}
			if sc.pages {
				opts.PagesMetadata = kernelNopWriteCloser{&metaBuf}
				opts.PagesFile = stateio.NewIOWriter(&pagesBuf, 1<<20, 16, 4)
			}
			w := watchdog.New(f.k, watchdog.Opts{})
			err := opts.Save(f.k.SupervisorContext(), f.k, w)
			fmt.Fprintf(&out, "%s\n", sc.name)
			fmt.Fprintf(&out, "err %v\n", err)
			if (err != nil) != sc.fail {
				t.Fatalf("%s: Save: %v", sc.name, err)
			}
			saved, autosaved, serr := f.k.SaveStatus()
			fmt.Fprintf(&out, "status saved=%v autosaved=%v err=%v\n", saved, autosaved, serr)
			if !sc.resume {
				f.k.WaitExited()
			}
			fmt.Fprintf(&out, "exiting %v\n", f.k.TaskSet().IsExiting())
			if sc.fail {
				return
			}
			payload, meta := kernelSaveOptsUnwrap(t, stateBuf.Bytes(), key)
			for _, k := range kernelSaveOptsSortedKeys(meta) {
				fmt.Fprintf(&out, "meta %s=%s\n", k, meta[k])
			}
			stateFile := kernelSaveOptsWrap(t, payload, meta, key)
			files := map[string][]byte{sc.name + ".state": stateFile}
			joined := payload
			if sc.pages {
				files[sc.name+".pagesmeta"] = metaBuf.Bytes()
				files[sc.name+".pages"] = pagesBuf.Bytes()
				joined = kernelJoinSplit(t, payload, metaBuf.Bytes(), pagesBuf.Bytes())
			}
			files = kernelSaveOptsKeep(t, sc.name, sc.pages, key, joined, files)
			for name, b := range files {
				if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if !sc.pages {
				return
			}

			// Restore the split checkpoint, as runsc's restore does.
			r := kernelRestoreSplit(t, f, files[sc.name+".state"], key, files[sc.name+".pagesmeta"], files[sc.name+".pages"])
			var rout bytes.Buffer
			r.w = bufio.NewWriter(&rout)
			fmt.Fprintf(&out, "restored gen %+v\n", r.k.CheckpointGen())
			if err := r.k.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			r.dump()
			var rsf *sockFixture
			for _, line := range restore {
				kernelSaveOp(r, &rsf, line)
			}
			r.w.Flush()
			if err := os.WriteFile(filepath.Join(dir, sc.name+".restore.txt"), rout.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
	kernelCheckpointGenGolden(t, &out)
	if err := os.WriteFile(filepath.Join(dir, "saveopts.txt"), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// kernelSaveOptsBase returns the save and restore scripts of a base.
func kernelSaveOptsBase(t *testing.T, base string) ([]string, []string) {
	for _, sc := range kernelSaveScenarios {
		if sc.name == base {
			return sc.script, sc.restore
		}
	}
	for _, sc := range kernelSaveErrorScenarios {
		if sc.name == base {
			return sc.script, nil
		}
	}
	t.Fatalf("unknown base %q", base)
	return nil, nil
}

func kernelSaveOptsSortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// kernelSaveOptsUnwrap returns the payload of a state file and its
// metadata, with the volatile values masked.
func kernelSaveOptsUnwrap(t *testing.T, b []byte, key []byte) ([]byte, map[string]string) {
	r, meta, err := statefile.NewReader(io.NopCloser(bytes.NewReader(b)), key)
	if err != nil {
		t.Fatalf("statefile.NewReader: %v", err)
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading state file: %v", err)
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for k := range meta {
		if kernelSaveOptsMasked[k] {
			meta[k] = "*"
		}
	}
	return payload, meta
}

// kernelSaveOptsWrap writes payload into a state file with meta and key.
func kernelSaveOptsWrap(t *testing.T, payload []byte, meta map[string]string, key []byte) []byte {
	m := make(map[string]string, len(meta))
	for k, v := range meta {
		if !strings.HasPrefix(k, "_") {
			m[k] = v
		}
	}
	var b bytes.Buffer
	w, err := statefile.NewWriter(&b, key, m)
	if err != nil {
		t.Fatalf("statefile.NewWriter: %v", err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// kernelJoinSplit returns the SaveTo layout of a split checkpoint: the
// object streams, then the pages metadata with each committed range of
// the pages file after the MemoryFile metadata, as an unsplit save writes.
func kernelJoinSplit(t *testing.T, payload, pagesMeta, pages []byte) []byte {
	if len(pagesMeta) < 8 {
		t.Fatalf("short pages metadata")
	}
	n := binary.LittleEndian.Uint64(pagesMeta)
	var pb pgallocpb.MemoryFileMetadataProto
	if err := proto.Unmarshal(pagesMeta[8:8+n], &pb); err != nil {
		t.Fatalf("unmarshal MemoryFile metadata: %v", err)
	}
	var b bytes.Buffer
	b.Write(payload)
	b.Write(pagesMeta[:8+n])
	ww := wire.Writer{Writer: &b}
	off := uint64(0)
	for _, ma := range pb.MemAcct {
		if !ma.KnownCommitted {
			continue
		}
		l := ma.End - ma.Start
		if err := state.WriteHeader(&ww, l, false); err != nil {
			t.Fatal(err)
		}
		b.Write(pages[off : off+l])
		off += l
	}
	if off != uint64(len(pages)) {
		t.Fatalf("pages file holds %d bytes, metadata describes %d", len(pages), off)
	}
	b.Write(pagesMeta[8+n:])
	return b.Bytes()
}

// kernelSaveOptsKeep returns the committed files of a scenario instead of
// files when they encode the same graphs.
func kernelSaveOptsKeep(t *testing.T, name string, pages bool, key, joined []byte, files map[string][]byte) map[string][]byte {
	old := make(map[string][]byte, len(files))
	for f := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "kernelsave", f))
		if err != nil {
			return files
		}
		old[f] = b
	}
	r, _, err := statefile.NewReader(io.NopCloser(bytes.NewReader(old[name+".state"])), key)
	if err != nil {
		return files
	}
	oldPayload, err := io.ReadAll(r)
	if err != nil {
		return files
	}
	oldJoined := oldPayload
	if pages {
		oldJoined = kernelJoinSplit(t, oldPayload, old[name+".pagesmeta"], old[name+".pages"])
	}
	if statecanon.SameGraphMasked(oldJoined, joined, kernelProcessGlobalsMask) {
		return old
	}
	return files
}

// kernelRestoreSplit restores a state file and its pages files into a
// fresh kernel with an AsyncMFLoader, as runsc's restore does.
func kernelRestoreSplit(t *testing.T, f *kernelFixture, stateFile, key, pagesMeta, pages []byte) *kernelFixture {
	fd, err := memutil.CreateMemFD("kernel-golden-restore", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-golden-restore"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	k := &kernel.Kernel{Platform: f.plat}
	k.SetMemoryFile(mf)
	r := &kernelFixture{
		t:      f.t,
		k:      k,
		plat:   f.plat,
		w:      bufio.NewWriter(io.Discard),
		creds:  f.creds,
		names:  make(map[*vfs.FileDescription]string),
		pipes:  f.pipes,
		alt:    f.alt,
		waits:  make(map[kernel.ThreadID]string),
		bubble: f.bubble,
		clocks: f.clocks,
	}
	kernelCur = r
	sr, _, err := sentrystate.NewStatefileReader(io.NopCloser(bytes.NewReader(stateFile)), key)
	if err != nil {
		t.Fatalf("NewStatefileReader: %v", err)
	}
	loader := kernel.NewAsyncMFLoader(io.NopCloser(bytes.NewReader(pagesMeta)), stateio.NewIOReader(bytes.NewReader(pages), 1<<20, 16, 4), mf, nil, pgalloc.AsyncPagesFileLoadOpts{})
	ctx := kernelRestoreContext(f, k.SupervisorContext())
	if err := k.LoadFrom(ctx, sr, loader, nil, kernelLoNetworkArgs{}, f.clocks, &vfs.CompleteRestoreOptions{}, nil); err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	loader.KickoffPrivate(ctx, map[checkpoint.ResourceID]*pgalloc.MemoryFile{})
	if err := loader.Wait(); err != nil {
		t.Fatalf("AsyncMFLoader.Wait: %v", err)
	}
	if err := sr.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	k.IncCheckpointGenOnRestore()
	return r
}

// kernelCheckpointGenGolden drives the checkpoint generation of a kernel
// with no tasks: waiters registered for a generation, checkpoint attempts,
// a restore, and the signal to all waiters. It writes one line per event.
func kernelCheckpointGenGolden(t *testing.T, out io.Writer) {
	k := &kernel.Kernel{}
	kernelCheckpointWaitInit(k)
	cb := func(name string) func(kernel.CheckpointGeneration, error) {
		return func(g kernel.CheckpointGeneration, err error) {
			fmt.Fprintf(out, "gen cb %s count=%d restore=%v err=%v\n", name, g.Count, g.Restore, err)
		}
	}
	gen := func() {
		g := k.CheckpointGen()
		fmt.Fprintf(out, "gen count=%d restore=%v\n", g.Count, g.Restore)
	}
	gen()
	a := k.CheckpointWait.Register(cb("a"), 1)
	b := k.CheckpointWait.Register(cb("b"), 2)
	k.OnCheckpointAttempt(nil)
	gen()
	k.OnCheckpointAttempt(errors.New("attempt failed"))
	gen()
	k.CheckpointWait.Unregister(a)
	k.CheckpointWait.Unregister(b)
	c := k.CheckpointWait.Register(cb("c"), 1)
	k.CheckpointWait.Unregister(c)
	d := k.CheckpointWait.Register(cb("d"), 4)
	k.IncCheckpointGenOnRestore()
	gen()
	k.CheckpointWait.Unregister(d)
	d = k.CheckpointWait.Register(cb("d"), 3)
	k.CheckpointWait.Unregister(d)
	e := k.CheckpointWait.Register(cb("e"), 100)
	k.SignalAllCheckpointWaiters(errors.New("Loader destroyed"))
	k.SignalAllCheckpointWaiters(errors.New("again"))
	k.CheckpointWait.Unregister(e)
	k.SetSaveError(errors.New("first error"))
	k.SetSaveSuccess(false)
	saved, autosaved, err := k.SaveStatus()
	fmt.Fprintf(out, "status saved=%v autosaved=%v err=%v\n", saved, autosaved, err)
}

// kernelCheckpointWaitInit sets the kernel of k.CheckpointWait, as
// Kernel.Init does.
func kernelCheckpointWaitInit(k *kernel.Kernel) {
	kernelField(reflect.ValueOf(&k.CheckpointWait).Elem(), "k").Set(reflect.ValueOf(k))
}
