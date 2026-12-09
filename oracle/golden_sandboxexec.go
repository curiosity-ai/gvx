package main

// Golden data for sandboxexec/sandbox. sandbox.txt holds:
//
//	euid N                   the oracle's effective uid; specs and runsc
//	                         arguments depend on it
//	spec NAME                then " JSON" lines of DebugSpec, or "err TEXT"
//	flow NAME                a scenario against a fake runsc script
//	  argv [A] [B]...        one invocation of the fake runsc
//	  res TEXT               a result the driver saw
//	  file NAME              then " LINE" lines of a file
//	storage ...              FilesystemStorage results
//
// The fake runsc (sandboxexecFakeRunsc) is written to fakerunsc.sh, which the
// C# test runs too. Paths under the scratch directory become $RT, random ids
// become ID, and times become TIME.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/sandboxexec/sandbox"
)

func init() { registerGolden("sandboxexec", goldenSandboxexec) }

const sandboxexecFakeRunsc = `#!/bin/sh
# A fake runsc for the sandboxexec goldens: it logs its arguments and acts
# out run, restore, exec, tar, kill, and delete.
{
  printf 'argv'
  for a in "$@"; do printf ' [%s]' "$a"; done
  printf '\n'
} >> "$FAKE_RUNSC_LOG"
sub=""
while [ $# -gt 0 ]; do
  case "$1" in
    run|restore|exec|kill|delete|tar) sub="$1"; shift; break ;;
    --root) shift 2 ;;
    *) shift ;;
  esac
done
case "$sub" in
  run|restore)
    if [ -n "$FAKE_RUN_FAIL" ]; then echo "fake: $FAKE_RUN_FAIL" >&2; exit 3; fi
    exit 0 ;;
  exec)
    while [ $# -gt 0 ]; do
      case "$1" in
        --internal-pid-file) echo $$ > "$2"; shift 2 ;;
        --user|--exec-path) shift 2 ;;
        --new-pidns) shift ;;
        *) break ;;
      esac
    done
    shift
    case "$1" in
      echo) shift; echo "$@" ;;
      err) shift; echo "$@" >&2 ;;
      exit) exit "$2" ;;
      cat) cat ;;
      kill) kill -9 $$ ;;
    esac
    exit 0 ;;
  tar)
    shift 2
    printf 'TARDATA' > "$1"
    exit 0 ;;
  delete)
    if [ -n "$FAKE_DELETE_FAIL" ]; then exit 1; fi
    exit 0 ;;
esac
exit 0
`

var (
	sbxHexID = regexp.MustCompile(`[0-9a-f]{32}`)
	sbxTar   = regexp.MustCompile(`rootfs-[0-9]+\.tar`)
	sbxTime  = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z`)
)

func goldenSandboxexec(dir string) error {
	// The specs and runsc arguments follow the effective uid; the committed
	// data comes from root.
	if os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "sandboxexec: skipped, keeping the committed data: not root\n")
		return copyDir(filepath.Join("..", "tests", "golden", "sandboxexec"), dir)
	}
	if err := os.WriteFile(filepath.Join(dir, "fakerunsc.sh"), []byte(sandboxexecFakeRunsc), 0o644); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "sandbox.txt"), sandboxexecEmit)
}

func sandboxexecEmit(w *bufio.Writer) {
	rt, err := os.MkdirTemp("", "sbxexec_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(rt)
	norm := func(s string) string {
		s = strings.ReplaceAll(s, rt, "$RT")
		s = sbxHexID.ReplaceAllString(s, "ID")
		s = sbxTar.ReplaceAllString(s, "rootfs-N.tar")
		return sbxTime.ReplaceAllString(s, "TIME")
	}
	fmt.Fprintf(w, "euid %d\n", os.Geteuid())

	// DebugSpec cases.
	cwd := sandbox.WithWorkingDir
	mode := uint32(0o750)
	specCases := []struct {
		name string
		opts []sandbox.Option
	}{
		{"defaults", []sandbox.Option{sandbox.WithoutHostBinaryMounts()}},
		{"full", []sandbox.Option{
			sandbox.WithoutHostBinaryMounts(), sandbox.WithNetwork(sandbox.NetworkModeSandbox), sandbox.WithHostname("h"),
			sandbox.WithEnv("A=1", "B=2=3"), cwd("work/../dir//x"), sandbox.WithRootfs("/srv//root/", true),
			sandbox.WithUser(5, 6), sandbox.WithCapabilities(&specs.LinuxCapabilities{Bounding: []string{"CAP_KILL"}}),
			sandbox.WithMount(
				sandbox.Mount{Source: "/a//b/", Destination: "/x/../y", Type: sandbox.MountTypeBind, ReadOnly: true, Recursive: true, Private: true, NoSuid: true, NoDev: true},
				sandbox.Mount{Destination: "/t", Type: sandbox.MountTypeTmpfs, Mode: &mode},
				sandbox.Mount{Destination: "/p", Type: sandbox.MountTypeProc},
				sandbox.Mount{Destination: "/s", Type: sandbox.MountTypeSysfs},
				sandbox.Mount{Destination: "/d", Type: sandbox.MountTypeDevtmpfs},
				sandbox.Mount{Destination: "/d/pts", Type: sandbox.MountTypeDevpts},
				sandbox.Mount{Destination: "/c", Type: sandbox.MountTypeCgroup},
			),
		}},
		{"skips", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithoutLinuxSystemMounts(), sandbox.WithoutBaseEnv(), sandbox.WithEnv("X=y")}},
		{"skip-env-empty", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithoutBaseEnv()}},
		{"namespaces", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithNamespaces(specs.LinuxNamespace{Type: specs.UserNamespace}, specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: "/n"})}},
		{"no-namespaces", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithNamespaces()}},
		{"idmaps", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithIDMappings([]specs.LinuxIDMapping{{ContainerID: 0, HostID: 1000, Size: 1}}, nil)}},
		{"bad-network", []sandbox.Option{sandbox.WithNetwork("bridge")}},
		{"bad-env", []sandbox.Option{sandbox.WithEnv("A=1", "B")}},
		{"empty-cwd", []sandbox.Option{cwd("")}},
		{"empty-rootfs", []sandbox.Option{sandbox.WithRootfs("", false)}},
		{"bad-mount", []sandbox.Option{sandbox.WithoutHostBinaryMounts(), sandbox.WithMount(sandbox.Mount{Destination: "/z", Type: sandbox.MountType(42)})}},
	}
	for _, c := range specCases {
		fmt.Fprintf(w, "spec %s\n", c.name)
		spec, err := sandbox.DebugSpec(c.opts...)
		if err != nil {
			fmt.Fprintf(w, "err %v\n", err)
			continue
		}
		b, err := json.MarshalIndent(spec, "", "  ")
		if err != nil {
			panic(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			fmt.Fprintf(w, " %s\n", l)
		}
	}

	// Flows against the fake runsc.
	fake := filepath.Join(rt, "fakerunsc.sh")
	if err := os.WriteFile(fake, []byte(sandboxexecFakeRunsc), 0o755); err != nil {
		panic(err)
	}
	logPath := filepath.Join(rt, "runsc.log")
	tmpDir := filepath.Join(rt, "tmp")
	os.Mkdir(tmpDir, 0o755)
	os.Setenv("TMPDIR", tmpDir)
	defer os.Unsetenv("TMPDIR")
	os.Setenv("FAKE_RUNSC_LOG", logPath)
	defer os.Unsetenv("FAKE_RUNSC_LOG")
	os.Setenv(sandbox.RunscPathEnvVar, fake)
	defer os.Unsetenv(sandbox.RunscPathEnvVar)
	ctx := context.Background()
	flush := func() {
		b, _ := os.ReadFile(logPath)
		os.Remove(logPath)
		for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			if l != "" {
				fmt.Fprintf(w, "%s\n", norm(l))
			}
		}
	}
	res := func(format string, args ...any) {
		fmt.Fprintf(w, "res %s\n", norm(fmt.Sprintf(format, args...)))
	}
	file := func(name, p string) {
		b, err := os.ReadFile(p)
		if err != nil {
			res("file %s: %v", name, err)
			return
		}
		fmt.Fprintf(w, "file %s\n", name)
		for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			fmt.Fprintf(w, " %s\n", norm(l))
		}
	}
	exists := func(p string) string {
		if _, err := os.Lstat(p); err != nil {
			return "missing"
		}
		return "present"
	}
	execRes := func(r *sandbox.ExecResult, err error) {
		if err != nil {
			res("exec err %v", err)
			return
		}
		res("exec %d %q %q", r.ExitCode, r.Stdout, r.Stderr)
	}

	fmt.Fprintf(w, "flow basic\n")
	sb, err := sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb1"), sandbox.WithoutHostBinaryMounts(), sandbox.WithEnv("K=v"))
	if err != nil {
		panic(err)
	}
	res("bundle %s", sb.Bundle())
	flush()
	file("config.json", filepath.Join(sb.Bundle(), "config.json"))
	res("rootfs %s state %s", exists(filepath.Join(sb.Bundle(), "rootfs")), exists(filepath.Join(rt, "state")))
	execRes(sb.Exec(ctx, []string{"echo", "hello", "world"}))
	execRes(sb.Exec(ctx, []string{"err", "oops"}))
	execRes(sb.Exec(ctx, []string{"exit", "7"}))
	execRes(sb.Exec(ctx, []string{"kill"}))
	execRes(sb.Exec(ctx, []string{"cat"}, sandbox.WithExecStdio(strings.NewReader("from stdin\n"), nil, nil)))
	var out strings.Builder
	execRes(sb.Exec(ctx, []string{"echo", "redirected"}, sandbox.WithExecStdio(nil, &out, nil)))
	res("redirected %q", out.String())
	execRes(sb.Exec(ctx, []string{"true"}, sandbox.WithExecUser(3, 4), sandbox.WithExecPath("/bin/true"), sandbox.WithExecNewPIDNamespace()))
	execRes(sb.Exec(ctx, []string{"echo", "relayed"}, sandbox.WithExecSignalRelay()))
	flush()
	err = sb.Close(ctx)
	res("close %v", err)
	flush()
	res("bundle %s state %s rt %s", exists(sb.Bundle()), exists(filepath.Join(rt, "state")), exists(rt))

	fmt.Fprintf(w, "flow statedir\n")
	stateDir := filepath.Join(rt, "st")
	sb, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb2"), sandbox.WithoutHostBinaryMounts(),
		sandbox.WithStateDir(stateDir), sandbox.WithNetwork(sandbox.NetworkModeHost), sandbox.WithDebug(filepath.Join(rt, "dbg.log")))
	if err != nil {
		panic(err)
	}
	flush()
	os.Setenv("FAKE_DELETE_FAIL", "1")
	err = sb.Close(ctx)
	os.Unsetenv("FAKE_DELETE_FAIL")
	res("close %v", err)
	flush()
	res("state %s", exists(stateDir))

	fmt.Fprintf(w, "flow run-fails\n")
	os.Setenv("FAKE_RUN_FAIL", "boom")
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb3"), sandbox.WithoutHostBinaryMounts())
	os.Unsetenv("FAKE_RUN_FAIL")
	res("new %v", err)
	flush()
	res("bundle %s state %s", exists(filepath.Join(rt, "sb3")), exists(filepath.Join(rt, "state")))

	fmt.Fprintf(w, "flow no-runsc\n")
	os.Unsetenv(sandbox.RunscPathEnvVar)
	oldPath := os.Getenv("PATH")
	os.Setenv("PATH", filepath.Join(rt, "nobin"))
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb4"), sandbox.WithoutHostBinaryMounts())
	os.Setenv("PATH", oldPath)
	os.Setenv(sandbox.RunscPathEnvVar, fake)
	res("new %v", err)
	flush()

	fmt.Fprintf(w, "flow bad-option\n")
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithEnv("NOEQUALS"))
	res("new %v", err)
	flush()

	fmt.Fprintf(w, "flow snapshot\n")
	store := filepath.Join(rt, "store")
	os.Mkdir(store, 0o755)
	fs, err := sandbox.NewFilesystemStorage(store)
	if err != nil {
		panic(err)
	}
	sb, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb5"), sandbox.WithoutHostBinaryMounts())
	if err != nil {
		panic(err)
	}
	flush()
	snap, err := sb.Snapshot(ctx, sandbox.RootfsTarSnapshot, fs)
	if err != nil {
		panic(err)
	}
	res("snapshot %s", snap.ID)
	flush()
	file("metadata.json", filepath.Join(store, string(snap.ID), "metadata.json"))
	file("rootfs.tar", filepath.Join(store, string(snap.ID), "rootfs.tar"))
	sb.Close(ctx)
	flush()
	sb, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb6"), sandbox.WithoutHostBinaryMounts(), sandbox.WithSnapshot(snap))
	if err != nil {
		panic(err)
	}
	flush()
	file("config.json", filepath.Join(sb.Bundle(), "config.json"))
	ents, _ := os.ReadDir(tmpDir)
	res("tmp entries %d", len(ents))
	sb.Close(ctx)
	flush()

	// Restore kinds that only change the runsc command line.
	for _, kind := range []sandbox.SnapshotType{sandbox.CheckpointRestore, sandbox.FilesystemSnapshot} {
		fmt.Fprintf(w, "flow restore-%s\n", kind)
		id := sandbox.SnapshotID("snap-" + string(kind))
		mw, err := fs.PutWriter(ctx, id, sandbox.MetadataAsset)
		if err != nil {
			panic(err)
		}
		io.WriteString(mw, `{"type":"`+string(kind)+`","created_at":"x"}`)
		mw.Close()
		sb, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb7"), sandbox.WithoutHostBinaryMounts(),
			sandbox.WithSnapshot(&sandbox.Snapshot{ID: id, Storage: fs}))
		if err != nil {
			panic(err)
		}
		flush()
		sb.Close(ctx)
		flush()
	}

	fmt.Fprintf(w, "flow restore-errors\n")
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb8"), sandbox.WithoutHostBinaryMounts(),
		sandbox.WithSnapshot(&sandbox.Snapshot{ID: "nosuch"}))
	res("new %v", err)
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb8"), sandbox.WithoutHostBinaryMounts(),
		sandbox.WithSnapshot(&sandbox.Snapshot{ID: "nosuch", Storage: fs}))
	res("new %v", err)
	bad := sandbox.SnapshotID("snap-bad")
	mw, _ := fs.PutWriter(ctx, bad, sandbox.MetadataAsset)
	io.WriteString(mw, `{"type":`)
	mw.Close()
	_, err = sandbox.New(ctx, sandbox.WithRuntimeDir(rt), sandbox.WithID("sb8"), sandbox.WithoutHostBinaryMounts(),
		sandbox.WithSnapshot(&sandbox.Snapshot{ID: bad, Storage: fs}))
	res("new %v", err)
	flush()

	fmt.Fprintf(w, "flow storage\n")
	_, err = sandbox.NewFilesystemStorage(filepath.Join(rt, "missing"))
	res("new-missing %v", err)
	os.WriteFile(filepath.Join(rt, "afile"), nil, 0o644)
	_, err = sandbox.NewFilesystemStorage(filepath.Join(rt, "afile"))
	res("new-file %v", err)
	for _, c := range [][2]string{{"..", "a"}, {"ok", "."}, {"/", "a"}, {"x/../y", "a/b"}} {
		pw, err := fs.PutWriter(ctx, sandbox.SnapshotID(c[0]), sandbox.Asset(c[1]))
		if err != nil {
			res("put %q %q %v", c[0], c[1], err)
			continue
		}
		pw.Close()
		res("put %q %q ok", c[0], c[1])
	}
	_, err = fs.GetReader(ctx, "y", "nosuch")
	res("get %v", err)
	ids, err := fs.List(ctx)
	var names []string
	for _, id := range ids {
		names = append(names, norm(string(id)))
	}
	sort.Strings(names)
	res("list %v %v", names, err)
	_, err = fs.Lookup(ctx, "nosuch")
	res("lookup-missing %v", err)
	s, err := fs.Lookup(ctx, "y")
	res("lookup %v %v", s.ID, err)
	os.WriteFile(filepath.Join(store, "plain"), nil, 0o644)
	_, err = fs.Lookup(ctx, "plain")
	res("lookup-file %v", err)
	_, err = fs.Lookup(ctx, "..")
	res("lookup-dots %v", err)
	res("delete %v", fs.Delete(ctx, "y"))
	res("delete-missing %v", fs.Delete(ctx, "y"))
	res("delete-dots %v", fs.Delete(ctx, "."))
	flush()
}
