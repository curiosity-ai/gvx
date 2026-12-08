package main

// Golden data for the host side of runsc: runsc/profile, runsc/gvisorbinaries,
// and runsc/hostsettings (through a package copy, see oracle/hostsettingsshadow).
// Each case is one JSON object per line. Temporary paths print as $T.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/donation"
	"z.gfire.dev/gvx/runsc/flag"
	"z.gfire.dev/gvx/runsc/gvisorbinaries"
	"z.gfire.dev/gvx/runsc/profile"
	"z.gfire.dev/gvx/runsc/specutils"
)

func init() {
	registerGolden("runschost", func(dir string) error {
		oldTarget := log.Log()
		log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
		defer log.SetTarget(oldTarget.Emitter)
		if err := runschostGvisorbinaries(filepath.Join(dir, "gvisorbinaries.txt")); err != nil {
			return err
		}
		if err := runschostProfile(filepath.Join(dir, "profile.txt")); err != nil {
			return err
		}
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/cmd/sandboxsetup",
			pkg:     "sandboxsetup",
			emitDir: "sandboxsetupshadow",
		}, filepath.Join(dir, "sandboxsetup.txt")); err != nil {
			return err
		}
		return runOSShadow(osShadow{
			src:     "runsc/hostsettings",
			pkg:     "hostsettings",
			files:   []string{"hostsettings.go"},
			emitDir: "hostsettingsshadow",
			rewrite: map[string][][2]string{"hostsettings.go": {
				{"os.ReadFile(s.path)", "os.ReadFile(hostsettingsRoot + s.path)"},
				{"os.WriteFile(s.path,", "os.WriteFile(hostsettingsRoot+s.path,"},
			}},
		}, filepath.Join(dir, "hostsettings.txt"))
	})
}

// runschostRel replaces the temporary directory in s with $T.
func runschostRel(s, tmp string) string { return strings.ReplaceAll(s, tmp, "$T") }

func runschostErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func runschostGvisorbinaries(out string) error {
	tmp, err := os.MkdirTemp("", "gvx-gvbin-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tmp, _ = filepath.EvalSymlinks(tmp)
	oldEnv, hadEnv := os.LookupEnv("GVISOR_ENFORCE_RELEASE")
	oldDir, hadDir := os.LookupEnv("GVISOR_SIDECAR_BINARIES_DIR")
	defer func() {
		if hadEnv {
			os.Setenv("GVISOR_ENFORCE_RELEASE", oldEnv)
		} else {
			os.Unsetenv("GVISOR_ENFORCE_RELEASE")
		}
		if hadDir {
			os.Setenv("GVISOR_SIDECAR_BINARIES_DIR", oldDir)
		} else {
			os.Unsetenv("GVISOR_SIDECAR_BINARIES_DIR")
		}
		gvisorbinaries.ReleaseEnforcementPolicy = config.SidecarReleaseNever
	}()
	if err := writeFixture(tmp, [][]string{
		{"d", "a/gvisor-bin"},
		{"f", "a/runsc", ""},
		{"d", "b/real"},
		{"f", "b/real/runsc", ""},
		{"d", "b/real/gvisor-bin"},
		{"d", "c"},
		{"f", "c/runsc", ""},
		{"f", "bin/gvisor_sentry", "x"},
		{"f", "bin/runsc-netgofer", "x"},
		{"d", "bin/checkpointgofer"},
	}); err != nil {
		return err
	}
	if err := os.Symlink("real/runsc", filepath.Join(tmp, "b/runsc")); err != nil {
		return err
	}
	if err := os.Symlink("loop", filepath.Join(tmp, "loop")); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(tmp, "bin/gvisor_sentry"), 0o755); err != nil {
		return err
	}
	return createText(out, func(w *bufio.Writer) {
		line := func(v miscLine) { writeJSONLine(w, v) }
		// Path resolves the directory once; set it before the first call.
		os.Setenv("GVISOR_SIDECAR_BINARIES_DIR", filepath.Join(tmp, "bin"))
		for _, b := range append(append([]*gvisorbinaries.Binary(nil), gvisorbinaries.All...), &gvisorbinaries.GvisorSentryPluginStack) {
			p, err := b.Path()
			line(miscLine{Op: "Path", Args: []string{b.Name}, Out: runschostRel(p, tmp), Err: runschostRel(runschostErr(err), tmp)})
			if p == "" {
				_, err = b.ForkExec(gvisorbinaries.Options{})
				line(miscLine{Op: "ForkExec.missing", Args: []string{b.Name}, Err: runschostRel(runschostErr(err), tmp)})
			}
		}
		os.Setenv("GVISOR_SIDECAR_BINARIES_DIR", "/env/dir")
		d, err := gvisorbinaries.DirForExecutable(filepath.Join(tmp, "a/runsc"))
		line(miscLine{Op: "DirForExecutable", Args: []string{"env", "a/runsc"}, Out: runschostRel(d, tmp), Err: runschostErr(err)})
		os.Unsetenv("GVISOR_SIDECAR_BINARIES_DIR")
		for _, exe := range []string{"a/runsc", "b/runsc", "c/runsc", "missing/runsc", "loop", "c/runsc/x"} {
			d, err := gvisorbinaries.DirForExecutable(filepath.Join(tmp, exe))
			line(miscLine{Op: "DirForExecutable", Args: []string{"", exe}, Out: runschostRel(d, tmp), Err: runschostRel(runschostErr(err), tmp)})
		}
		envs := []string{"", "SKIP", "SKIP:", "SKIP:v1", "TESTONLY_SKIP", "TESTONLY_SKIP:v2", "SKIPX", "VERSION_MISSING", "other", "TESTONLY_SKIP:VERSION_MISSING", "SKIP:VERSION_MISSING"}
		policies := []config.SidecarReleasePolicy{config.SidecarReleaseNever, config.SidecarReleaseAlways, config.SidecarReleaseIfReleaseBuild}
		for _, env := range envs {
			os.Setenv("GVISOR_ENFORCE_RELEASE", env)
			for _, pol := range policies {
				gvisorbinaries.ReleaseEnforcementPolicy = pol
				for _, in := range [][]string{nil, {"A=1", "GVISOR_ENFORCE_RELEASE=old", "B=2"}} {
					got := gvisorbinaries.WithEnforceRelease(in)
					line(miscLine{Op: "WithEnforceRelease", Args: append([]string{env, string(pol)}, in...), Out: jsonOf(got)})
				}
			}
			for _, b := range []*gvisorbinaries.Binary{nil, &gvisorbinaries.Netgofer} {
				name := ""
				if b != nil {
					name = b.Name
				}
				res := func() (r string) {
					defer func() {
						if p := recover(); p != nil {
							r = fmt.Sprint(p)
						}
					}()
					gvisorbinaries.VerifyMatchingRelease(b)
					return "ok"
				}()
				line(miscLine{Op: "VerifyMatchingRelease", Args: []string{env, name}, Out: res})
			}
		}
		o := gvisorbinaries.Options{Argv: []string{"a", "b c"}}
		line(miscLine{Op: "Options.String", Out: o.String()})
	})
}

func runschostProfile(out string) error {
	tmp, err := os.MkdirTemp("", "gvx-profile-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	return createText(out, func(w *bufio.Writer) {
		line := func(v miscLine) { writeJSONLine(w, v) }
		for _, args := range [][]string{
			nil,
			{"--profile-block-fd=3", "--profile-cpu-fd=0", "--trace-fd=9"},
			{"--profile-heap-fd=5", "--profile-mutex-fd=-2"},
			{"--profile-cpu-fd=x"},
		} {
			var fds profile.FDArgs
			fs := flag.NewFlagSet("p", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fds.SetFromFlags(fs)
			perr := fs.Parse(args)
			o := profile.MakeOpts(&fds, 7*time.Second)
			var kinds []string
			for k, v := range o.FDs {
				kinds = append(kinds, fmt.Sprintf("%d:%d", k, v))
			}
			sort.Strings(kinds)
			line(miscLine{Op: "MakeOpts", Args: args, Out: fmt.Sprintf("%d %d %d %d %d %v %v %v", fds.BlockFD, fds.CPUFD, fds.HeapFD, fds.MutexFD, fds.TraceFD, kinds, o.GCInterval, o.Enabled()), Err: runschostErr(perr)})
		}
		var usage []string
		var fds profile.FDArgs
		fs := flag.NewFlagSet("p", flag.ContinueOnError)
		fds.SetFromFlags(fs)
		fs.VisitAll(func(f *flag.Flag) { usage = append(usage, f.Name+"="+f.DefValue+" "+f.Usage) })
		line(miscLine{Op: "SetFromFlags", Out: strings.Join(usage, "\n")})

		for i, c := range []struct {
			block, cpu, heap, mutex, trace string
		}{
			{},
			{"/b/", "/c/cpu", "", "/m/%CID%/", "/t/"},
			{"", "/x/cpu.%CID%", "/h/", "", "/t/trace"},
		} {
			for _, gofer := range []bool{false, true} {
				conf := &config.Config{ProfileBlock: pfx(tmp, c.block), ProfileCPU: pfx(tmp, c.cpu), ProfileHeap: pfx(tmp, c.heap), ProfileMutex: pfx(tmp, c.mutex), TraceFile: pfx(tmp, c.trace)}
				var a donation.Agency
				lf := &specutils.LogFileOpts{CID: fmt.Sprintf("cid%d", i)}
				err := profile.DonateProfileFDs(conf, &a, gofer, lf)
				cmd := exec.Command("x")
				a.Transfer(cmd, 3)
				var names []string
				for _, f := range cmd.ExtraFiles {
					names = append(names, runschostRel(f.Name(), tmp))
				}
				a.Close()
				line(miscLine{Op: "DonateProfileFDs", Args: []string{c.block, c.cpu, c.heap, c.mutex, c.trace, fmt.Sprint(gofer), lf.CID}, Out: jsonOf(cmd.Args[1:]) + " " + jsonOf(names), Err: runschostRel(runschostErr(err), tmp)})
			}
		}
		// A directory that cannot be created fails the donation.
		if err := os.WriteFile(filepath.Join(tmp, "file"), nil, 0o644); err != nil {
			panic(err)
		}
		var a donation.Agency
		err := profile.DonateProfileFDs(&config.Config{ProfileCPU: filepath.Join(tmp, "file/sub/")}, &a, false, &specutils.LogFileOpts{})
		a.Close()
		line(miscLine{Op: "DonateProfileFDs.error", Err: runschostRel(runschostErr(err), tmp)})
	})
}

func pfx(tmp, p string) string {
	if p == "" {
		return ""
	}
	return tmp + p
}
