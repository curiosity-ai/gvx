//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschost.go
// copies it next to .references/runsc/hostsettings/hostsettings.go into a
// temporary main package. The copy reads and writes the settings files
// under hostsettingsRoot, a fixture tree.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
)

var hostsettingsRoot string

type hsLine struct {
	Op    string   `json:"op"`
	Args  []string `json:"args,omitempty"`
	Setup []string `json:"setup,omitempty"`
	Out   string   `json:"out"`
	Err   string   `json:"err,omitempty"`
}

var hsPaths = []string{
	"/sys/kernel/mm/transparent_hugepage/shmem_enabled",
	"/sys/kernel/mm/transparent_hugepage/defrag",
	"/proc/sys/vm/max_map_count",
	"/proc/sys/user/max_user_namespaces",
	"/proc/sys/kernel/unprivileged_userns_clone",
	"/proc/sys/kernel/unprivileged_userns_apparmor_policy",
}

// hsScenarios give the content of each path in hsPaths; "-" leaves it out.
var hsScenarios = [][]string{
	{"always [advise] never", "[defer] madvise never", "4194304", "1000", "1", "0"},
	{"always [never]", "[madvise]", "65530", "1", "0", "0"},
	{"[within_size]\n", "always defer [defer+madvise] madvise never\n", "  70000\n", "300\n", "-", "-"},
	{"no brackets", "[weird]", "abc", "-", "-", "-"},
	{"[deny]", "[always]", "99999999", "10", "2", "x"},
	{"[force]", "[never]", "1", "0", "", "1"},
	{"[x] [y]", "a [b] c [d] e", "4194303", "256", "-", "0"},
}

func hsSetup(root string, sc []string) {
	for i, p := range hsPaths {
		if sc[i] == "-" {
			continue
		}
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(full, []byte(sc[i]), 0o644); err != nil {
			panic(err)
		}
	}
}

func hsState(root string) string {
	var parts []string
	for _, p := range hsPaths {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			parts = append(parts, "-")
			continue
		}
		parts = append(parts, string(b))
	}
	b, _ := json.Marshal(parts)
	return string(b)
}

func hsErr(err error, root string) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), root, "$T")
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(v hsLine) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	fresh := func(sc []string) string {
		root, err := os.MkdirTemp("", "gvx-hostsettings-")
		if err != nil {
			panic(err)
		}
		root, _ = filepath.EvalSymlinks(root)
		hsSetup(root, sc)
		hostsettingsRoot = root
		return root
	}
	for _, sc := range hsScenarios {
		for _, rootless := range []bool{false, true} {
			conf := &config.Config{Rootless: rootless}
			root := fresh(sc)
			deltas, errs := check(conf)
			var es []string
			for _, e := range errs {
				es = append(es, hsErr(e, root))
			}
			var ds []string
			for _, d := range deltas {
				ds = append(ds, fmt.Sprintf("%s|%s|%s|%v|%v|%s|%s", d.Name, d.FromValue, d.ToValue, d.Mandatory, d.Perf, d.Purpose, d.logPrefix()))
			}
			b, _ := json.Marshal(ds)
			line(hsLine{Op: "check", Args: []string{fmt.Sprint(rootless)}, Setup: sc, Out: string(b), Err: strings.Join(es, "\n")})
			for _, d := range deltas {
				err := d.Apply()
				line(hsLine{Op: "Apply", Args: []string{fmt.Sprint(rootless), d.Name}, Setup: sc, Out: hsState(root), Err: hsErr(err, root)})
			}
			os.RemoveAll(root)
		}
	}
	policies := []config.HostSettingsPolicy{config.HostSettingsCheck, config.HostSettingsCheckMandatory, config.HostSettingsIgnore, config.HostSettingsAdjust, config.HostSettingsEnforce, config.HostSettingsPolicy(99)}
	for _, sc := range hsScenarios {
		for _, rootless := range []bool{false, true} {
			for _, pol := range policies {
				root := fresh(sc)
				err := Handle(&config.Config{Rootless: rootless, HostSettings: pol})
				line(hsLine{Op: "Handle", Args: []string{fmt.Sprint(rootless), fmt.Sprint(int(pol))}, Setup: sc, Out: hsState(root), Err: hsErr(err, root)})
				os.RemoveAll(root)
			}
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
