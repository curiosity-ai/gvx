package main

// Go side of the OCI spec decoding comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SpecsBench.cs under the same names.

import (
	"encoding/json"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// specsBenchConfig is a config.json as the sandbox harness writes it, plus
// the capabilities, rlimits, and resources that runtimes add.
const specsBenchConfig = `{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0,"additionalGids":[1,2]},
"args":["/cstatic","-v"],"env":["PATH=/bin","HOME=/root"],"cwd":"/","noNewPrivileges":true,
"capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"],"permitted":["CAP_CHOWN","CAP_KILL"]},
"rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}]},
"root":{"path":"rootfs","readonly":false},"hostname":"runsc",
"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev"]}],
"annotations":{"dev.gvisor.spec.mount.vol.type":"tmpfs"},
"linux":{"namespaces":[{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}],
"resources":{"memory":{"limit":536870912},"cpu":{"shares":1024,"quota":100000,"period":100000}},
"maskedPaths":["/proc/kcore"],"readonlyPaths":["/proc/sys"]}}`

// BenchmarkSpecs measures decoding a config.json into specs.Spec, as runsc,
// the gofer, and the Sentry do at start.
func BenchmarkSpecs(b *testing.B) {
	data := []byte(specsBenchConfig)
	b.Run("UnmarshalSpec", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var s specs.Spec
			if err := json.Unmarshal(data, &s); err != nil {
				b.Fatal(err)
			}
			sink += uint64(len(s.Process.Args))
		}
	})
}
