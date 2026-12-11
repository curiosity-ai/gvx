package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

func init() {
	registerGolden("prototextdecode", goldenProtoTextDecode)
}

// protoTDCases are prototext inputs, each with the message it decodes into.
// They cover the tokenizer, every value form, and the decoder's errors.
var protoTDCases = []struct {
	msg  string
	text string
}{
	{"cloud_gvisor_sandboxexec.SandboxOptions", ``},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "/tmp/out" stderr_file: '/tmp/err'`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "# comment\nstdout_file: \"a\" \"b\" 'c' # trailing\n"},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts { target: "/a" host_mount { host_path: "/h" } } mounts < target: "/b" sandbox_tmpfs_mount {} >`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts: [{ target: "/a" }, { target: "/b" }]`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts []`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `env_vars { name: "A" value: "x" } env_vars { name: "B" policy: ENV_VAR_POLICY_FORWARD } env_vars { name: "C" policy: 2 }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `env_vars { name: "A" value: "x" policy: ENV_VAR_POLICY_UNSET }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `env_vars { name: "A" policy: 77 }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `env_vars { name: "A" policy: NOPE }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { enable_external_networking: true domain_allowlist: ["a.com", "b.com"] domain_denylist: "c.com" port_mappings { sandbox_port: 80 host_port: 0x1f90 port_mapping_type: 1 } }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { enable_external_networking: t }; start_timeout_ms: -  12, debug_options { enable_debug_logs: "1" };`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { enable_external_networking: 1 } start_timeout_ms: 017`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { enable_external_networking: 2 }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { enable_external_networking: True }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 9223372036854775808`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: -9223372036854775808`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 1.5`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { port_mappings { sandbox_port: -1 } }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { port_mappings { sandbox_port: 4294967296 } }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "a" stdout_file: "b"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file "a"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `debug_options: { debug_log_file: "x" }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `unknown_field: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `3: "x"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `99: "x"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `0: "x"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `-3: "x"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `[foo.bar]: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `[type.googleapis.com/foo.Bar]: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `[foo..bar]: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `[foo%zz]: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `[foo`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts { target: "/a" }}`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts { target: "/a" >`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts { target: "/a"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts [{ target: "/a" } { target: "/b" }]`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts [{ target: "/a" }; { target: "/b" }]`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { domain_allowlist: ["a" "b"] }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { domain_allowlist: ["a",] }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `networking_options { domain_allowlist: [] }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\a\b\f\n\r\t\v\\\'\"\?\101\x41\u00e9\U0001F600\ud83d\ude00"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\400"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\xZZ"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\ud83d"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\ud83dxxxxxx"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\q"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "\xff"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "stdout_file: \"\xff\""},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "stdout_file: \"a\nb\""},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "abc`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: abc`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: 12`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file:`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: @`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "stdout_file: \"\u00e9\" \u00e9: 1"},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `stdout_file: "x",, stderr_file: "y"`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `mounts { target: "/a" host_mount { } sandbox_tmpfs_mount { } }`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 1abc`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 0x`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 08`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `start_timeout_ms: 1e3`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "\n\n  mounts {\n    target: \"/a\"\n    bogus: 1\n  }\n"},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased { key: 1 value: 2 } subreleased [{ key: 3 value: 4 }, { value: 5 }, {}]`},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased { key: 1 key: 2 }`},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased { key 1 }`},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased { other: 1 }`},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased { [x]: 1 }`},
	{"gvisor.pgalloc.MemoryFileMetadataProto", `subreleased: 1`},
	{"gvisor.MetricMetadata", `name: "m" type: TYPE_UINT64 cumulative: true sync: false units: UNITS_NANOSECONDS fields { field_name: "f" allowed_values: ["a", "b"] } distribution_bucket_lower_bounds: [1, -2, 0x10] distribution_bucket_lower_bounds: 7`},
	{"gvisor.MetricValue", `name: "x" uint64_value: 18446744073709551615`},
	{"gvisor.MetricValue", `name: "x" uint64_value: 18446744073709551616`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", `abcdefghijklmnopqrstuvwxyzabcdefghijklmn-op: 1`},
	{"cloud_gvisor_sandboxexec.SandboxOptions", "stdout_file: \"x\" \u00e9\u00e9: 1"},
}

// goldenProtoTextDecode writes prototext.Unmarshal results for protoTDCases.
//
// decode.txt: <message> <hex text> ok <hex of deterministic marshal>
//
//	or <message> <hex text> err <hex of error text>
//
// Error text uses regular spaces after "proto:"; Go picks non-breaking
// spaces in some binaries.
func goldenProtoTextDecode(dir string) error {
	return createTextErr(filepath.Join(dir, "decode.txt"), func(w *bufio.Writer) error {
		for _, c := range protoTDCases {
			mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(c.msg))
			if err != nil {
				return fmt.Errorf("%s: %w", c.msg, err)
			}
			m := mt.New().Interface()
			in := hex.EncodeToString([]byte(c.text))
			if err := prototext.Unmarshal([]byte(c.text), m); err != nil {
				msg := strings.ReplaceAll(err.Error(), "\u00a0", " ")
				fmt.Fprintf(w, "%s %s err %s\n", c.msg, in, hex.EncodeToString([]byte(msg)))
				continue
			}
			b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "%s %s ok %s\n", c.msg, in, hex.EncodeToString(b))
		}
		return nil
	})
}

// createTextErr is createText for writers that can fail.
func createTextErr(p string, fn func(w *bufio.Writer) error) error {
	var ferr error
	if err := createText(p, func(w *bufio.Writer) { ferr = fn(w) }); err != nil {
		return err
	}
	return ferr
}
