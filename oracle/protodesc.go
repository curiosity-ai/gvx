package main

import (
	"os"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	_ "github.com/containerd/containerd/api/runtime/sandbox/v1"
	_ "github.com/containerd/containerd/api/runtime/task/v2"
	_ "github.com/containerd/containerd/api/runtime/task/v3"
	_ "z.gfire.dev/gvx/pkg/eventchannel/eventchannel_go_proto"
	_ "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/arch/registers_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/control/control_api_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/control/tpu_control_proto_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/kernel/memevent/memory_events_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/kernel/uncaught_signal_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/pgalloc/pgalloc_metadata_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/seccheck/points/points_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netstack/events_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/strace/strace_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/unimpl/unimplemented_syscall_go_proto"
	_ "z.gfire.dev/gvx/pkg/sentry/vfs/events_go_proto"
	_ "z.gfire.dev/gvx/pkg/shim/v1/taskserver/task_server_go_proto"
	_ "z.gfire.dev/gvx/sandboxexec/proto/sandbox_options_go_proto"
)

// genProtoDescriptors writes a FileDescriptorSet holding every .proto file
// the Go tree compiles in, plus their imports, in dependency order. protoc
// reads it with --descriptor_set_in to generate the C# messages, because the
// tree ships only generated .pb.go files.
func genProtoDescriptors(out string) error {
	var names []string
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		p := fd.Path()
		if strings.HasPrefix(p, "pkg/") || strings.HasPrefix(p, "sandboxexec/") || containerdProtoRoots[p] {
			names = append(names, p)
		}
		return true
	})
	sort.Strings(names)
	set := &descriptorpb.FileDescriptorSet{}
	seen := map[string]bool{}
	var add func(fd protoreflect.FileDescriptor)
	add = func(fd protoreflect.FileDescriptor) {
		if seen[fd.Path()] {
			return
		}
		seen[fd.Path()] = true
		imps := fd.Imports()
		for i := 0; i < imps.Len(); i++ {
			add(imps.Get(i).FileDescriptor)
		}
		fdp := protodesc.ToFileDescriptorProto(fd)
		if ns := protoCSharpNamespace(fd.Path()); ns != "" {
			if fdp.Options == nil {
				fdp.Options = &descriptorpb.FileOptions{}
			}
			fdp.Options.CsharpNamespace = proto.String(ns)
		}
		set.File = append(set.File, fdp)
	}
	for _, n := range names {
		fd, err := protoregistry.GlobalFiles.FindFileByPath(n)
		if err != nil {
			return err
		}
		add(fd)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(set)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	// out.containerd lists the containerd files that protoc must generate:
	// the roots and their containerd imports, but not Google's well-known
	// types, which Google.Protobuf ships.
	var extra []string
	for _, f := range set.File {
		if strings.HasPrefix(f.GetName(), containerdProtoPrefix) {
			extra = append(extra, f.GetName())
		}
	}
	sort.Strings(extra)
	return os.WriteFile(out+".containerd", []byte(strings.Join(extra, "\n")+"\n"), 0o644)
}

const containerdProtoPrefix = "github.com/containerd/containerd/api/"

// containerdProtoRoots are the containerd APIs that internal/gvxshim serves.
var containerdProtoRoots = map[string]bool{
	containerdProtoPrefix + "runtime/task/v2/shim.proto":       true,
	containerdProtoPrefix + "runtime/task/v3/shim.proto":       true,
	containerdProtoPrefix + "runtime/sandbox/v1/sandbox.proto": true,
}

// protoCSharpNamespace maps a .proto path to its C# namespace: the directory
// in CLAUDE.md namespace form plus ".Proto", so pkg/sentry/vfs/events.proto
// becomes Gvx.Sentry.Vfs.Proto. Well-known types keep their own namespace.
//
// Containerd's API files map below Gvx.Containerd the same way:
// github.com/containerd/containerd/api/runtime/task/v3/shim.proto becomes
// Gvx.Containerd.Runtime.Task.V3.Proto.
func protoCSharpNamespace(path string) string {
	if rel, ok := strings.CutPrefix(path, containerdProtoPrefix); ok {
		parts := strings.Split(rel, "/")
		ns := "Gvx.Containerd"
		for _, p := range parts[:len(parts)-1] {
			ns += "." + strings.ToUpper(p[:1]) + p[1:]
		}
		return ns + ".Proto"
	}
	dir, _, ok := strings.Cut(path, "/")
	if !ok || (dir != "pkg" && dir != "sandboxexec") {
		return ""
	}
	rel := strings.TrimPrefix(path, "pkg/")
	parts := strings.Split(rel, "/")
	parts = parts[:len(parts)-1]
	ns := "Gvx"
	for _, p := range parts {
		for _, w := range strings.Split(p, "_") {
			ns += "." + strings.ToUpper(w[:1]) + w[1:]
		}
	}
	if strings.HasSuffix(ns, ".Proto") {
		return ns
	}
	return ns + ".Proto"
}
