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
		if strings.HasPrefix(p, "pkg/") || strings.HasPrefix(p, "sandboxexec/") {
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
	return os.WriteFile(out, b, 0o644)
}

// protoCSharpNamespace maps a .proto path to its C# namespace: the directory
// in CLAUDE.md namespace form plus ".Proto", so pkg/sentry/vfs/events.proto
// becomes Gvx.Sentry.Vfs.Proto. Well-known types keep their own namespace.
func protoCSharpNamespace(path string) string {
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
