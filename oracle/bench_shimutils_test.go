package main

// Go side of the pkg/shim/v1/utils comparison. The C# twins live in
// bench/Gvx.Benchmarks/ShimUtilsBench.cs under the same names.

import (
	"fmt"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/shim/v1/utils"
)

// shimUtilsSpec is an application container with four volume annotations
// and six mounts, none of them a kubelet volume, so the call changes
// nothing and can repeat.
func shimUtilsSpec() *specs.Spec {
	s := &specs.Spec{Annotations: map[string]string{
		"io.kubernetes.cri.container-type":         "container",
		"io.kubernetes.cri.sandbox-log-directory": "/var/log/pods/ns_name_0123-4567",
	}}
	for i := 0; i < 4; i++ {
		s.Annotations[fmt.Sprintf("dev.gvisor.spec.mount.vol%d.type", i)] = "tmpfs"
		s.Annotations[fmt.Sprintf("dev.gvisor.spec.mount.vol%d.share", i)] = "pod"
	}
	for i := 0; i < 6; i++ {
		s.Mounts = append(s.Mounts, specs.Mount{Destination: fmt.Sprintf("/data/%d", i), Source: fmt.Sprintf("/srv/data/vol%d", i), Type: "bind"})
	}
	return s
}

// BenchmarkShimUtils measures the volume annotation pass of a container
// create and the pod UID lookup.
func BenchmarkShimUtils(b *testing.B) {
	b.Run("UpdateVolumes", func(b *testing.B) {
		s := shimUtilsSpec()
		for b.Loop() {
			if ok, err := utils.UpdateVolumeAnnotations(s); ok || err != nil {
				b.Fatal(ok, err)
			}
		}
	})
	b.Run("PodUID", func(b *testing.B) {
		s := shimUtilsSpec()
		for b.Loop() {
			if uid, err := utils.PodUID(s, ""); uid != "0123-4567" || err != nil {
				b.Fatal(uid, err)
			}
		}
	})
}
