package main

import (
	"bufio"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/ebpf"
)

func init() { registerGolden("ebpf", goldenEbpf) }

// goldenEbpf writes, for every raw attachment type around the known range,
// the parsed cgroup type and its program type, and the program type of every
// cgroup type value.
func goldenEbpf(dir string) error {
	return createText(filepath.Join(dir, "ebpf.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "max %d\n", ebpf.MAX_CGROUP_BPF_ATTACH_TYPE)
		for b := 0; b < 64; b++ {
			at := ebpf.ParseAttachmentType(linux.BPFAttachType(b))
			if at == nil {
				fmt.Fprintf(w, "parse %d nil\n", b)
				continue
			}
			fmt.Fprintf(w, "parse %d %d %d\n", b, at.(ebpf.CgroupAttachType), at.MatchingProgType())
		}
		for c := 0; c < 32; c++ {
			fmt.Fprintf(w, "match %d %d\n", c, ebpf.CgroupAttachType(c).MatchingProgType())
		}
		u := ebpf.NewUnverifiedProgram(make([]linux.EBPFInstruction, 2))
		p, err := u.Validate(7, linux.BPF_PROG_TYPE_CGROUP_SKB)
		fmt.Fprintf(w, "validate %d %d %v\n", p.ID(), p.ProgType(), err)
	})
}
