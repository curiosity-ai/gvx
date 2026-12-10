package main

// Golden data for the eBPF ELF loader subset of the port
// (src/Gvx.Host/Xdp/Ebpf), which replaces github.com/cilium/ebpf in
// runsc/sandbox/xdp.go and tools/xdp/cmd. github.com/cilium/ebpf parses
// every object those packages embed; the file records each object's bytes,
// its maps and programs, and the instructions as cilium/ebpf encodes them
// for BPF_PROG_LOAD once each map load points at a map fd.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/cilium/ebpf"
)

func init() { registerGolden("ebpfelf", goldenEbpfElf) }

// ebpfElfObjects are the objects that the xdp build embeds.
var ebpfElfObjects = []string{
	"runsc/sandbox/bpf/af_xdp_ebpf.o",
	"runsc/sandbox/bpf/tunnel_veth_ebpf.o",
	"tools/xdp/cmd/bpf/drop_ebpf.o",
	"tools/xdp/cmd/bpf/pass_ebpf.o",
	"tools/xdp/cmd/bpf/redirect_host_ebpf.o",
	"tools/xdp/cmd/bpf/tcpdump_ebpf.o",
	"tools/xdp/cmd/bpf/tunnel_host_ebpf.o",
}

func goldenEbpfElf(dir string) error {
	f, err := os.Create(filepath.Join(dir, "objects.txt"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, obj := range ebpfElfObjects {
		b, err := os.ReadFile(filepath.Join("..", ".references", obj))
		if err != nil {
			f.Close()
			return err
		}
		if err := ebpfElfObject(w, obj, b); err != nil {
			f.Close()
			return fmt.Errorf("%s: %w", obj, err)
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func ebpfElfObject(w *bufio.Writer, name string, b []byte) error {
	fmt.Fprintf(w, "object %s\n", name)
	fmt.Fprintf(w, "elf %x\n", b)
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	var mapNames []string
	for n := range spec.Maps {
		mapNames = append(mapNames, n)
	}
	sort.Strings(mapNames)
	// Each map's stand-in fd is 100 plus its position in name order.
	fds := map[string]int{}
	for i, n := range mapNames {
		m := spec.Maps[n]
		fds[n] = 100 + i
		var extra []byte
		if m.Extra != nil {
			extra = make([]byte, m.Extra.Len())
			m.Extra.Read(extra)
		}
		fmt.Fprintf(w, "map %s name=%s type=%d key=%d value=%d max=%d flags=%d extra=%x\n", n, m.Name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries, m.Flags, extra)
	}
	var progNames []string
	for n := range spec.Programs {
		progNames = append(progNames, n)
	}
	sort.Strings(progNames)
	for _, n := range progNames {
		p := spec.Programs[n]
		fmt.Fprintf(w, "prog %s name=%s section=%s type=%d attach=%d flags=%d license=%q version=%d insns=%d\n",
			n, p.Name, p.SectionName, p.Type, p.AttachType, p.Flags, p.License, p.KernelVersion, len(p.Instructions))
		insns := p.Copy().Instructions
		slot := 0
		for i := range insns {
			at := slot
			slot += int(insns[i].Size() / 8)
			ref := insns[i].Reference()
			if ref == "" || !insns[i].IsLoadFromMap() {
				continue
			}
			fd, ok := fds[ref]
			if !ok {
				return fmt.Errorf("program %s: reference to unknown map %s", n, ref)
			}
			if err := insns[i].RewriteMapPtr(fd); err != nil {
				return err
			}
			fmt.Fprintf(w, "ref %d %s\n", at, ref)
		}
		var buf bytes.Buffer
		if err := insns.Marshal(&buf, binary.LittleEndian); err != nil {
			return err
		}
		fmt.Fprintf(w, "code %x\n", buf.Bytes())
	}
	return nil
}
