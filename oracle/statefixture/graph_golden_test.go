package statefixture

// TestGoldenGraph writes the golden data of pkg/state's graph engine (the
// default Save) to $GVX_GOLDEN_STATEGRAPH. It runs in this package's test
// binary, where only the fixture types are registered, because a graph
// stream starts with a fingerprint of every registered type of the binary.
// The C# test assembly registers the C# twins of the same types.
//
// graph_graphs.txt, tab separated:
//
//	<name> <hex stream> <dump of the saved graph> <dump after Go's Load> <hex afterLoad log> <deterministic>
//
// deterministic is 1 when fresh copies of the graph save to the same bytes.
// Go may order some objects by heap address; then it is 0.
//
// graph_errors.txt: <name> <hex stream> <innermost Load error>.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/state/pretty"
	"z.gfire.dev/gvx/pkg/state/wire"
)

func graphSave(root *Root) []byte {
	if !state.GraphEngineEnabled() {
		panic("graph engine disabled")
	}
	var b bytes.Buffer
	if _, err := state.Save(context.Background(), &b, root); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func graphSaveMin(root *Root, n int) []byte {
	best := graphSave(root)
	for i := 1; i < n; i++ {
		if s := graphSave(root); bytes.Compare(s, best) < 0 {
			best = s
		}
	}
	return best
}

// graphPayload splits a stream into its header and payload.
func graphPayload(stream []byte) []byte {
	r := bytes.NewReader(stream)
	hdr, err := state.ReadHeaderMode(&wire.Reader{Reader: r})
	if err != nil || !hdr.Graph {
		panic("not a graph stream")
	}
	return stream[len(stream)-r.Len():]
}

// graphFrame frames a payload with a graph header.
func graphFrame(payload []byte) []byte {
	var b bytes.Buffer
	wire.SaveUint(&wire.Writer{Writer: &b}, uint64(len(payload))|1<<63|1<<62)
	b.Write(payload)
	return b.Bytes()
}

func rootError(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
}

func writeText(path string, fn func(w *bufio.Writer)) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func TestGoldenGraph(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_STATEGRAPH")
	if dir == "" {
		t.Skip("GVX_GOLDEN_STATEGRAPH is not set")
	}
	streams := map[string][]byte{}
	var names []string
	writeText(filepath.Join(dir, "graph_graphs.txt"), func(w *bufio.Writer) {
		again := Graphs()
		third := Graphs()
		for i, g := range Graphs() {
			stream := graphSaveMin(g.Root, g.Samples)
			det := 0
			if bytes.Equal(stream, graphSaveMin(again[i].Root, g.Samples)) && bytes.Equal(stream, graphSaveMin(third[i].Root, g.Samples)) {
				det = 1
			}
			streams[g.Name] = stream
			names = append(names, g.Name)
			var log []string
			loaded := &Root{}
			ctx := context.WithValue(context.Background(), HookLog{}, &log)
			if _, err := state.Load(ctx, bytes.NewReader(stream), loaded); err != nil {
				t.Fatalf("%s: %v", g.Name, err)
			}
			fmt.Fprintf(w, "%s\t%x\t%s\t%s\t%x\t%d\n", g.Name, stream, Dump(g.Root), Dump(loaded), strings.Join(log, ","), det)
		}
	})
	sort.Strings(names)
	for _, name := range names {
		var out bytes.Buffer
		if err := pretty.PrintText(&out, bytes.NewReader(streams[name])); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "graph_pretty_"+name+".txt"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var regions bytes.Buffer
	regions.Write(streams["iface"])
	state.WriteHeader(&wire.Writer{Writer: &regions}, 5, false)
	regions.WriteString("<raw>")
	state.WriteHeader(&wire.Writer{Writer: &regions}, 0, false)
	regions.Write(streams["hooks"])
	if err := os.WriteFile(filepath.Join(dir, "graph_regions.bin"), regions.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"txt", "html"} {
		var out bytes.Buffer
		print := pretty.PrintText
		if mode == "html" {
			print = pretty.PrintHTML
		}
		if err := print(&out, bytes.NewReader(regions.Bytes())); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "graph_pretty_regions."+mode), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeText(filepath.Join(dir, "graph_errors.txt"), func(w *bufio.Writer) {
		for _, c := range graphErrorCases(streams) {
			_, err := state.Load(context.Background(), bytes.NewReader(c.stream), &Root{})
			if err == nil {
				t.Fatalf("%s: loaded without error", c.name)
			}
			fmt.Fprintf(w, "%s\t%x\t%s\n", c.name, c.stream, strings.ReplaceAll(rootError(err), "\n", `\n`))
		}
	})
	writeOffsetGoldens(dir)
}

type graphErrorCase struct {
	name   string
	stream []byte
}

func graphErrorCases(streams map[string][]byte) []graphErrorCase {
	cyc := &Root{}
	w1 := &Waiter{Name: "w1"}
	w2 := &Waiter{Name: "w2", Other: w1}
	w1.Other = w2
	cyc.W1 = w1
	leaf := graphPayload(streams["leaf"])
	edit := func(fn func(p []byte) []byte) []byte {
		return graphFrame(fn(append([]byte(nil), leaf...)))
	}
	rename := func(from, to string) []byte {
		return edit(func(p []byte) []byte {
			if !bytes.Contains(p, []byte(from)) {
				panic("missing " + from)
			}
			return bytes.Replace(p, []byte(from), []byte(to), 1)
		})
	}
	return []graphErrorCase{
		{"cycle", graphSave(cyc)},
		{"bad-magic", edit(func(p []byte) []byte { p[0] ^= 1; return p })},
		{"fingerprint", edit(func(p []byte) []byte { p[4] ^= 0x10; return p })},
		{"truncated", edit(func(p []byte) []byte { return p[:len(p)-1] })},
		{"trailing", edit(func(p []byte) []byte { return append(p, 0) })},
		{"root-type", rename("statefixture.Root", "statefixture.Rooo")},
		{"unknown-type", rename("statefixture.Leaf", "statefixture.Lea!")},
	}
}
