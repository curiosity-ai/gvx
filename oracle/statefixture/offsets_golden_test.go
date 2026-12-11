package statefixture

// offsets.txt and graph_offsets.txt: the slices of OffsetGraphs saved with
// the legacy (wire) engine and the graph engine. TestGoldenGraph writes
// them, since the graph streams need this binary's fingerprint. Tab
// separated:
//
//	<name> <hex stream, or empty> <dump before save> <dump after Go's Load, or the innermost Save error>
//
// Save errors print heap addresses; they are replaced by ADDR.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"

	"z.gfire.dev/gvx/pkg/state"
)

var offsetAddrRE = regexp.MustCompile(`@[0-9a-f]+`)

func writeOffsetGoldens(dir string) {
	for _, engine := range []struct {
		file  string
		graph bool
	}{{"offsets.txt", false}, {"graph_offsets.txt", true}} {
		prev := state.GraphEngineEnabled()
		state.EnableGraphEngine(engine.graph)
		writeText(filepath.Join(dir, engine.file), func(w *bufio.Writer) {
			for _, g := range OffsetGraphs() {
				saved := DumpOffsets(g.Root)
				var b bytes.Buffer
				if _, err := state.Save(context.Background(), &b, g.Root); err != nil {
					fmt.Fprintf(w, "%s\t\t%s\t!%s\n", g.Name, saved, offsetAddrRE.ReplaceAllString(rootError(err), "@ADDR"))
					continue
				}
				loaded := &Offsets{}
				if _, err := state.Load(context.Background(), bytes.NewReader(b.Bytes()), loaded); err != nil {
					panic(fmt.Sprintf("%s: %v", g.Name, err))
				}
				fmt.Fprintf(w, "%s\t%x\t%s\t%s\n", g.Name, b.Bytes(), saved, DumpOffsets(loaded))
			}
		})
		state.EnableGraphEngine(prev)
	}
}
