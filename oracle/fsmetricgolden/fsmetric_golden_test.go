// Package fsmetricgolden writes the metric registration of
// pkg/sentry/fsmetric. It is a separate test binary so that only pkg/metric
// and fsmetric register metrics in it.
package fsmetricgolden

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/metric"
	"z.gfire.dev/gvx/pkg/sentry/fsmetric"
)

func TestGoldenFsmetric(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_FSMETRIC")
	if dir == "" {
		t.Skip("GVX_GOLDEN_FSMETRIC is not set")
	}
	_ = fsmetric.Opens
	if err := metric.Initialize(); err != nil {
		t.Fatal(err)
	}
	reg, err := metric.GetMetricRegistration()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "registration.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	// Registration order follows Go map iteration; sort by name.
	sort.Slice(reg.Metrics, func(i, j int) bool { return reg.Metrics[i].Name < reg.Metrics[j].Name })
	for _, md := range reg.Metrics {
		if !strings.HasPrefix(md.Name, "/fs/") && !strings.HasPrefix(md.Name, "/gofer/") && !strings.HasPrefix(md.Name, "/in_memory_file/") {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%t\t%t\t%s\t%s\t%s\t%d\n", md.Name, md.PrometheusName, md.Cumulative, md.Sync, md.Type, md.Units, md.Description, len(md.Fields))
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
