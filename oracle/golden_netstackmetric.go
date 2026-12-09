package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("netstackmetric", goldenNetstackMetric) }

// goldenNetstackMetric runs netstackmetricgolden's test, whose binary
// registers the custom metrics of netstack.Metrics in a process of its own.
func goldenNetstackMetric(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	return runNetstackMetricTest("GVX_GOLDEN_NETSTACKMETRIC=" + abs)
}

// genNetstackMetricsCS writes the C# table of netstack.Metrics
// (src/Gvx.Sentry/Socket/Netstack/Generated/NetstackMetrics.g.cs).
func genNetstackMetricsCS(out string) error {
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	return runNetstackMetricTest("GVX_NETSTACKMETRIC_CS=" + abs)
}

func runNetstackMetricTest(env string) error {
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenNetstackMetric$", "./netstackmetricgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), env)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
