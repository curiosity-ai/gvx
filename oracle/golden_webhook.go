package main

// Golden data for the Kubernetes admission webhook (webhook, webhook/pkg/cli,
// webhook/pkg/injector). oracle/webhookshadow/emit.go runs in a temporary
// main package with shadow copies of the injector and of
// github.com/mattbaird/jsonpatch. The jsonpatch copy walks object keys in
// sorted order, which is one of the orders Go's map iteration can produce;
// the emitter checks every response against the real injector.Admit, which
// may differ only in the order of patch operations. The binary runs in a
// directory holding the test certificates, which the injector reads in
// init. The step also builds the real webhook binary and records its
// start-up failures.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func init() { registerGolden("webhook", goldenWebhook) }

var webhookCerts = []string{"caKey.pem", "caCert.pem", "serverKey.pem", "serverCert.pem"}

func goldenWebhook(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	out := dir
	tmp, err := os.MkdirTemp(oracleDir, "whshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	// The shadow package: the injector, jsonpatch with sorted key walks, and
	// the emitter.
	refs := filepath.Join(oracleDir, "..", ".references")
	injDir := filepath.Join(refs, "webhook", "pkg", "injector")
	for _, name := range []string{"webhook.go", "certs.go"} {
		b, err := os.ReadFile(filepath.Join(injDir, name))
		if err != nil {
			return err
		}
		src := strings.Replace(string(b), "jsonpatch.CreatePatch(", "CreatePatch(", 1)
		s, err := osShadowRewrite(name, buildLine.ReplaceAllString(src, ""), "injector", nil, map[string]bool{})
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(tmp, "injector_"+name), s, 0o644); err != nil {
			return err
		}
	}
	modDir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/mattbaird/jsonpatch").Output()
	if err != nil {
		return fmt.Errorf("locate jsonpatch: %w", err)
	}
	jp, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(modDir)), "jsonpatch.go"))
	if err != nil {
		return err
	}
	src := string(jp)
	for _, e := range [][2]string{
		{"for key, bv := range b {\n", "for _, key := range sortedKeys(b) {\n\t\tbv := b[key]\n"},
		{"for key := range a {\n\t\t_, found := b[key]", "for _, key := range sortedKeys(a) {\n\t\t_, found := b[key]"},
	} {
		if strings.Count(src, e[0]) != 1 {
			return fmt.Errorf("jsonpatch.go: rewrite %q does not apply exactly once", e[0])
		}
		src = strings.Replace(src, e[0], e[1], 1)
	}
	s, err := osShadowRewrite("jsonpatch.go", src, "jsonpatch", nil, map[string]bool{})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "jsonpatch_shadow.go"), s, 0o644); err != nil {
		return err
	}
	emit, err := os.ReadFile(filepath.Join(oracleDir, "webhookshadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_emit.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}

	// The certificates, also copied into the golden directory for the C#
	// end-to-end tests.
	run := filepath.Join(tmp, "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		return err
	}
	for _, c := range webhookCerts {
		b, err := os.ReadFile(filepath.Join(oracleDir, "webhookshadow", "testdata", c))
		if err != nil {
			return err
		}
		for _, d := range []string{run, out} {
			if err := os.WriteFile(filepath.Join(d, c), b, 0o644); err != nil {
				return err
			}
		}
	}

	bin := filepath.Join(tmp, "webhookshadow")
	build := exec.Command("go", "build", "-o", bin, "./"+filepath.Base(tmp))
	build.Dir = oracleDir
	build.WaitDelay = time.Minute
	var stderr bytes.Buffer
	build.Stderr = &stderr
	if err := runNested(build); err != nil {
		return fmt.Errorf("build webhook shadow: %v: %s", err, stderr.String())
	}
	cmd := exec.Command(bin, out)
	cmd.Dir = run
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	cmd.WaitDelay = time.Minute
	stderr.Reset()
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("webhook shadow: %v: %s", err, stderr.String())
	}
	return goldenWebhookCLI(tmp, out)
}

// webhookLogPrefix matches the glog-style prefix of pkg/log lines.
var webhookLogPrefix = regexp.MustCompile(`(?m)^([DIW])\d{4} \d\d:\d\d:\d\d\.\d{6} +\d+ [^\]]*\] `)

// goldenWebhookCLI builds the real webhook binary and records how it fails
// to start: without certificates, outside a cluster, and on bad flags.
func goldenWebhookCLI(tmp, out string) error {
	if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
		return fmt.Errorf("webhook: this host has a service account token; the CLI golden expects none")
	}
	bin := filepath.Join(tmp, "webhook")
	build := exec.Command("go", "build", "-o", bin, "z.gfire.dev/gvx/webhook")
	build.WaitDelay = time.Minute
	var stderr bytes.Buffer
	build.Stderr = &stderr
	if err := runNested(build); err != nil {
		return fmt.Errorf("build webhook: %v: %s", err, stderr.String())
	}
	empty := filepath.Join(tmp, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		return err
	}
	certs := filepath.Join(tmp, "run")
	cases := []struct {
		name string
		dir  string
		env  []string
		args []string
	}{
		{"no-certs", empty, nil, nil},
		{"not-in-cluster", certs, nil, nil},
		{"host-only", certs, []string{"KUBERNETES_SERVICE_HOST=10.0.0.1"}, nil},
		{"no-token", certs, []string{"KUBERNETES_SERVICE_HOST=10.0.0.1", "KUBERNETES_SERVICE_PORT=443"}, []string{"-port=8443", "-pod-namespace-labels=a, b"}},
		{"bad-port", certs, nil, []string{"-port=abc"}},
		{"unknown-flag", certs, nil, []string{"-nope"}},
		{"help", certs, nil, []string{"-h"}},
		{"extra-args", certs, nil, []string{"-address=127.0.0.1", "x", "y"}},
	}
	var b strings.Builder
	for _, c := range cases {
		cmd := exec.Command(bin, c.args...)
		cmd.Args[0] = "webhook"
		cmd.Dir = c.dir
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=/nonexistent"}, c.env...)
		cmd.WaitDelay = time.Minute
		var o, e bytes.Buffer
		cmd.Stdout = &o
		cmd.Stderr = &e
		err := runNested(cmd)
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			return fmt.Errorf("webhook %s: %v", c.name, err)
		}
		stderrText := webhookLogPrefix.ReplaceAllString(e.String(), "$1 ")
		// A panic's goroutine trace names host paths; keep its first line.
		if i := strings.Index(stderrText, "\n\ngoroutine "); i >= 0 {
			stderrText = stderrText[:i+1]
		}
		fmt.Fprintf(&b, "== %s\nexit: %d\nstdout:\n%sstderr:\n%s", c.name, code, o.String(), stderrText)
	}
	return os.WriteFile(filepath.Join(out, "cli.txt"), []byte(b.String()), 0o644)
}
