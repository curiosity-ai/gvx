package gvxctldrive

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

var sidPattern = regexp.MustCompile(`S-1-5-21-[0-9-]+|S-1-5-[0-9]+-[0-9-]+`)

// Endpoint runs endpoint scenarios under root, with the environment pinned
// to directories below it. Paths print with root as $ROOT and the effective
// user id as EUID.
func Endpoint(w io.Writer, root string) error {
	j := filepath.Join
	env := map[string]string{
		"XDG_RUNTIME_DIR": j(root, "run"),
		"XDG_CACHE_HOME":  j(root, "cache"),
		"HOME":            j(root, "home"),
		"TMPDIR":          j(root, "tmp"),
		"LocalAppData":    j(root, "cache"),
		"TMP":             j(root, "tmp"),
		"TEMP":            j(root, "tmp"),
	}
	saved := map[string]*string{}
	for k, v := range env {
		if old, ok := os.LookupEnv(k); ok {
			saved[k] = &old
		} else {
			saved[k] = nil
		}
		os.Setenv(k, v)
	}
	defer func() {
		for k, v := range saved {
			if v == nil {
				os.Unsetenv(k)
			} else {
				os.Setenv(k, *v)
			}
		}
	}()
	for _, d := range []string{"run", "cache", "home", "tmp"} {
		if err := os.MkdirAll(j(root, d), 0o700); err != nil {
			return err
		}
	}
	euid := fmt.Sprintf("-%d", os.Geteuid())
	norm := func(s string) string {
		s = strings.ReplaceAll(s, strings.ReplaceAll(root, `\`, `\\`), "$ROOT")
		s = strings.ReplaceAll(s, root, "$ROOT")
		s = strings.ReplaceAll(s, "gvx-run"+euid, "gvx-run-EUID")
		s = strings.ReplaceAll(s, "gvx-control"+euid, "gvx-control-EUID")
		return sidPattern.ReplaceAllString(s, "OWNER")
	}
	p := func(format string, args ...any) { fmt.Fprintln(w, norm(fmt.Sprintf(format, args...))) }
	e := func(err error) string {
		if err == nil {
			return "ok"
		}
		return "err " + err.Error()
	}
	perm := func(path string) string {
		fi, err := os.Lstat(path)
		if err != nil {
			return "missing"
		}
		if runtime.GOOS == "windows" {
			return "present"
		}
		return fmt.Sprintf("%04o", fi.Mode().Perm())
	}
	unix := runtime.GOOS != "windows"

	s, err := control.NamedSocketPath("sb-1")
	p("named %s %s", s, e(err))
	_, err = control.NamedSocketPath(" bad name ")
	p("named-bad %s", e(err))
	_, err = control.NamedSocketPath(strings.Repeat("n", 90))
	p("named-long %s", e(err))

	addr := j(root, "s1", "ctl.sock")
	ep, err := control.Listen("unix://"+addr, control.ListenOptions{})
	if err != nil {
		p("listen %s", e(err))
		return nil
	}
	p("listen %s %s token=%v path=%s dir=%s sock=%s", ep.Network, ep.Address, ep.Token != "", ep.TokenPath, perm(j(root, "s1")), perm(addr))
	if ep.TokenPath != "" {
		p("token-file %s %s", perm(ep.TokenPath), tokenSDDL(ep.TokenPath))
	}
	tok, err := control.ReadToken("unix", addr, "")
	p("read-token match=%v %s", tok == ep.Token, e(err))
	_, err = control.Listen("unix://"+addr, control.ListenOptions{})
	p("listen-live %s", e(err))
	ep.Listener.Close()
	p("after-close sock=%s", perm(addr))
	ep2, err := control.Listen("unix:"+addr, control.ListenOptions{})
	p("listen-stale %s", e(err))
	if err == nil {
		ep2.Listener.Close()
		ep2.Cleanup()
		p("after-cleanup sock=%s token=%s", perm(addr), perm(addr+".token"))
	}

	tf := j(root, "tok", "t.token")
	addr2 := j(root, "s2", "c.sock")
	ep3, err := control.Listen(addr2, control.ListenOptions{TokenFile: " " + tf + " "})
	if err == nil {
		data, _ := os.ReadFile(tf)
		p("token-listen len=%d content=%v path=%s file=%s dir=%s", len(ep3.Token), string(data) == ep3.Token+"\n", ep3.TokenPath, perm(tf), perm(j(root, "tok")))
		tok, err = control.ReadToken("unix", addr2, tf)
		p("token-read match=%v %s", tok == ep3.Token, e(err))
		ep3.Listener.Close()
		ep3.Cleanup()
		p("token-cleanup sock=%s token=%s", perm(addr2), perm(tf))
	} else {
		p("token-listen %s", e(err))
	}

	ep4, err := control.Listen("127.0.0.1:0", control.ListenOptions{})
	if err == nil {
		_, port, _ := net.SplitHostPort(ep4.Address)
		pn := func(s string) string { return strings.ReplaceAll(s, port, "PORT") }
		p("tcp %s %s token=%d path=%s", ep4.Network, pn(ep4.Address), len(ep4.Token), pn(ep4.TokenPath))
		tok, err = control.ReadToken("tcp", ep4.Address, "")
		p("tcp-read match=%v %s", tok == ep4.Token, e(err))
		tok, err = control.ReadToken("tcp", "localhost:"+port, "")
		p("tcp-read-localhost match=%v %s", tok == ep4.Token, e(err))
		ep4.Listener.Close()
		ep4.Cleanup()
		tok, err = control.ReadToken("tcp", ep4.Address, "")
		p("tcp-after-cleanup %q %s", tok, e(err))
	} else {
		p("tcp %s", e(err))
	}
	_, err = control.Listen("tcp://0.0.0.0:0", control.ListenOptions{})
	p("tcp-any %s", e(err))

	// Directory and file checks.
	os.MkdirAll(j(root, "s3"), 0o700)
	os.WriteFile(j(root, "s3", "file.sock"), []byte("x"), 0o600)
	_, err = control.Listen(j(root, "s3", "file.sock"), control.ListenOptions{})
	p("not-socket %s", e(err))
	_, err = control.Listen(j(root, "s3", "file.sock", "z.sock"), control.ListenOptions{})
	p("parent-file %s", e(err))
	_, err = control.Listen(j(root, "s3", "file.sock", "sub", "z.sock"), control.ListenOptions{})
	p("parent-under-file %s", e(err))
	if unix {
		ww := j(root, "ww")
		os.Mkdir(ww, 0o777)
		os.Chmod(ww, 0o777)
		_, err = control.Listen(j(ww, "x.sock"), control.ListenOptions{})
		p("world-writable %s", e(err))
		os.MkdirAll(j(root, "run", "gvx"), 0o755)
		os.Chmod(j(root, "run", "gvx"), 0o755)
		path, _ := control.NamedSocketPath("m1")
		_, err = control.Listen(path, control.ListenOptions{})
		p("managed-unsafe %s", e(err))
		os.Symlink(j(root, "s1"), j(root, "link"))
		_, err = control.Listen(j(root, "link", "y.sock"), control.ListenOptions{})
		p("symlink %s", e(err))
	}

	// Tokens.
	_, err = control.ReadToken("unix", j(root, "none.sock"), j(root, "missing.token"))
	p("token-missing-explicit %s", e(err))
	tok, err = control.ReadToken("unix", j(root, "none.sock"), "")
	p("token-missing-default %q %s", tok, e(err))
	os.WriteFile(j(root, "crlf.token"), []byte("abc\r\n\r\n"), 0o600)
	tok, err = control.ReadToken("unix", "", j(root, "crlf.token"))
	p("token-crlf %q %s", tok, e(err))
	os.WriteFile(j(root, "long.token"), []byte(strings.Repeat("t", 300)), 0o600)
	tok, err = control.ReadToken("unix", "", j(root, "long.token"))
	p("token-long %d %s", len(tok), e(err))
	_, err = control.ReadToken("unix", "", j(root, "s1"))
	p("token-dir %s", e(err))

	for _, a := range [][2]string{{"tcp", "[::1]:99"}, {"tcp", "localhost:7"}, {"tcp", "127.0.0.1:8"}, {"tcp", "[::ffff:127.0.0.1]:9"}, {"tcp", "bad"}, {"tcp", "h:"}, {"unix", "/a/b.sock"}} {
		path, err := control.DefaultTokenPath(a[0], a[1])
		p("default-token %s %s %s %s", a[0], a[1], path, e(err))
	}
	os.Unsetenv("XDG_CACHE_HOME")
	os.Unsetenv("HOME")
	os.Unsetenv("LocalAppData")
	path, err := control.DefaultTokenPath("tcp", "127.0.0.1:5")
	p("default-token-fallback %s %s", path, e(err))
	s, err = control.NamedSocketPath("sb-2")
	p("named-nocache %s %s", s, e(err))
	os.Setenv("XDG_RUNTIME_DIR", strings.Repeat("/r", 40))
	s, err = control.NamedSocketPath("sb-3")
	p("named-longxdg %s %s", s, e(err))
	os.Setenv("XDG_RUNTIME_DIR", "  ")
	s, err = control.NamedSocketPath("sb-4")
	p("named-blankxdg %s %s", s, e(err))
	return nil
}
