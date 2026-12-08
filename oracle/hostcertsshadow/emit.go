//go:build ignore

// This file is not part of the oracle build. oracle/golden_hostcerts.go
// copies it next to the portable sources of .references/pkg/gvx/hostcerts
// into a temporary main package, so it reaches the unexported helpers.

package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// collectSystem is the Linux version; system_linux.go is not copied.
func collectSystem(_ any) ([][]byte, error) {
	return collectUnix(os.Getenv, unixCertFiles, unixCertDirs)
}

var w *bufio.Writer

func emit(format string, v ...any) {
	fmt.Fprintf(w, format, v...)
	w.WriteByte('\n')
}

// makeCert builds a deterministic Ed25519 certificate.
func makeCert(seed byte, name string, issuer *x509.Certificate, issuerKey ed25519.PrivateKey) ([]byte, *x509.Certificate, ed25519.PrivateKey) {
	key := ed25519.NewKeyFromSeed(bytesOf(seed, ed25519.SeedSize))
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(seed) + 1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2044, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer, issuerKey
	}
	der, err := x509.CreateCertificate(nil, tmpl, parent, key.Public(), signer)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return der, c, key
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b + byte(i)
	}
	return out
}

var certs [][]byte

// ids names each DER by its index in certs, or "?" plus hex.
func ids(ders [][]byte) string {
	var out []string
	for _, d := range ders {
		found := false
		for i, c := range certs {
			if string(c) == string(d) {
				out = append(out, fmt.Sprint(i))
				found = true
				break
			}
		}
		if !found {
			out = append(out, "?"+hex.EncodeToString(d))
		}
	}
	return "[" + strings.Join(out, " ") + "]"
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w = bufio.NewWriter(f)
	defer func() {
		w.Flush()
		f.Close()
	}()

	rootA, certA, keyA := makeCert(1, "Root A", nil, nil)
	rootB, _, _ := makeCert(40, "Root B", nil, nil)
	inter, _, _ := makeCert(80, "Intermediate C", certA, keyA)
	bad := append([]byte{}, rootA...)
	bad[len(bad)/2] ^= 0xff
	certs = [][]byte{rootA, rootB, inter, bad[:30]}
	for i, c := range certs {
		emit("cert %d %s %t", i, hex.EncodeToString(c), validDER(c))
	}
	emit("validflip %t", validDER(bad))
	pA, pB, pC := string(encodePEM(rootA)), string(encodePEM(rootB)), string(encodePEM(inter))
	emit("pem %q", pA)

	// PEM parsing.
	for _, t := range []string{
		"", pA, pA + pB, "junk\n" + pA + "more junk\n" + pB + pA, strings.ReplaceAll(pA+pC, "\n", "\r\n"),
		strings.Replace(pA, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1) + pB,
		strings.ReplaceAll(pA, "CERTIFICATE", "PRIVATE KEY") + pC,
		pA[:len(pA)/2], pA[:len(pA)-2] + pB, strings.Replace(pA, "M", "!", 1) + pB,
		strings.Replace(pB, "\n", " \t\n", -1), "  -----BEGIN CERTIFICATE-----\n" + pA,
		strings.Replace(pA, "-----END CERTIFICATE-----", "-----END CERTIFICATE----- x", 1) + pC,
		"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n" + pB,
		string(encodePEM(certs[3])) + pA, string(encodePEM(bad)),
	} {
		emit("parse %q %s", t, ids(ParsePEM([]byte(t))))
	}
	emit("dedupe %s", ids(dedupe([][]byte{rootB, rootA, rootB, inter, rootA})))
	emit("missing %s", ids(missingFrom(newDERSet([][]byte{rootA}), [][]byte{rootA, inter, inter, rootB})))
	emit("anchor %s %s", anchorName(rootA), anchorName(inter))

	// collectUnix and envRoots over a fixed tree.
	dir, err := os.MkdirTemp("", "hostcerts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	write := func(rel, data string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			panic(err)
		}
	}
	write("bundle1.pem", pA+pB)
	write("bundle2.pem", pC)
	write("d1/b.crt", pB)
	write("d1/a.crt", pA+"junk")
	write("d1/sub/c.crt", pC)
	write("d2/z.pem", pC+pA)
	os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "d1", "broken.crt"))
	os.Symlink(filepath.Join(dir, "bundle2.pem"), filepath.Join(dir, "d2", "link.pem"))
	os.Mkdir(filepath.Join(dir, "empty"), 0o755)
	clean := func(err error) string {
		if err == nil {
			return "<nil>"
		}
		return strings.ReplaceAll(err.Error(), dir, "<tmp>")
	}
	p := func(rel string) string { return filepath.Join(dir, rel) }
	emit("tree")
	for _, tc := range []struct {
		file, dirs string
		files      []string
		sysDirs    []string
	}{
		{"", "", []string{p("nope.pem"), p("bundle1.pem"), p("bundle2.pem")}, []string{p("d1"), p("nodir"), "", p("d2")}},
		{"", "", []string{p("nope.pem"), p("empty")}, nil},
		{p("bundle2.pem"), "", []string{p("bundle1.pem")}, []string{p("d1")}},
		{p("nope.pem"), p("d2") + "::" + p("nodir"), []string{p("bundle1.pem")}, []string{p("d1")}},
		{"", p("bundle1.pem"), nil, nil},
		{p("d1"), "", nil, nil},
	} {
		env := map[string]string{"SSL_CERT_FILE": tc.file, "SSL_CERT_DIR": tc.dirs}
		getenv := func(k string) string { return env[k] }
		rel := func(ss []string) string {
			var o []string
			for _, s := range ss {
				o = append(o, strings.ReplaceAll(s, dir, "<tmp>"))
			}
			return fmt.Sprintf("%q", strings.Join(o, "|"))
		}
		ders, err := collectUnix(getenv, tc.files, tc.sysDirs)
		emit("unix %q %q %s %s %s %q", strings.ReplaceAll(tc.file, dir, "<tmp>"), strings.ReplaceAll(tc.dirs, dir, "<tmp>"),
			rel(tc.files), rel(tc.sysDirs), ids(ders), clean(err))
		ders, err = envRoots(getenv, ":")
		emit("env %s %q", ids(ders), clean(err))
	}

	// Install into a fake guest.
	emitInstall(rootA, rootB, inter, pA, pB)

	// macOS trust settings.
	emitTrust(rootA, rootB, inter)
}

type fakeGuest struct {
	files    map[string][]byte
	links    map[string]string
	dirs     map[string]bool
	failRead string
	writes   []string
}

func (g *fakeGuest) resolve(p string) string {
	if t, ok := g.links[p]; ok {
		return t
	}
	return p
}

func (g *fakeGuest) ReadFile(p string) ([]byte, bool, error) {
	if p == g.failRead {
		return nil, false, errors.New("input/output error")
	}
	d, ok := g.files[g.resolve(p)]
	return d, ok, nil
}

func (g *fakeGuest) DirExists(p string) (bool, error) {
	if p == "/fail" {
		return false, errors.New("bad dir")
	}
	return g.dirs[p], nil
}

func (g *fakeGuest) WriteFile(p string, data []byte) error {
	if strings.HasPrefix(p, "/ro/") {
		return errors.New("read-only file system")
	}
	g.writes = append(g.writes, p)
	g.files[g.resolve(p)] = data
	return nil
}

func (g *fakeGuest) dump() string {
	var names []string
	for n := range g.files {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		out = append(out, fmt.Sprintf("%s=%s", n, ids(ParsePEM(g.files[n]))+fmt.Sprintf("%d", len(g.files[n]))))
	}
	return strings.Join(out, ";")
}

func emitInstall(rootA, rootB, inter []byte, pA, pB string) {
	type tc struct {
		files   map[string]string
		links   map[string]string
		dirs    []string
		roots   [][]byte
		covered []string
		fail    string
	}
	cases := []tc{
		{roots: nil},
		{roots: [][]byte{rootA}},
		{files: map[string]string{"/etc/ssl/certs/ca-certificates.crt": pA}, roots: [][]byte{rootA, rootB, rootB}, dirs: []string{DebianAnchorDir}},
		{files: map[string]string{"/etc/pki/tls/certs/ca-bundle.crt": "x"}, links: map[string]string{"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem": "/etc/pki/tls/certs/ca-bundle.crt"},
			roots: [][]byte{inter, rootB}, dirs: []string{RedHatAnchorDir}},
		{files: map[string]string{"/etc/ssl/cert.pem": pA + pB, "/etc/ssl/ca-bundle.pem": pB}, roots: [][]byte{rootA, rootB}, dirs: []string{RedHatAnchorDir, DebianAnchorDir}},
		{roots: [][]byte{rootA}, covered: []string{DefaultBundlePath}},
		{files: map[string]string{"/etc/ssl/cert.pem": pB}, roots: [][]byte{rootA}, covered: []string{"/etc/ssl/cert.pem", DebianAnchorDir}},
		{files: map[string]string{"/etc/ssl/cert.pem": pB}, roots: [][]byte{rootA}, fail: "/etc/ssl/cert.pem"},
		{roots: [][]byte{rootA}, fail: "/etc/ssl/certs/ca-certificates.crt"},
	}
	for i, c := range cases {
		g := &fakeGuest{files: map[string][]byte{}, links: c.links, dirs: map[string]bool{}, failRead: c.fail}
		for k, v := range c.files {
			g.files[k] = []byte(v)
		}
		for _, d := range c.dirs {
			g.dirs[d] = true
		}
		var covered func(string) bool
		if c.covered != nil {
			covered = func(p string) bool {
				for _, cv := range c.covered {
					if p == cv || strings.HasPrefix(p, cv+"/") {
						return true
					}
				}
				return false
			}
		}
		err := Install(g, c.roots, covered)
		emit("install %d %q %q %q", i, fmt.Sprint(err), strings.Join(g.writes, " "), g.dump())
	}
	// A failing anchor directory lookup.
	g := &fakeGuest{files: map[string][]byte{}, dirs: map[string]bool{}}
	err := installDirs(g)
	emit("anchordirs %q", err)
}

// installDirs returns the error text of anchorDirs when the directory
// lookup fails.
func installDirs(g *fakeGuest) string {
	_, err := anchorDirs(&dirFail{g})
	return fmt.Sprint(err)
}

func sha1Sum(b []byte) []byte {
	s := sha1.Sum(b)
	return s[:]
}

type dirFail struct{ *fakeGuest }

func (d *dirFail) DirExists(p string) (bool, error) { return false, errors.New("bad dir") }

func emitTrust(rootA, rootB, inter []byte) {
	fp := func(der []byte) string {
		return strings.ToUpper(hex.EncodeToString(sha1Sum(der)))
	}
	plist := func(body string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustList</key>
	<dict>` + body + `
	</dict>
	<key>trustVersion</key>
	<integer>1</integer>
</dict>
</plist>
`
	}
	entry := func(fingerprint, settings string) string {
		return "\n\t\t<key>" + fingerprint + "</key>\n\t\t<dict>\n\t\t\t<key>issuerName</key>\n\t\t\t<data>\n\t\t\tMBExDzANBgNVBAMMBlJvb3QgQQ==\n\t\t\t</data>\n" + settings + "\t\t</dict>"
	}
	settings := func(items ...string) string {
		return "\t\t\t<key>trustSettings</key>\n\t\t\t<array>\n" + strings.Join(items, "") + "\t\t\t</array>\n"
	}
	ssl := "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicy</key>\n\t\t\t\t\t<data>KoZIhvdjZAED</data>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyName</key>\n\t\t\t\t\t<string>sslServer</string>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>%d</integer>\n\t\t\t\t</dict>\n"
	other := "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyName</key>\n\t\t\t\t\t<string>basicX509</string>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>3</integer>\n\t\t\t\t</dict>\n"
	oidOnly := "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicy</key>\n\t\t\t\t\t<data>KoZI hvdj\n ZAED</data>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer> 2 </integer>\n\t\t\t\t</dict>\n"
	app := "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsApplication</key>\n\t\t\t\t\t<data>AA==</data>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>3</integer>\n\t\t\t\t</dict>\n"
	noResult := "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyString</key>\n\t\t\t\t\t<string>a.example</string>\n\t\t\t\t</dict>\n\t\t\t\t<dict/>\n"

	docs := []string{
		plist(entry(fp(rootA), "") + entry(strings.ToLower(fp(inter)), "")),
		plist(entry(fp(rootA), settings(fmt.Sprintf(ssl, 3))) + entry(fp(rootB), settings(other, fmt.Sprintf(ssl, 1))) + entry(fp(inter), settings(fmt.Sprintf(ssl, 1)))),
		plist(entry(fp(rootB), settings(app, oidOnly)) + entry(fp(inter), settings(oidOnly)) + entry(fp(rootA), settings(noResult))),
		plist(entry(fp(rootA), settings())),
		"<plist><array><string>x</string></array></plist>",
		"<plist><dict><key>trustList</key><string>x</string></dict></plist>",
		"<plist><dict><key>trustList</key><dict><key>AB</key><string>x</string></dict></dict></plist>",
		"<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>trustSettings</key><array><string>y</string></array></dict></dict></dict></plist>",
		"<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>x</integer></dict></array></dict></dict></dict></plist>",
		"<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>d</key><data>QQ!=</data></dict></dict></dict></plist>",
		"<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>t</key><true/><key>f</key><false/><key>r</key><real>1.5</real><key>s</key><date>2024-01-01T00:00:00Z</date></dict></dict></dict></plist>",
		"<plist></plist>",
		"no plist here",
		"",
	}
	var lists []trustList
	for i, d := range docs {
		list, err := parseTrustList([]byte(d))
		var keys []string
		for k, e := range list {
			var ss []string
			for _, s := range e.settings {
				ss = append(ss, fmt.Sprintf("%q/%s/%t/%d/%t", s.policyName, hex.EncodeToString(s.policyOID), s.restricted, s.result, s.appliesToSSL()))
			}
			keys = append(keys, k+"="+strings.Join(ss, ","))
		}
		sort.Strings(keys)
		emit("trustdoc %d %q %q %q", i, d, fmt.Sprint(err), strings.Join(keys, " "))
		if i < 4 {
			lists = append(lists, list)
		}
	}
	for _, order := range [][]int{{0}, {1}, {2}, {3}, {1, 0}, {0, 1}, {2, 1, 0}, {}} {
		var ls []trustList
		for _, i := range order {
			ls = append(ls, lists[i])
		}
		var res []string
		for _, der := range certs {
			res = append(res, fmt.Sprint(trustedForSSL(ls, der)))
		}
		emit("trusted %q %s", fmt.Sprint(order), strings.Join(res, ","))
	}
}
