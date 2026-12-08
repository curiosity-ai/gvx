//go:build ignore

// This file is not part of the oracle build. See emit.go. It writes
// names.txt: the name codec of codec.go under each volume kind that Windows
// and macOS hosts present, and the clutter rules of clutter.go. Both are pure
// logic that a Linux host runs unchanged. The nfc lines check the NFC
// transform that foldKey uses.

package main

import (
	"bufio"
	"fmt"
	"hash/crc32"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var shadowNames = []string{
	"plain", "a.txt", "MiXeD.Case", "UPPER", "lower", "a:b", "q?x", "pipe|x", "star*", "lt<gt>",
	"back\\slash", "quote\"x", "tab\tx", "nl\nx", "trail.", "trail ", "a. ", "...",
	"CON", "con.txt", "Com1", "LPT9.log", "COM\u00b9", "COM0", "COMa", "AUX ", "nul.a.b", "CONIN$", "conout$.x", "CONS",
	"~gvx~x", "~gvx~tmp.y", "tmp.a", "swap.b", "50%", "%41", "caf\u00e9", "cafe\u0301", "\u00c9COLE",
	"stra\u00dfe", "STRASSE", "\u212a", "k", "\u017f", "S", "\u03a3\u03c3\u03c2", "\u0130", "\u0131",
	"\U0001F600x", "\U00010400\U00010428", "bad\xffbyte", "\xe2\x82", "\xed\xa0\x80", "", ".", "..",
	strings.Repeat("a", 255), strings.Repeat("a", 256), strings.Repeat("\U0001F600", 64), strings.Repeat("\u00e9", 128),
}

var shadowCaps = []struct {
	name string
	caps WorkspaceCaps
}{
	{"linux", WorkspaceCaps{CaseSensitive: true}},
	{"darwin", WorkspaceCaps{CaseSensitive: false, UnicodeNormalized: true}},
	{"windows", WorkspaceCaps{CaseSensitive: false, RestrictsWinNames: true}},
	{"wincs", WorkspaceCaps{CaseSensitive: true, RestrictsWinNames: true}},
	{"norm", WorkspaceCaps{CaseSensitive: true, UnicodeNormalized: true}},
}

func codecErr(err error) string {
	switch {
	case err == nil:
		return "ok"
	case strings.Contains(err.Error(), "exceeds the length"):
		return "toolong"
	case strings.Contains(err.Error(), "cannot store"), strings.Contains(err.Error(), "invalid"):
		return "invalid"
	}
	return "error"
}

func emitNames(w *bufio.Writer) {
	for _, c := range shadowCaps {
		codec := newNameCodec(c.caps)
		fmt.Fprintf(w, "codec %s active=%t win=%t fold=%t max=%d\n", c.name, codec.active, codec.winNames, codec.foldCase, codec.maxLevel())
		for _, n := range shadowNames {
			forms, ferr := codec.forms(n)
			leaf, lerr := codec.leafForm(n)
			host, herr := codec.ToHost(n, nil)
			taken := 0
			host2, h2err := codec.ToHost(n, func(h string) bool { taken++; return taken < 2 })
			back := codec.ToGuest(host)
			canon, cok := codec.canonicalGuest(host)
			var qs []string
			for _, f := range forms {
				qs = append(qs, strconv.Quote(f))
			}
			fmt.Fprintf(w, "  %s forms=%s[%s] leaf=%s:%q host=%s:%q host2=%s:%q back=%q canon=%t:%q prefix=%t\n",
				strconv.Quote(n), codecErr(ferr), strings.Join(qs, " "), codecErr(lerr), leaf, codecErr(herr), host,
				codecErr(h2err), host2, back, cok, canon, n != "" && codec.needsPrefix(n))
		}
	}
	for _, n := range shadowNames {
		fmt.Fprintf(w, "fold %s => %q %q device=%t fr=%t\n", strconv.Quote(n), foldKey(n, false), foldKey(n, true), isReservedDeviceName(n), n != "" && isFoldRepresentative([]rune(n)[0]))
	}
	for _, host := range []string{"~gvx~", "~gvx~a%2", "~gvx~a%zz", "~gvx~%2F", "~gvx~%41b", "~gvx~a%3Ab", "~gvx~%2E%2E", "~gvx~ok"} {
		g, ok := NameCodec{active: true}.decode(host)
		fmt.Fprintf(w, "decode %q => %q %t\n", host, g, ok)
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		r := clutterRulesFor(goos)
		for _, leaf := range []string{".DS_Store", ".ds_store", "Thumbs.db", "THUMBS.DB", "._", "._x", "._.DS_Store", "x"} {
			fmt.Fprintf(w, "clutter %s %q candidate=%t content=%t\n", goos, leaf, r.candidate(leaf), r.needsContent(leaf))
		}
	}
	for _, n := range shadowNfc {
		fmt.Fprintf(w, "nfc %q => %q\n", n, norm.NFC.String(n))
	}
	// A checksum of NFC over every rune alone and in small combinations.
	var buf []byte
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		for _, rs := range [][]rune{{r}, {r, 0x301}, {r, 0x302, 0x323}, {0x1100, r}, {r, 0x11A8}, {0x301, r}} {
			buf = append(buf, norm.NFC.String(string(rs))...)
			buf = append(buf, '\n')
		}
	}
	fmt.Fprintf(w, "nfcsum %d %08x\n", len(buf), crc32.Checksum(buf, crc32.MakeTable(crc32.Castagnoli)))
}

var shadowNfc = []string{
	"\u1100\u1161\u11a8", "\uac00\u11a8", "\u1100\u1161x", "a\u0328\u0301", "A\u0301\u0328", "\u1e0b\u0323", "\u0344",
	"\u0958", "e\u0301\u0301", "\xffe\u0301", "e\xff\u0301", "\u0301e", "e\u0301\xff", "\xe2\x82\u0301", "o\u031b\u0323\u0302",
	"\u212b", "\u2126x", "\u00c5\u0327", "\u0bca\u0bd7", "\u0b47\u0b3e", "\U0001d15e\U0001d165",
	"e" + strings.Repeat("\u0301", 31) + "x", "e" + strings.Repeat("\u0316\u0301", 20), strings.Repeat("\u0301", 35),
}
