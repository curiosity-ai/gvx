package main

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/runsc/flag"
)

func init() { registerGolden("runscflag", goldenRunscFlag) }

// flagList is a custom flag.Value that collects values; the C# test defines
// the same type.
type flagList []string

func (l *flagList) String() string     { return strings.Join(*l, ",") }
func (l *flagList) Set(s string) error {
	if s == "bad" {
		return fmt.Errorf("bad list item")
	}
	*l = append(*l, s)
	return nil
}

// runscFlagSet defines the flags that every case starts from.
func runscFlagSet(out *bytes.Buffer, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Bool("b", false, "a bool")
	fs.Bool("verbose", true, "be `loud`\nsecond line")
	fs.Int("n", 7, "a count")
	fs.Int64("big", 0, "a big `N` number")
	fs.Uint("u", 3, "unsigned")
	fs.Uint64("u64", 0, "unsigned 64")
	fs.String("s", "def", "a string")
	fs.String("empty", "", "an empty string with ` one quote")
	fs.Float64("f", 1.5, "a float")
	fs.Float64("tiny", 0.00001, "small")
	fs.Duration("d", 2*time.Second, "a duration")
	fs.Duration("z", 0, "a zero duration")
	fs.Var(&flagList{"x"}, "list", "a list")
	return fs
}

func goldenRunscFlag(dir string) error {
	cases := [][]string{
		{},
		{"-b"},
		{"--b", "x", "y"},
		{"-b=false", "-verbose=0", "arg"},
		{"-b=maybe"},
		{"-n", "42", "-big=0x10", "-u", "0b101", "-u64=0o17"},
		{"-n=1_000", "-big", "-9223372036854775808"},
		{"-n", "9223372036854775808"},
		{"-n", "abc"},
		{"-u", "-1"},
		{"-s", "", "-empty=a=b"},
		{"-s"},
		{"-f", "2.5e3", "-tiny=-0.25"},
		{"-f", "1e999"},
		{"-f", "inf", "-tiny", "NaN"},
		{"-f", "x1"},
		{"-d", "1h2m3.5s", "-z=-1.5us"},
		{"-d", "1x"},
		{"-d", "0"},
		{"-list", "a", "-list=b", "-list", "bad"},
		{"-nope"},
		{"-h"},
		{"--help"},
		{"---x"},
		{"-=x"},
		{"--", "-b"},
		{"-", "-b"},
		{"a", "-b"},
		{"-n"},
		{"-f=1234567", "-tiny=0.000123456"},
	}
	return createText(filepath.Join(dir, "parse.txt"), func(w *bufio.Writer) {
		for i, args := range cases {
			var out bytes.Buffer
			name := "test"
			if i%5 == 4 {
				name = ""
			}
			fs := runscFlagSet(&out, name)
			err := fs.Parse(args)
			es := "nil"
			if err != nil {
				es = err.Error()
			}
			var vals, set []string
			fs.VisitAll(func(f *flag.Flag) { vals = append(vals, f.Name+"="+f.Value.String()) })
			fs.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
			fmt.Fprintf(w, "case %q %q %q %q %q %q %d\n", name, strings.Join(args, "\x00"), es, strings.Join(fs.Args(), "\x00"),
				strings.Join(vals, " "), strings.Join(set, " "), fs.NFlag())
			fmt.Fprintf(w, "out %q\n", out.String())
		}
		// Set, Lookup, PrintDefaults, and definition panics.
		var out bytes.Buffer
		fs := runscFlagSet(&out, "x")
		for _, kv := range [][2]string{{"n", "5"}, {"n", "q"}, {"missing", "1"}, {"b", "true"}} {
			err := fs.Set(kv[0], kv[1])
			fmt.Fprintf(w, "set %s %s %q %d\n", kv[0], kv[1], fmt.Sprint(err), fs.NFlag())
		}
		fmt.Fprintf(w, "lookup %t %t %q\n", fs.Lookup("n") != nil, fs.Lookup("missing") == nil, fs.Lookup("n").DefValue)
		fmt.Fprintf(w, "get %v %v %v\n", flag.Get(fs.Lookup("n").Value), flag.Get(fs.Lookup("s").Value), flag.Get(fs.Lookup("d").Value))
		out.Reset()
		fs.PrintDefaults()
		fmt.Fprintf(w, "defaults %q\n", out.String())
		for _, name := range []string{"-x", "a=b", "n"} {
			out.Reset()
			func() {
				defer func() { fmt.Fprintf(w, "define %q %q %q\n", name, fmt.Sprint(recover()), out.String()) }()
				fs.Int(name, 0, "")
			}()
		}
	})
}
