package main

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
)

func init() { registerGolden("tuning", goldenTuning) }

// tuningTexts are the texts that the step tries on every kind of entry.
var tuningTexts = []string{
	"", "0", "1", " 42 ", "-1", "68", "65535", "65536", "1500", "9223372036854775807", "9223372036854775808", "1e3", "0x10",
	"250ms", "30s", "1.5h", "10ms", "9ms", "25h", "1m0s", "-1s", "1x", "1.s", ".5s", "300", "1h0m",
	"64MiB", "64mib", "4096", "4k", "1KB", "2g", "1t", "1TiB", "2TiB", "3q", "-5", "8m", "9223372036854775807k", "99999999999999999999",
	"1 ", "　128kib", "K",
}

// goldenTuning writes the table, every entry, Set and With results, Parse and
// ParseJSON results, and Values queries.
func goldenTuning(dir string) error {
	return createText(filepath.Join(dir, "tuning.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "table %q\n", tuning.MarkdownTable())
		for _, e := range tuning.Entries() {
			fmt.Fprintf(w, "entry %s %d %d %d %d %q %t %q %q %q %t\n", e.Name, e.Kind, e.Default, e.Min, e.Max, e.Unit, e.Mutable,
				e.DefaultText(), e.RangeText(), e.Kind.String(), tuning.IsMutable(e.Name))
		}
		fmt.Fprintf(w, "kind %q %q\n", tuning.Kind(0).String(), tuning.Kind(9).String())
		for _, name := range []string{"net.nat.mtu", "net.udp.idle_timeout", "kernel.log_buf_len", "oci.max_entries", "nope"} {
			for _, t := range tuningTexts {
				v, err := tuning.Values{}.Set(name, t)
				got, _ := v.Get(name)
				fmt.Fprintf(w, "set %s %q %q %d\n", name, t, fmt.Sprint(err), got)
			}
		}
		var v tuning.Values
		v, err := v.WithInt(tuning.NATMTU, 9000)
		fmt.Fprintf(w, "with mtu %q %d\n", fmt.Sprint(err), v.Int(tuning.NATMTU))
		v2, err := v.WithInt(tuning.NATMTU, 1)
		fmt.Fprintf(w, "with mtu1 %q %d %d\n", fmt.Sprint(err), v2.Int(tuning.NATMTU), v.Int(tuning.NATMTU))
		v2, err = v.WithDuration(tuning.DNSTimeout, 2*time.Hour)
		fmt.Fprintf(w, "with dns %q %d\n", fmt.Sprint(err), v2.Duration(tuning.DNSTimeout))
		v2, err = v.WithDuration(tuning.DNSTimeout, 30*time.Second)
		fmt.Fprintf(w, "with dns30 %q %d\n", fmt.Sprint(err), v2.Duration(tuning.DNSTimeout))
		v2, err = v.WithSize(tuning.ControlMaxFrameBytes, 3)
		fmt.Fprintf(w, "with frame %q %d\n", fmt.Sprint(err), v2.Size(tuning.ControlMaxFrameBytes))
		fmt.Fprintf(w, "prefix %t %t %t\n", v.HasPrefix("net."), v.HasPrefix("oci."), tuning.Values{}.HasPrefix(""))
		_, ok := tuning.Values{}.Get("nope")
		_, ok2 := tuning.Lookup("net.nat.mtu")
		_, ok3 := tuning.Lookup("nope")
		fmt.Fprintf(w, "lookup %t %t %t\n", ok, ok2, ok3)

		for _, m := range []map[string]string{
			{},
			{"net.nat.mtu": "9000", "net.dns.timeout": "1s"},
			{"net.nat.mtu": "1", "nope": "2", "kernel.log_buf_len": "1x", "net.dns.timeout": "2s"},
		} {
			v, err := tuning.Parse(m)
			fmt.Fprintf(w, "parse %q %s\n", fmt.Sprint(err), tuningDump(v))
		}
		for _, j := range []string{
			`{}`, `null`, ` {"net.nat.mtu": 9000, "net.dns.timeout": "250ms"} `, `{"net.nat.mtu": "9000", "net.nat.mtu": 1400}`,
			`{"net.nat.mtu": 1e3}`, `{"net.nat.mtu": true, "oci.max_entries": [1], "net.dns.timeout": null}`,
			`{"kernel.log_buf_len": "64MiB", "x": 1}`, `{"a":1} {}`, `{"a":1} x`, `{"a":1}` + "\n\t ",
			`[1]`, `"s"`, `{`, ``, `{"a" 1}`,
		} {
			v, err := tuning.ParseJSON([]byte(j))
			fmt.Fprintf(w, "json %q %q %s\n", j, fmt.Sprint(err), tuningDump(v))
		}
		fmt.Fprintf(w, "format %q %q %q %q\n", tuning.Entries()[0].Format(-3), strings.Join([]string{
			tuning.Entries()[2].Format(int64(90 * time.Minute)), tuning.Entries()[2].Format(int64(time.Hour)),
			tuning.Entries()[2].Format(0), tuning.Entries()[2].Format(int64(61 * time.Minute)),
		}, " "), tuning.Entries()[21].Format(3<<40+1), tuning.Entries()[21].Format(5<<30))
	})
}

func tuningDump(v tuning.Values) string {
	var parts []string
	for _, e := range tuning.Entries() {
		if n, _ := v.Get(e.Name); n != e.Default {
			parts = append(parts, fmt.Sprintf("%s=%d", e.Name, n))
		}
	}
	return fmt.Sprintf("%q", strings.Join(parts, " "))
}
