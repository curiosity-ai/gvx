// Command oracle runs the Go reference implementation in .references and
// emits golden data that the C# port must reproduce byte for byte.
//
// Usage:
//
//	go run . errno-cs <out.cs>      Generate the C# Errno table.
//	go run . golden <dir>           Write every golden file into dir.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: oracle errno-cs <out.cs> | golden <dir>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "errno-cs":
		err = genErrnoCS(os.Args[2])
	case "golden":
		err = writeGolden(os.Args[2])
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
}
