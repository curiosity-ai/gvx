package main

import (
	_ "unsafe" // For go:linkname.

	_ "google.golang.org/protobuf/proto"
)

// The protobuf module randomizes error text (a space or a no-break space
// after "proto:") from a hash of the binary, so golden data would change
// whenever any oracle file changes. Turn that off for every oracle run.
//
//go:linkname protoDetrandDisable google.golang.org/protobuf/internal/detrand.Disable
func protoDetrandDisable()

func init() { protoDetrandDisable() }
