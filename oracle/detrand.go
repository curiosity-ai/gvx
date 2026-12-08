package main

import (
	_ "unsafe" // For go:linkname.

	_ "google.golang.org/protobuf/proto"
)

// The protobuf module randomizes some text from a hash of the binary, so
// golden data would change whenever any oracle file changes. Its error
// prefix is "proto: " or "proto:" plus a no-break space, chosen once while
// the internal/errors package initializes, before any oracle init runs. Pin
// the prefix, and turn off the rest of the randomization.
//
//go:linkname protoErrorPrefix google.golang.org/protobuf/internal/errors.prefix
var protoErrorPrefix string

//go:linkname protoDetrandDisable google.golang.org/protobuf/internal/detrand.Disable
func protoDetrandDisable()

func init() {
	protoErrorPrefix = "proto: "
	protoDetrandDisable()
}
