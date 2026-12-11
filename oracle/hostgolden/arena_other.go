//go:build !(darwin || windows)

package main

import "bufio"

func init() { register("memutil", memutilStep) }

// memutilStep writes nothing: memutil has anonymous arenas only on macOS and
// Windows (see arena.go).
func memutilStep(*bufio.Writer) error { return nil }
