//go:build tools

// Package main lists modules that only shadow builds import. Those builds
// copy sources into temporary directories, and emitters carry a build-ignore
// line, so go mod tidy cannot see their imports. This file, built only with
// the tools tag, keeps their requirements in go.mod.
package main

import (
	_ "github.com/containerd/containerd/v2/pkg/identifiers"
	_ "github.com/mattbaird/jsonpatch"
	_ "k8s.io/client-go/kubernetes"
	_ "z.gfire.dev/gvx/webhook/pkg/injector"
)
