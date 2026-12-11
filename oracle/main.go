// Command oracle runs the Go reference implementation in .references and
// emits golden data that the C# port must reproduce byte for byte.
//
// Usage:
//
//	go run . errno-cs <out.cs>      Generate the C# Errno table.
//	go run . golden <dir>           Write every golden file into dir.
//	go run . abi-cs <dir> <reg.go>  Generate Gvx.Abi sources and the Go struct registry.
//	go run . cpuid-cs <dir>         Generate the Gvx.Cpuid constant tables.
//	go run . x86asm-cs <dir>        Generate the x86asm decoder tables.
//	go run . hostfs-fold-cs <out.cs> Generate the hostfs name codec fold table.
//	go run . webhook-types-cs <out.cs> Generate the Kubernetes type model of the admission webhook.
//	go run . gorand-cs <out.cs>     Generate the seeding table of Go's math/rand source.
//	go run . stateify-cs <dir> <types> Generate the Sentry checkpoint state model.
//	go run . sandboxe2e-kit <dir>   Build the Go runsc and the probes for the sandbox harness.
//	go run . sandboxe2e-recorder <out> Build the sandbox case recorder for GVX_E2E_GOARCH (arm64 VM).
//	go run . gvxboot-kit <dir>      Build the pkg/gvx driver and the probe for the gvx boot harness.
//	go run . rungvx-kit <dir>       Build the Go rungvx, the probe, and an image archive for the rungvx harness.
//	go run . rungvx-cs <out.cs>     Generate the rungvx completion scripts.
//	go run . container-images <cache> [name...]  Fetch and unpack the pinned images of the container harness.
//	go run . container-images-resolve <list>     Pin the tags of an image list to their current digests.
//	go run . containere2e-run <kit> <images> <go|cs> [case...]  Run container harness cases and time them.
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
	case "segset-go":
		err = genSegSetGo(os.Args[2])
	case "golden":
		err = writeGolden(os.Args[2])
	case "abi-cs":
		if len(os.Args) < 4 {
			err = fmt.Errorf("usage: oracle abi-cs <cs-out-dir> <go-registry-file>")
			break
		}
		err = genABICS(os.Args[2], os.Args[3])
	case "cpuid-cs":
		err = genCpuidCS(os.Args[2])
	case "systrap-bench-go":
		err = genSystrapBenchGo(os.Args[2])
	case "x86asm-cs":
		err = genX86asmCS(os.Args[2])
	case "hostfs-fold-cs":
		err = genHostfsFoldCS(os.Args[2])
	case "webhook-types-cs":
		err = genWebhookTypesCS(os.Args[2])
	case "gorand-cs":
		err = genGoRandCS(os.Args[2])
	case "netstack-metrics-cs":
		err = genNetstackMetricsCS(os.Args[2])
	case "sandboxe2e-kit":
		err = genSandboxE2EKit(os.Args[2])
	case "sandboxe2e-recorder":
		err = genSandboxE2ERecorder(os.Args[2])
	case "container-images":
		err = genContainerImages(os.Args[2], os.Args[3:])
	case "containere2e-run":
		if len(os.Args) < 5 {
			err = fmt.Errorf("usage: oracle containere2e-run <kit> <images> <go|cs> [case...]")
			break
		}
		err = genContainerE2ERun(os.Args[2], os.Args[3], os.Args[4], os.Args[5:])
	case "container-images-resolve":
		err = genContainerImagesResolve(os.Args[2])
	case "gvxboot-kit":
		err = genGvxBootKit(os.Args[2])
	case "rungvx-kit":
		err = genRungvxKit(os.Args[2])
	case "stateify-cs":
		if len(os.Args) < 4 {
			err = fmt.Errorf("usage: oracle stateify-cs <cs-out-dir> <types-file>")
			break
		}
		err = genStateifyCS(os.Args[2], os.Args[3])
	case "rungvx-cs":
		err = genRungvxCS(os.Args[2])
	case "proto-descriptors":
		err = genProtoDescriptors(os.Args[2])
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
}
