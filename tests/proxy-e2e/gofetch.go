// gofetch is a guest client of scripts/proxy-e2e.sh, the C#-only harness of
// the HTTP egress proxy (docs/port/http-proxy.md). It fetches one URL with
// Go's net/http, which reads the system roots through crypto/x509, and
// prints the status and the body.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	resp, err := http.Get(os.Args[1])
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("go status %d\n%s", resp.StatusCode, b)
}
