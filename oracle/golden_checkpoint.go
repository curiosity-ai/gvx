package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
)

func init() { registerGolden("checkpoint", goldenCheckpoint) }

// goldenCheckpoint writes Ok, String, and the JSON form of resource IDs.
func goldenCheckpoint(dir string) error {
	return createText(filepath.Join(dir, "resourceid.txt"), func(w *bufio.Writer) {
		for _, id := range []checkpoint.ResourceID{
			{}, {Path: "/a"}, {ContainerName: "c"}, {ContainerName: "c", Path: "/x/y"}, {ContainerName: "a:b", Path: "é\"\n"},
		} {
			j, err := json.Marshal(id)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "%q %q %t %q %s\n", id.ContainerName, id.Path, id.Ok(), id.String(), j)
		}
	})
}
