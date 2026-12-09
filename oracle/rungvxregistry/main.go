// Command rungvxregistry serves a minimal in-memory OCI distribution
// registry on 127.0.0.1 for the push and pull steps of the whole-system
// rungvx harness (oracle/golden_rungvxe2e.go). Both the Go and the C# rungvx
// push to the same binary, so the harness needs no C# twin of it.
//
// It answers the API version check, blob HEAD and GET, upload sessions
// (POST, then a monolithic PUT with the digest), cross-repository mounts,
// and manifest HEAD, GET, and PUT. Uploads are checked against their
// digest. Usage: rungvxregistry ADDR.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

type registry struct {
	mu        sync.Mutex
	blobs     map[string][]byte
	repoBlobs map[string]map[string]bool
	manifests map[string][]byte
	types     map[string]string
	uploads   int
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r *registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := req.URL.Path
	if p == "/v2/" || p == "/v2" {
		w.WriteHeader(http.StatusOK)
		return
	}
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		http.NotFound(w, req)
		return
	}
	body, _ := io.ReadAll(req.Body)
	switch {
	case strings.Contains(rest, "/blobs/uploads/"):
		repo := rest[:strings.Index(rest, "/blobs/uploads/")]
		r.serveUpload(w, req, repo, body)
	case strings.Contains(rest, "/blobs/"):
		i := strings.Index(rest, "/blobs/")
		repo, d := rest[:i], rest[i+len("/blobs/"):]
		b, found := r.blobs[d]
		if !found || !r.repoBlobs[repo][d] {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		w.Header().Set("Docker-Content-Digest", d)
		if req.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	case strings.Contains(rest, "/manifests/"):
		i := strings.Index(rest, "/manifests/")
		key := rest[:i] + "@" + rest[i+len("/manifests/"):]
		if req.Method == http.MethodPut {
			d := digestOf(body)
			r.manifests[key] = body
			r.manifests[rest[:i]+"@"+d] = body
			r.types[key] = req.Header.Get("Content-Type")
			r.types[rest[:i]+"@"+d] = req.Header.Get("Content-Type")
			w.Header().Set("Docker-Content-Digest", d)
			w.WriteHeader(http.StatusCreated)
			return
		}
		b, found := r.manifests[key]
		if !found {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", r.types[key])
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		w.Header().Set("Docker-Content-Digest", digestOf(b))
		if req.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	default:
		http.NotFound(w, req)
	}
}

func (r *registry) serveUpload(w http.ResponseWriter, req *http.Request, repo string, body []byte) {
	store := func(d string) {
		if r.repoBlobs[repo] == nil {
			r.repoBlobs[repo] = map[string]bool{}
		}
		r.repoBlobs[repo][d] = true
	}
	switch req.Method {
	case http.MethodPost:
		q := req.URL.Query()
		if d, from := q.Get("mount"), q.Get("from"); d != "" && r.repoBlobs[from][d] {
			store(d)
			w.Header().Set("Location", "/v2/"+repo+"/blobs/"+d)
			w.WriteHeader(http.StatusCreated)
			return
		}
		r.uploads++
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/u%d", repo, r.uploads))
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		d := req.URL.Query().Get("digest")
		if d != digestOf(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.blobs[d] = body
		store(d)
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: rungvxregistry ADDR")
		os.Exit(2)
	}
	r := &registry{blobs: map[string][]byte{}, repoBlobs: map[string]map[string]bool{}, manifests: map[string][]byte{}, types: map[string]string{}}
	if err := http.ListenAndServe(os.Args[1], r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
