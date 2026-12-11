//go:build ignore

// This file is not part of the oracle build. oracle/golden_gcs.go copies it
// into a temporary module with emit.go.
//
// gcsFake is a scripted in-memory Google Cloud Storage JSON API server. It
// answers the requests that cloud.google.com/go/storage sends for the
// subset runsc/checkpointgofer/gcs uses: bucket metadata, ranged media
// reads, multipart and resumable uploads, compose, move, rewrite, and
// delete. Every request adds one log line; the C# twin
// (tests/Gvx.Tests/GcsFake.cs) must answer and log identically.

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var gcsCastagnoli = crc32.MakeTable(crc32.Castagnoli)

// gcsRandPart matches the random component of ParallelWriter part names.
var gcsRandPart = regexp.MustCompile(`_[0-9a-f]{16}_part_`)

// gcsNorm replaces the random component of part names.
func gcsNorm(s string) string { return gcsRandPart.ReplaceAllString(s, "_R_part_") }

// gcsVersion matches the Go version in x-goog-api-client values.
var gcsVersion = regexp.MustCompile(`gl-go/[^ ]+`)

// gcsUUID matches invocation ids.
var gcsUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func gcsCRC(b []byte) string {
	var x [4]byte
	binary.BigEndian.PutUint32(x[:], crc32.Checksum(b, gcsCastagnoli))
	return base64.StdEncoding.EncodeToString(x[:])
}

type gcsObj struct {
	data   []byte
	gen    int64
	ctype  string
	sclass string
}

type gcsUpload struct {
	name  string
	ctype string
	data  []byte
}

// gcsFault makes requests of one op whose normalized object name contains
// sub fail with status, count times (count < 0: always).
type gcsFault struct {
	op     string
	sub    string
	status int
	count  int
}

type gcsFake struct {
	mu      sync.Mutex
	bucket  string
	battrs  string
	objs    map[string]*gcsObj
	uploads map[string]*gcsUpload
	faults  []*gcsFault
	log     []string
	nup     int
}

func newGCSFake(bucket string) *gcsFake {
	return &gcsFake{
		bucket:  bucket,
		battrs:  `{"kind":"storage#bucket","name":"` + bucket + `","storageClass":"STANDARD"}`,
		objs:    map[string]*gcsObj{},
		uploads: map[string]*gcsUpload{},
	}
}

// gcsGen is a generation that depends only on the normalized name and the
// contents, so concurrent writers get the same numbers in every run.
func gcsGen(name string, data []byte) int64 {
	h := crc32.NewIEEE()
	h.Write([]byte(gcsNorm(name)))
	h.Write([]byte{0})
	h.Write(data)
	return int64(h.Sum32()%1000000000) + 1
}

func (f *gcsFake) put(name string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objs[name] = &gcsObj{data: data, gen: gcsGen(name, data), ctype: "application/octet-stream", sclass: "STANDARD"}
}

func (f *gcsFake) fault(op, sub string, status, count int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = append(f.faults, &gcsFault{op: op, sub: sub, status: status, count: count})
}

// takeLog returns the sorted log lines and clears the log.
func (f *gcsFake) takeLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.log
	f.log = nil
	sort.Strings(l)
	return l
}

// objects returns "name len crc gen" for every object, sorted.
func (f *gcsFake) objects() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n, o := range f.objs {
		out = append(out, fmt.Sprintf("%s %d %s %d %s", gcsNorm(n), len(o.data), gcsCRC(o.data), o.gen, o.sclass))
	}
	sort.Strings(out)
	return out
}

func (o *gcsObj) json(bucket, name string) string {
	return fmt.Sprintf(`{"kind":"storage#object","name":%s,"bucket":%s,"generation":"%d","metageneration":"1","contentType":%s,"storageClass":%s,"size":"%d","crc32c":"%s"}`,
		gcsQuote(name), gcsQuote(bucket), o.gen, gcsQuote(o.ctype), gcsQuote(o.sclass), len(o.data), gcsCRC(o.data))
}

func gcsQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func gcsErrBody(status int) string {
	msg := http.StatusText(status)
	return fmt.Sprintf(`{"error":{"code":%d,"message":%s,"errors":[{"message":%s,"domain":"global","reason":"fake"}]}}`, status, gcsQuote(msg), gcsQuote(msg))
}

// gcsHeaders logs the request headers the client controls.
func gcsHeaders(h http.Header) string {
	var keys []string
	for k := range h {
		switch strings.ToLower(k) {
		case "authorization", "content-range", "range", "content-type", "x-upload-content-type",
			"x-goog-api-client", "x-goog-gcs-idempotency-token", "x-guploader-no-308", "x-goog-hash", "user-agent",
			"x-goog-user-project", "accept-encoding":
			keys = append(keys, strings.ToLower(k))
		}
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v := strings.Join(h.Values(k), ",")
		if k == "content-type" && strings.HasPrefix(v, "multipart/") {
			v = "multipart/related"
		}
		v = gcsVersion.ReplaceAllString(v, "gl-go/V")
		v = gcsUUID.ReplaceAllString(v, "UUID")
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "|")
}

// gcsQuery returns the sorted query with normalized values, without upload_id.
func gcsQuery(q url.Values) string {
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, k+"="+gcsNorm(v))
		}
	}
	return strings.Join(parts, "&")
}

// ServeHTTP answers one request and logs it.
func (f *gcsFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := r.URL.EscapedPath()
	q := r.URL.Query()
	op, name, name2 := "", "", ""
	const sp = "/storage/v1/b/"
	const up = "/upload/storage/v1/b/"
	switch {
	case strings.HasPrefix(path, up):
		rest := strings.TrimPrefix(path, up)
		if rest != url.PathEscape(f.bucket)+"/o" {
			op = "bad"
			break
		}
		switch {
		case q.Get("upload_id") != "":
			op = "chunk"
		case q.Get("uploadType") == "multipart":
			op = "multipart"
		case q.Get("uploadType") == "resumable":
			op = "resumable"
		default:
			op = "bad"
		}
		name = q.Get("name")
	case strings.HasPrefix(path, sp):
		rest := strings.TrimPrefix(path, sp)
		segs := strings.Split(rest, "/")
		for i := range segs {
			segs[i], _ = url.PathUnescape(segs[i])
		}
		switch {
		case len(segs) == 1 && r.Method == "GET":
			op = "bucket"
		case len(segs) == 3 && segs[1] == "o" && r.Method == "GET" && q.Get("alt") == "media":
			op, name = "media", segs[2]
		case len(segs) == 3 && segs[1] == "o" && r.Method == "DELETE":
			op, name = "delete", segs[2]
		case len(segs) == 4 && segs[1] == "o" && segs[3] == "compose" && r.Method == "POST":
			op, name = "compose", segs[2]
		case len(segs) == 6 && segs[1] == "o" && segs[3] == "moveTo" && segs[4] == "o" && r.Method == "POST":
			op, name, name2 = "move", segs[2], segs[5]
		case len(segs) == 8 && segs[1] == "o" && segs[3] == "rewriteTo" && segs[4] == "b" && segs[6] == "o" && r.Method == "POST":
			op, name, name2 = "rewrite", segs[2], segs[7]
		default:
			op = "bad"
		}
		if segs[0] != f.bucket {
			op = "nobucket"
		}
	default:
		op = "bad"
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	line := fmt.Sprintf("%s %s %s %s q=%s h=%s", op, r.Method, gcsNorm(name), gcsNorm(name2), gcsQuery(q), gcsHeaders(r.Header))
	status, rbody, rh, bdesc := f.serve(op, name, name2, q, r.Header, body)
	rdesc := gcsNorm(rbody)
	if op == "media" && status/100 == 2 {
		rdesc = fmt.Sprintf("len=%d;crc=%s", len(rbody), gcsCRC([]byte(rbody)))
	}
	var rhk []string
	for k, v := range rh {
		if k != "Location" {
			rhk = append(rhk, k+"="+v)
		}
	}
	sort.Strings(rhk)
	f.log = append(f.log, fmt.Sprintf("%s b=%s -> %d %s %s", line, bdesc, status, strings.Join(rhk, "|"), rdesc))
	for k, v := range rh {
		if k == "Location" {
			v = "http://" + r.Host + v
		}
		w.Header().Set(k, v)
	}
	if rbody != "" {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		if op == "media" && status/100 == 2 {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(rbody)))
	w.WriteHeader(status)
	io.WriteString(w, rbody)
}

func (f *gcsFake) takeFault(op, name string) int {
	for _, ft := range f.faults {
		if ft.op == op && strings.Contains(gcsNorm(name), ft.sub) && ft.count != 0 {
			if ft.count > 0 {
				ft.count--
			}
			return ft.status
		}
	}
	return 0
}

// serve returns the status, body, extra headers, and the logged body summary.
// Media response bodies are summarized in the log through the
// content-range header, and logged as their length and checksum.
func (f *gcsFake) serve(op, name, name2 string, q url.Values, h http.Header, body []byte) (int, string, map[string]string, string) {
	bdesc := gcsBodyDesc(h, body)
	if st := f.takeFault(op, name); st != 0 {
		return st, gcsErrBody(st), nil, bdesc
	}
	switch op {
	case "bucket":
		return 200, f.battrs, nil, bdesc
	case "media":
		o := f.objs[name]
		if o == nil {
			return 404, gcsErrBody(404), nil, bdesc
		}
		if g := q.Get("generation"); g != "" && g != strconv.FormatInt(o.gen, 10) {
			return 404, gcsErrBody(404), nil, bdesc
		}
		rh := map[string]string{
			"X-Goog-Generation":     strconv.FormatInt(o.gen, 10),
			"X-Goog-Metageneration": "1",
		}
		rg := h.Get("Range")
		if rg == "" {
			rh["X-Goog-Hash"] = "crc32c=" + gcsCRC(o.data)
			return 200, string(o.data), rh, bdesc
		}
		var start, end int64
		if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &start, &end); err != nil {
			return 400, gcsErrBody(400), nil, bdesc
		}
		size := int64(len(o.data))
		if start >= size {
			return 416, gcsErrBody(416), nil, bdesc
		}
		end = min(end, size-1)
		rh["Content-Range"] = fmt.Sprintf("bytes %d-%d/%d", start, end, size)
		return 206, string(o.data[start : end+1]), rh, bdesc
	case "delete":
		o := f.objs[name]
		if o == nil || (q.Get("generation") != "" && q.Get("generation") != strconv.FormatInt(o.gen, 10)) {
			return 404, gcsErrBody(404), nil, bdesc
		}
		delete(f.objs, name)
		return 204, "", nil, bdesc
	case "multipart":
		meta, ctype, media, ok := gcsMultipart(h, body)
		if !ok {
			return 400, gcsErrBody(400), nil, bdesc
		}
		return f.create(name, meta, ctype, media, bdesc)
	case "resumable":
		f.nup++
		id := fmt.Sprintf("U%d", f.nup)
		f.uploads[id] = &gcsUpload{name: name, ctype: h.Get("X-Upload-Content-Type")}
		return 200, "", map[string]string{"Location": "/upload/storage/v1/b/" + url.PathEscape(f.bucket) + "/o?name=" + url.QueryEscape(name) + "&uploadType=resumable&upload_id=" + id}, bdesc
	case "chunk":
		u := f.uploads[q.Get("upload_id")]
		if u == nil {
			return 404, gcsErrBody(404), nil, bdesc
		}
		var a, b, total int64
		cr := h.Get("Content-Range")
		final := false
		switch {
		case strings.HasPrefix(cr, "bytes */"):
			if _, err := fmt.Sscanf(cr, "bytes */%d", &total); err != nil {
				return 400, gcsErrBody(400), nil, bdesc
			}
			a, b = total, total-1
			final = true
		case strings.HasSuffix(cr, "/*"):
			if _, err := fmt.Sscanf(cr, "bytes %d-%d/*", &a, &b); err != nil {
				return 400, gcsErrBody(400), nil, bdesc
			}
		default:
			if _, err := fmt.Sscanf(cr, "bytes %d-%d/%d", &a, &b, &total); err != nil {
				return 400, gcsErrBody(400), nil, bdesc
			}
			final = true
		}
		if a != int64(len(u.data)) || b-a+1 != int64(len(body)) {
			return 400, gcsErrBody(400), nil, bdesc
		}
		u.data = append(u.data, body...)
		if !final {
			return 200, "", map[string]string{"X-Http-Status-Code-Override": "308", "Range": fmt.Sprintf("bytes=0-%d", len(u.data)-1)}, bdesc
		}
		if total != int64(len(u.data)) {
			return 400, gcsErrBody(400), nil, bdesc
		}
		delete(f.uploads, q.Get("upload_id"))
		return f.create(u.name, "", u.ctype, u.data, bdesc)
	case "compose":
		var req struct {
			Destination struct {
				ContentType  string `json:"contentType"`
				StorageClass string `json:"storageClass"`
			} `json:"destination"`
			SourceObjects []struct {
				Name       string `json:"name"`
				Generation string `json:"generation"`
			} `json:"sourceObjects"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			return 400, gcsErrBody(400), nil, bdesc
		}
		var data []byte
		sclass := "STANDARD"
		for i, s := range req.SourceObjects {
			o := f.objs[s.Name]
			if o == nil || (s.Generation != "" && s.Generation != strconv.FormatInt(o.gen, 10)) {
				return 404, gcsErrBody(404), nil, bdesc
			}
			if i == 0 {
				sclass = o.sclass
			}
			data = append(data, o.data...)
		}
		o := &gcsObj{data: data, gen: gcsGen(name, data), ctype: req.Destination.ContentType, sclass: sclass}
		f.objs[name] = o
		return 200, o.json(f.bucket, name), nil, bdesc
	case "move":
		o := f.objs[name]
		if o == nil {
			return 404, gcsErrBody(404), nil, bdesc
		}
		delete(f.objs, name)
		n := &gcsObj{data: o.data, gen: gcsGen(name2, o.data), ctype: o.ctype, sclass: o.sclass}
		f.objs[name2] = n
		return 200, n.json(f.bucket, name2), nil, bdesc
	case "rewrite":
		o := f.objs[name]
		if o == nil || (q.Get("sourceGeneration") != "" && q.Get("sourceGeneration") != strconv.FormatInt(o.gen, 10)) {
			return 404, gcsErrBody(404), nil, bdesc
		}
		var attrs struct {
			ContentType  string `json:"contentType"`
			StorageClass string `json:"storageClass"`
		}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &attrs); err != nil {
				return 400, gcsErrBody(400), nil, bdesc
			}
		}
		n := &gcsObj{data: o.data, gen: gcsGen(name2, o.data), ctype: attrs.ContentType, sclass: attrs.StorageClass}
		if n.sclass == "" {
			n.sclass = o.sclass
		}
		f.objs[name2] = n
		return 200, fmt.Sprintf(`{"kind":"storage#rewriteResponse","totalBytesRewritten":"%d","objectSize":"%d","done":true,"resource":%s}`, len(o.data), len(o.data), n.json(f.bucket, name2)), nil, bdesc
	case "nobucket":
		return 404, gcsErrBody(404), nil, bdesc
	}
	return 400, gcsErrBody(400), nil, bdesc
}

func (f *gcsFake) create(name, meta, ctype string, data []byte, bdesc string) (int, string, map[string]string, string) {
	sclass := "STANDARD"
	if meta != "" {
		var m struct {
			StorageClass string `json:"storageClass"`
		}
		if err := json.Unmarshal([]byte(meta), &m); err == nil && m.StorageClass != "" {
			sclass = m.StorageClass
		}
	}
	o := &gcsObj{data: data, gen: gcsGen(name, data), ctype: ctype, sclass: sclass}
	f.objs[name] = o
	return 200, o.json(f.bucket, name), nil, bdesc
}

// gcsMultipart splits a multipart/related upload body.
func gcsMultipart(h http.Header, body []byte) (meta, ctype string, media []byte, ok bool) {
	_, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return "", "", nil, false
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	p1, err := mr.NextPart()
	if err != nil {
		return "", "", nil, false
	}
	mb, _ := io.ReadAll(p1)
	p2, err := mr.NextPart()
	if err != nil {
		return "", "", nil, false
	}
	media, _ = io.ReadAll(p2)
	if _, err := mr.NextPart(); err != io.EOF {
		return "", "", nil, false
	}
	return string(mb), p2.Header.Get("Content-Type"), media, true
}

// gcsBodyDesc summarizes a request body: JSON as sent, multipart uploads as
// their metadata part, media type, length, and checksum, and other bodies as
// length and checksum.
func gcsBodyDesc(h http.Header, body []byte) string {
	ct := h.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "multipart/"):
		meta, mct, media, ok := gcsMultipart(h, body)
		if !ok {
			return "badmultipart"
		}
		return fmt.Sprintf("meta=%s;type=%s;len=%d;crc=%s", gcsNorm(strings.TrimSpace(meta)), mct, len(media), gcsCRC(media))
	case strings.HasPrefix(ct, "application/json"):
		return "json=" + gcsNorm(strings.TrimSpace(string(body)))
	case len(body) == 0:
		return "-"
	default:
		return fmt.Sprintf("len=%d;crc=%s", len(body), gcsCRC(body))
	}
}
