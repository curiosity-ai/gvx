//go:build ignore

// This file is not part of the oracle build. oracle/golden_webhook.go copies
// it into a temporary main package next to shadow copies of
// webhook/pkg/injector and github.com/mattbaird/jsonpatch, whose diff walks
// map keys in sorted order instead of Go's random map order. The binary runs
// in a directory that holds the test certificates, because the injector
// reads them in init.
//
// admission.jsonl holds one line per corpus request: the body, the shadow
// handler's status and response (or "panic"), after checking that the real
// injector.Admit gives the same response up to the order of patch
// operations. http.txt holds raw HTTP/1.1 exchanges with a real TLS
// http.Server serving the handler, with the Date header normalized.
// client.txt holds the requests CreateConfiguration sends through client-go
// and the errors it returns for scripted API server replies.

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/webhook/pkg/injector"
)

// sortedKeys orders the keys of a decoded JSON object for the shadow diff.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type admCase struct {
	name string
	body string
}

const minimalPod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"default"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}`

// esc turns %u into a JSON \u escape, so corpus sources stay ASCII.
func esc(s string) string { return strings.ReplaceAll(s, "%u", "\\u") }

// review wraps a pod object in an AdmissionReview for pods.
func review(obj string) string {
	return `{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1beta1","request":{"uid":"u-1","kind":{"group":"","version":"v1","kind":"Pod"},"resource":{"group":"","version":"v1","resource":"pods"},"namespace":"default","operation":"CREATE","userInfo":{"username":"admin"},"object":` + obj + `}}`
}

func podWithSpec(spec string) string {
	return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"default"},"spec":` + spec + `}`
}

func resourcesPod(qs []string) string {
	var b strings.Builder
	for i, q := range qs {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"c%d","image":"i","resources":{"limits":{"cpu":%s,"memory":%s},"requests":{"cpu":%s}}}`, i, q, q, q)
	}
	return podWithSpec(`{"containers":[` + b.String() + `]}`)
}

func corpus() []admCase {
	var cs []admCase
	add := func(name, body string) { cs = append(cs, admCase{name, body}) }

	add("minimal", review(minimalPod))
	add("runtime-class-set", review(podWithSpec(`{"runtimeClassName":"gvisor","containers":[{"name":"c","image":"busybox"}]}`)))
	add("runtime-class-other", review(podWithSpec(`{"runtimeClassName":"runc","containers":[{"name":"c","image":"busybox"}]}`)))
	add("runtime-class-null", review(podWithSpec(`{"runtimeClassName":null,"containers":[]}`)))
	add("selinux", review(podWithSpec(`{"securityContext":{"runAsUser":1000,"seLinuxOptions":{"user":"u","role":"r","type":"t","level":"s0"}},"containers":[{"name":"a","image":"x","securityContext":{"privileged":true,"seLinuxOptions":{"level":"s0:c1"}}},{"name":"b","image":"y","securityContext":{"seLinuxOptions":{}}},{"name":"c","image":"z"}],"initContainers":[{"name":"i","image":"w","securityContext":{"seLinuxOptions":{"type":"spc_t"}}}]}`)))
	add("selinux-null", review(podWithSpec(`{"securityContext":{"seLinuxOptions":null},"containers":[{"name":"a","securityContext":null}]}`)))

	// Resource quantities in many spellings, one per container.
	quantities := [][]string{
		{`"100m"`, `"0.1"`, `"1000m"`, `"1"`, `"1.0"`, `"+1"`, `"-1"`, `"007"`, `"0"`, `"-0"`, `"0.0"`},
		{`"1Gi"`, `"1024Mi"`, `"1.5Gi"`, `"0.5Mi"`, `"1025Ki"`, `"8Ki"`, `"1Ei"`, `"9Ei"`, `"0.5Ki"`, `"1023"`, `"1024"`, `"0Ki"`, `"-1Ki"`, `"-2048Ki"`},
		{`"1e3"`, `"1E3"`, `"1e-12"`, `"1.5e3"`, `"1e+3"`, `"100e-3"`, `"1e0"`, `"12e6"`, `"1e30"`, `"1e-3"`},
		{`"12345678901234567890"`, `"123456789012345678"`, `"1234567890123456789"`, `"9223372036854775807"`, `"9223372036854775808"`, `"1n"`, `"0.0000000001"`, `"1.5n"`, `"0.1n"`, `"1u"`, `"1000E"`, `"1000P"`, `"1k"`, `"1000k"`, `"1M"`, `"1T"`, `"1P"`, `"1E"`},
		{`"1."`, `".5"`, `"."`, `" 2 "`, `"1Ki "`, `1.5`, `2`, `0`, `-3`, `1e3`, `null`, `"1.234567890123456789"`, `"5.0000000001"`, `"1.000"`, `"1500m"`, `"1100Mi"`},
	}
	for i, qs := range quantities {
		add(fmt.Sprintf("quantities-%d", i), review(resourcesPod(qs)))
	}
	// Each invalid quantity fails the pod decode on its own.
	for i, q := range []string{`"1 Ki"`, `"abc"`, `"1i"`, `"1ki"`, `""`, `"1e"`, `"1e3.5"`, `"--1"`, `"1Mi1"`, `true`, `{}`, `[]`, esc(`"1%u0030"`), `"1e99999999999999999999"`} {
		add(fmt.Sprintf("quantity-bad-%d", i), review(resourcesPod([]string{q})))
	}
	add("overhead-and-emptydir", review(podWithSpec(`{"overhead":{"cpu":"250m","memory":"120Mi"},"volumes":[{"name":"v","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}},{"name":"w","emptyDir":{"sizeLimit":null}},{"name":"x","emptyDir":{}}],"containers":[{"name":"c","image":"i","volumeMounts":[{"name":"v","mountPath":"/v"}]}]}`)))

	// Metadata: labels, annotations, timestamps, owner references.
	add("metadata-full", review(esc(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","generateName":"p-","namespace":"ns","uid":"abc","resourceVersion":"12","generation":3,"creationTimestamp":"2024-01-02T03:04:05Z","deletionTimestamp":"2024-01-02T03:04:05.123456+05:30","deletionGracePeriodSeconds":30,"labels":{"app":"web","z":"1","a":"2"},"annotations":{"a/b":"1","a~b":"2","<x>&":"3","%u00e9":"4","k":"%u2028<>&"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"rs","uid":"u","controller":true,"blockOwnerDeletion":true}],"finalizers":["f1","f2"],"managedFields":[{"manager":"m","operation":"Update","apiVersion":"v1","time":"2024-01-02T03:04:05Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata": {"f:labels" : {}}}}]},"spec":{"containers":[{"name":"c","image":"i"}]}}`)))
	add("metadata-empty-maps", review(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{},"annotations":null,"finalizers":[],"creationTimestamp":null},"spec":{"containers":[]},"status":{}}`))
	add("annotation-quote-key", review(`{"metadata":{"annotations":{"a\"b":"1"}},"spec":{}}`))
	add("annotation-backslash-key", review(`{"metadata":{"annotations":{"a\\b":"1"}},"spec":{}}`))
	add("annotation-newline-key", review(`{"metadata":{"annotations":{"a\nb":"1"}},"spec":{}}`))
	add("annotation-tab-value", review(`{"metadata":{"annotations":{"a":"x\ty\u0001"}},"spec":{}}`))
	for i, ts := range []string{`"2024-01-02T03:04:05+01:00"`, `"2024-01-02T03:04:05.999999999Z"`, `"2024-01-02T03:04:05,5Z"`, `"2024-01-02T3:04:05Z"`, `"0001-01-01T00:00:00Z"`, `"0001-01-01T00:00:00+01:00"`, `"0001-01-01T00:00:00.5Z"`, `"2024-02-29T23:59:59-23:59"`, `"9999-12-31T23:59:59-01:00"`, `"2024-01-02 03:04:05Z"`, `"2023-02-29T00:00:00Z"`, `"2024-01-02T03:04:05"`, `"2024-01-02T03:04:05z"`, `"2024-01-02t03:04:05Z"`, `1`, `"2024-01-02T03:04:60Z"`, `"2024-01-02T24:00:00Z"`, `"2024-01-02T03:04:05.1234567890Z"`, `"2024-01-02T03:04:05+24:00"`, `"2024-01-02T03:04:05+0100"`} {
		add(fmt.Sprintf("timestamp-%d", i), review(`{"metadata":{"name":"p","creationTimestamp":`+ts+`},"spec":{}}`))
	}

	// Probes with IntOrString ports.
	add("probes", review(podWithSpec(`{"containers":[{"name":"c","image":"i","livenessProbe":{"httpGet":{"path":"/h","port":8080,"scheme":"HTTP"},"initialDelaySeconds":5},"readinessProbe":{"tcpSocket":{"port":"http"}},"startupProbe":{"exec":{"command":["true"]},"failureThreshold":30},"lifecycle":{"preStop":{"httpGet":{"port":null}}},"ports":[{"containerPort":80,"protocol":"TCP"},{"name":"h","containerPort":443}]}]}`)))
	for i, p := range []string{`1.5`, `"8080"`, `2147483648`, `-1`, `true`, `{}`, esc(`"%u0068"`)} {
		add(fmt.Sprintf("port-%d", i), review(podWithSpec(`{"containers":[{"name":"c","livenessProbe":{"httpGet":{"port":`+p+`}}}]}`)))
	}

	// Integer fields.
	for i, n := range []string{`30`, `30.0`, `"30"`, `1e2`, `9223372036854775807`, `9223372036854775808`, `-0`, `-9223372036854775808`, `null`, `true`} {
		add(fmt.Sprintf("int64-%d", i), review(podWithSpec(`{"terminationGracePeriodSeconds":`+n+`,"containers":[]}`)))
	}
	for i, n := range []string{`2147483647`, `2147483648`, `-2147483649`, `1.0`, `0`} {
		add(fmt.Sprintf("int32-%d", i), review(podWithSpec(`{"priority":`+n+`,"containers":[]}`)))
	}
	for i, b := range []string{`true`, `false`, `"true"`, `1`, `null`} {
		add(fmt.Sprintf("bool-%d", i), review(podWithSpec(`{"hostNetwork":`+b+`,"containers":[]}`)))
	}
	add("string-type-errors", review(podWithSpec(`{"nodeName":1,"containers":[]}`)))
	add("array-for-object", review(podWithSpec(`[]`)))
	add("object-for-array", review(podWithSpec(`{"containers":{}}`)))
	add("null-everywhere", review(`{"apiVersion":null,"kind":null,"metadata":null,"spec":null,"status":null}`))

	// Unknown fields, nested arrays, and numbers jsonpatch must carry.
	add("unknown-fields", review(`{"apiVersion":"v1","kind":"Pod","extra":{"x":[1,2.5,1e3,"s",true,null,{"y":{}}]},"metadata":{"name":"p","unknownMeta":1},"spec":{"containers":[{"name":"c","bogus":[[]]}],"unknownSpec":null}}`))
	add("unknown-huge-number", review(`{"metadata":{"name":"p"},"spec":{},"x":1e400}`))
	add("unknown-big-number", review(`{"metadata":{"name":"p"},"spec":{},"x":123456789012345678901234567890,"y":1e21,"z":1e20,"w":0.000001,"v":0.0000001,"u":-0}`))
	add("unknown-weird-keys", review(esc(`{"metadata":{"name":"p"},"spec":{},"a/b~c":1,"<&>":2,"a\\b":3,"%u00e9":4,"%u2028":5,"a\\u0041":6,"":7,"~":{"/":8}}`)))
	add("unknown-quote-key", review(`{"metadata":{"name":"p"},"spec":{},"a\"b":1}`))
	add("unknown-newline-key", review(`{"metadata":{"name":"p"},"spec":{},"a\nb":1}`))
	add("unknown-backslash-end-key", review(`{"metadata":{"name":"p"},"spec":{},"a\\":1}`))
	add("folded-numbers", review(esc(`{"Spec":{"terminationGracePeriodSeconds":9223372036854775807,"priority":-5,"activeDeadlineSeconds":123456789012345678,"hostname":"<&>"},"Metadata":{"generation":-0,"name":"%u00e9"}}`)))
	add("float-annotations-unchanged", review(`{"metadata":{"name":"p","generation":1.0},"spec":{}}`))
	add("array-length-change", review(podWithSpec(`{"containers":[{"name":"c","image":"i","args":["a","b"],"env":[{"name":"E","value":"v"},{"name":"F","value":""}],"volumeDevices":[]}],"tolerations":[{"key":"k","operator":"Exists","effect":"NoSchedule","tolerationSeconds":null}]}`)))
	add("env-valuefrom", review(podWithSpec(`{"containers":[{"name":"c","env":[{"name":"A","valueFrom":{"resourceFieldRef":{"resource":"limits.cpu","divisor":"1m"}}},{"name":"B","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}]}]}`)))
	add("case-insensitive-keys", review(`{"APIVERSION":"v1","Kind":"Pod","METADATA":{"NAME":"p","Labels":{"A":"b"}},"Spec":{"Containers":[{"NAME":"c","IMAGE":"i"}],"RUNTIMECLASSNAME":"x"}}`))
	add("duplicate-keys", review(`{"metadata":{"name":"a","name":"b","labels":{"x":"1"},"labels":{"y":"2"}},"spec":{"containers":[{"name":"a","image":"x"}],"containers":[{"name":"b"}],"securityContext":{"runAsUser":1},"securityContext":{"runAsGroup":2}}}`))
	add("status", review(`{"metadata":{"name":"p"},"spec":{},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","lastProbeTime":null,"lastTransitionTime":"2024-01-01T00:00:00Z"}],"podIP":"10.0.0.1","podIPs":[{"ip":"10.0.0.1"}],"startTime":"2024-01-01T00:00:00Z","containerStatuses":[{"name":"c","state":{"running":{"startedAt":"2024-01-01T00:00:00Z"}},"lastState":{},"ready":true,"restartCount":0,"image":"i","imageID":"","started":true,"allocatedResources":{"cpu":"0.5"}}],"qosClass":"BestEffort"}}`))
	add("invalid-utf8", review("{\"metadata\":{\"name\":\"p\xff\",\"labels\":{\"k\xfe\":\"v\xc3\"}},\"spec\":{}}"))
	add("escapes-and-space", review("{ \"metadata\" : {\n\t\"name\" : \"\\u0070\\ud83d\\ude00\\ud800\" , \"annotations\":{\"\\/\":\"\\b\\f\\n\\r\\t\\\"\\\\\"}} ,\r\n \"spec\": { } }"))
	add("whitespace-object", review(" \n"+minimalPod+" \t"))

	// Requests that are not pods, or not reviews.
	add("wrong-resource", strings.Replace(review(minimalPod), `"resource":{"group":"","version":"v1","resource":"pods"}`, `"resource":{"group":"apps","version":"v1","resource":"deployments"}`, 1))
	add("wrong-resource-version", strings.Replace(review(minimalPod), `"version":"v1","resource":"pods"`, `"version":"v2","resource":"pods"`, 1))
	add("object-null", review(`null`))
	add("object-missing", `{"request":{"uid":"u","resource":{"version":"v1","resource":"pods"},"name":"n","namespace":"s"}}`)
	add("object-string", review(`"pod"`))
	add("object-array", review(`[]`))
	add("object-number", review(`12`))
	add("request-missing", `{"kind":"AdmissionReview"}`)
	add("request-null", `{"request":null}`)
	add("body-empty", ``)
	add("body-space", " \n")
	add("body-null", `null`)
	add("body-array", `[]`)
	add("body-string", `"x"`)
	add("body-invalid", `{"request":`)
	add("body-trailing-garbage", review(minimalPod)+` }garbage{`)
	add("body-two-values", review(minimalPod)+review(minimalPod))
	add("body-type-error", `{"request":{"uid":5}}`)
	add("body-bad-utf8-escape", `{"request":{"uid":"\ud800x","resource":{"version":"v1","resource":"pods"},"object":{}}}`)
	add("review-full", `{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1beta1","request":{"uid":"705ab4f5-6393-11e8-b7cc-42010a800002","kind":{"group":"","version":"v1","kind":"Pod"},"resource":{"group":"","version":"v1","resource":"pods"},"subResource":"","requestKind":{"group":"","version":"v1","kind":"Pod"},"requestResource":{"group":"","version":"v1","resource":"pods"},"requestSubResource":"status","name":"my-pod","namespace":"my-ns","operation":"CREATE","userInfo":{"username":"admin","uid":"014fbff9a07c","groups":["system:authenticated","my-admin-group"],"extra":{"some-key":["some-value1","some-value2"],"a":null,"b":[]}},"object":`+minimalPod+`,"oldObject":{ "x" : [ 1 , 2 ] },"dryRun":false,"options":{"apiVersion":"meta.k8s.io/v1","kind":"CreateOptions"}},"response":{"uid":"old","allowed":false}}`)
	add("review-html-in-raw", review(esc(`{"metadata":{"name":"<p>&amp;","annotations":{"x":"%u003c"}},"spec":{}}`)))
	add("review-raw-escapes", esc(`{"request":{"resource":{"version":"v1","resource":"pods"},"object":{"metadata":{"name":"%u0041%u2028"}},"oldObject":"%u00e9%ud83d%ude00"}}`))
	add("review-raw-bad-utf8", "{\"request\":{\"resource\":{\"version\":\"v1\",\"resource\":\"pods\"},\"object\":{\"metadata\":{\"name\":\"a\xffb\"}},\"oldObject\":[\"\xc3\"]}}")
	add("review-dryrun-null", `{"request":{"resource":{"version":"v1","resource":"pods"},"dryRun":null,"object":{}}}`)
	add("object-empty", review(`{}`))

	// A pod large enough that the response passes the 2048-byte buffer.
	var big strings.Builder
	big.WriteString(`{"metadata":{"name":"big","annotations":{`)
	for i := 0; i < 60; i++ {
		if i > 0 {
			big.WriteString(",")
		}
		fmt.Fprintf(&big, `"key-%02d":"value-%02d-padding-padding"`, i, i)
	}
	big.WriteString(`}},"spec":{"containers":[{"name":"c","image":"i"}]}}`)
	add("big", review(big.String()))
	return cs
}

// call runs a handler on one request body and returns the status, the body,
// and whether the handler panicked.
func call(h func(http.ResponseWriter, *http.Request), body string) (status int, resp []byte, panicked bool) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		h(rec, req)
	}()
	return rec.Code, rec.Body.Bytes(), panicked
}

// samePatchSet reports whether two responses are equal up to the order of
// their JSON patch operations.
func samePatchSet(a, b []byte) (bool, error) {
	if bytes.Equal(a, b) {
		return true, nil
	}
	var ra, rb map[string]interface{}
	if err := json.Unmarshal(a, &ra); err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &rb); err != nil {
		return false, err
	}
	pa, pb := patchOf(ra), patchOf(rb)
	if pa == nil || pb == nil {
		return false, nil
	}
	var oa, ob []json.RawMessage
	if err := json.Unmarshal(pa, &oa); err != nil {
		return false, err
	}
	if err := json.Unmarshal(pb, &ob); err != nil {
		return false, err
	}
	sa, sb := make([]string, len(oa)), make([]string, len(ob))
	for i := range oa {
		sa[i] = string(oa[i])
	}
	for i := range ob {
		sb[i] = string(ob[i])
	}
	sort.Strings(sa)
	sort.Strings(sb)
	return reflect.DeepEqual(sa, sb) && reflect.DeepEqual(ra, rb), nil
}

// patchOf decodes and clears the base64 patch of a review response.
func patchOf(r map[string]interface{}) []byte {
	resp, ok := r["response"].(map[string]interface{})
	if !ok {
		return nil
	}
	s, ok := resp["patch"].(string)
	if !ok {
		return nil
	}
	delete(resp, "patch")
	p, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return p
}

func writeAdmission(out string) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, c := range corpus() {
		status, resp, panicked := call(Admit, c.body)
		// The real handler differs at most in patch order. Several runs give
		// several map orders.
		for i := 0; i < 5; i++ {
			rs, rr, rp := call(injector.Admit, c.body)
			if rs != status || rp != panicked {
				return fmt.Errorf("%s: real handler status %d panic %v, shadow %d %v", c.name, rs, rp, status, panicked)
			}
			same, err := samePatchSet(rr, resp)
			if err != nil {
				return fmt.Errorf("%s: %v", c.name, err)
			}
			if !same {
				return fmt.Errorf("%s: real handler response differs beyond patch order:\n%s\n%s", c.name, rr, resp)
			}
		}
		line := map[string]interface{}{
			"name":   c.name,
			"body":   base64.StdEncoding.EncodeToString([]byte(c.body)),
			"status": status,
		}
		if panicked {
			line["panic"] = true
		} else {
			line["resp"] = base64.StdEncoding.EncodeToString(resp)
		}
		b, err := json.Marshal(line)
		if err != nil {
			return err
		}
		w.Write(b)
		w.WriteString("\n")
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

var dateLine = regexp.MustCompile(`(?m)^Date: .*\r$`)

// writeHTTP serves the shadow handler as cli.startWebhookHTTPS does, over
// TLS on a loopback port, and records raw HTTP/1.1 exchanges.
func writeHTTP(out string) error {
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { Admit(w, r) }))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{TLSConfig: GetTLSConfig(), Handler: mux, ErrorLog: nil}
	go server.ServeTLS(ln, "", "")
	defer server.Close()

	byName := map[string]string{}
	for _, c := range corpus() {
		byName[c.name] = c.body
	}
	post := func(path, body string, extra string) string {
		return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: webhook\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s", path, extra, len(body), body)
	}
	chunked := func(body string) string {
		var b strings.Builder
		b.WriteString("POST /mutate HTTP/1.1\r\nHost: webhook\r\nTransfer-Encoding: chunked\r\n\r\n")
		for len(body) > 0 {
			n := min(len(body), 100)
			fmt.Fprintf(&b, "%x\r\n%s\r\n", n, body[:n])
			body = body[n:]
		}
		b.WriteString("0\r\n\r\n")
		return b.String()
	}
	exchanges := []struct {
		name string
		reqs []string
	}{
		{"post-minimal", []string{post("/", byName["minimal"], "")}},
		{"post-any-path", []string{post("/some/path?x=1", byName["wrong-resource"], "")}},
		{"post-chunked", []string{chunked(byName["selinux"])}},
		{"post-big", []string{post("/", byName["big"], "")}},
		{"get-empty", []string{"GET / HTTP/1.1\r\nHost: webhook\r\n\r\n"}},
		{"post-invalid", []string{post("/", byName["body-invalid"], "")}},
		{"keep-alive", []string{post("/", byName["minimal"], ""), post("/", byName["object-null"], "Connection: close\r\n")}},
		{"http10", []string{"POST / HTTP/1.0\r\nContent-Length: " + fmt.Sprint(len(byName["minimal"])) + "\r\n\r\n" + byName["minimal"]}},
		{"panic", []string{post("/", byName["request-missing"], "")}},
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, ex := range exchanges {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			return err
		}
		for _, r := range ex.reqs {
			if _, err := conn.Write([]byte(r)); err != nil {
				return err
			}
		}
		// Read until the server closes or the expected responses arrived.
		var resp bytes.Buffer
		br := bufio.NewReader(conn)
		for range ex.reqs {
			r, err := http.ReadResponse(br, nil)
			if err != nil {
				fmt.Fprintf(&resp, "<error: %v>\n", strings.TrimPrefix(err.Error(), "unexpected "))
				break
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			fmt.Fprintf(&resp, "%s %s\n", r.Proto, r.Status)
			keys := make([]string, 0, len(r.Header))
			for k := range r.Header {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v := strings.Join(r.Header[k], ",")
				if k == "Date" {
					v = "<date>"
				}
				fmt.Fprintf(&resp, "%s: %s\n", k, v)
			}
			fmt.Fprintf(&resp, "TransferEncoding: %v\nContentLength: %d\nClose: %v\nBody: %s\n", r.TransferEncoding, r.ContentLength, r.Close, base64.StdEncoding.EncodeToString(b))
		}
		conn.Close()
		fmt.Fprintf(w, "== %s\n%s", ex.name, resp.String())
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

// clientReply is one scripted API server reply.
type clientReply struct {
	status int
	ctype  string
	body   []byte
	retry  string
}

// protoStatus encodes a metav1.Status as the API server's protobuf body.
func protoStatus(st *metav1.Status) []byte {
	info, ok := runtime.SerializerInfoForMediaType(scheme.Codecs.SupportedMediaTypes(), runtime.ContentTypeProtobuf)
	if !ok {
		panic("no protobuf serializer")
	}
	b, err := runtime.Encode(scheme.Codecs.EncoderForVersion(info.Serializer, schema.GroupVersion{Version: "v1"}), st)
	if err != nil {
		panic(err)
	}
	return b
}

// writeClient records CreateConfiguration against scripted API servers.
// Each case prints the requests the server saw, the replies it gave, and
// the error CreateConfiguration returned.
func writeClient(out string) error {
	j := func(s string) []byte { return []byte(s) }
	cases := []struct {
		name    string
		replies []clientReply
	}{
		{"created", []clientReply{{201, "application/json", j(`{"kind":"MutatingWebhookConfiguration","apiVersion":"admissionregistration.k8s.io/v1beta1","metadata":{"name":"gvisor-injection-admission-webhook"}}`), ""}}},
		{"already-exists", []clientReply{{409, "application/json", j(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"mutatingwebhookconfigurations.admissionregistration.k8s.io \"gvisor-injection-admission-webhook\" already exists","reason":"AlreadyExists","details":{"name":"gvisor-injection-admission-webhook","group":"admissionregistration.k8s.io","kind":"mutatingwebhookconfigurations"},"code":409}`), ""}}},
		{"forbidden", []clientReply{{403, "application/json", j(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"mutatingwebhookconfigurations.admissionregistration.k8s.io is forbidden: User \"system:serviceaccount:e2e:default\" cannot create resource","reason":"Forbidden","details":{"group":"admissionregistration.k8s.io","kind":"mutatingwebhookconfigurations"},"code":403}`), ""}}},
		{"not-found-text", []clientReply{{404, "text/plain; charset=utf-8", j("404 page not found\n"), ""}}},
		{"conflict-text", []clientReply{{409, "text/plain", j("conflict"), ""}}},
		{"server-error-status", []clientReply{{500, "application/json", j(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"etcd is down","reason":"InternalError","code":500}`), ""}}},
		{"bad-request-empty", []clientReply{{400, "", nil, ""}}},
		{"already-exists-proto", []clientReply{{409, "application/vnd.kubernetes.protobuf", protoStatus(&metav1.Status{Status: metav1.StatusFailure, Message: "already there", Reason: metav1.StatusReasonAlreadyExists, Code: 409}), ""}}},
		{"forbidden-proto", []clientReply{{403, "application/vnd.kubernetes.protobuf", protoStatus(&metav1.Status{Status: metav1.StatusFailure, Message: "no <access> & \xc3\xa9", Reason: metav1.StatusReasonForbidden, Code: 403}), ""}}},
		{"status-success-kind", []clientReply{{500, "application/json", j(`{"kind":"Status","apiVersion":"v1","status":"Success","message":"odd"}`), ""}}},
		{"status-other-kind", []clientReply{{422, "application/json", j(`{"kind":"Pod","apiVersion":"v1"}`), ""}}},
		{"server-error-text", []clientReply{{502, "text/html", j(" <html>bad gateway</html> "), ""}}},
		{"unauthorized-json-invalid", []clientReply{{401, "application/json", j(`{"kind":`), ""}}},
		{"retry-after", []clientReply{{503, "text/plain", j("busy"), "0"}, {429, "", nil, "0"}, {201, "application/json", j(`{"kind":"MutatingWebhookConfiguration","apiVersion":"admissionregistration.k8s.io/v1beta1"}`), ""}}},
		{"created-empty", []clientReply{{201, "application/json", nil, ""}}},
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, c := range cases {
		var got bytes.Buffer
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(&got, "%s %s\n", r.Method, r.URL.RequestURI())
			for _, k := range []string{"Accept", "Authorization", "Content-Type", "User-Agent"} {
				fmt.Fprintf(&got, "%s: %s\n", k, r.Header.Get(k))
			}
			fmt.Fprintf(&got, "Body: %s\n", base64.StdEncoding.EncodeToString(b))
			rep := c.replies[min(n, len(c.replies)-1)]
			n++
			fmt.Fprintf(&got, "Reply: %d %q %q %s\n", rep.status, rep.ctype, rep.retry, base64.StdEncoding.EncodeToString(rep.body))
			if rep.ctype != "" {
				rw.Header().Set("Content-Type", rep.ctype)
			}
			if rep.retry != "" {
				rw.Header().Set("Retry-After", rep.retry)
			}
			rw.WriteHeader(rep.status)
			rw.Write(rep.body)
		}))
		// The user agent names the binary, as the real webhook's does.
		os.Args[0] = "/usr/local/bin/webhook"
		cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, BearerToken: "test-token"})
		if err != nil {
			return err
		}
		sel := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "gvisor", Operator: "Exists"}}}
		cerr := CreateConfiguration(cs, sel)
		srv.Close()
		fmt.Fprintf(w, "== %s\n%sError: %v\n", c.name, got.String(), cerr)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	dir := os.Args[1]
	steps := []struct {
		name string
		fn   func(string) error
	}{
		{"admission.jsonl", writeAdmission},
		{"http.txt", writeHTTP},
		{"client.txt", writeClient},
	}
	for _, s := range steps {
		if err := s.fn(filepath.Join(dir, s.name)); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", s.name, err)
			os.Exit(1)
		}
	}
}
