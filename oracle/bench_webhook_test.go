package main

// Go side of the admission webhook benchmark. C# twin:
// bench/Gvx.Benchmarks/WebhookBench.cs. The injector panics in init when its
// certificates are not in the working directory, so the benchmark repeats
// the steps of injector.Admit (webhook/pkg/injector/webhook.go) here.

import (
	"encoding/json"
	"testing"

	"github.com/mattbaird/jsonpatch"
	admv1beta1 "k8s.io/api/admission/v1beta1"
	v1 "k8s.io/api/core/v1"
)

// webhookBenchReview is a pod admission request with resources, probes, and
// SELinux options, like the golden corpus's.
const webhookBenchReview = `{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1beta1","request":{"uid":"u-1","kind":{"group":"","version":"v1","kind":"Pod"},"resource":{"group":"","version":"v1","resource":"pods"},"namespace":"default","operation":"CREATE","userInfo":{"username":"admin"},"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"default","labels":{"app":"web","tier":"frontend"},"annotations":{"a/b":"1"}},"spec":{"securityContext":{"runAsUser":1000,"seLinuxOptions":{"level":"s0"}},"containers":[{"name":"app","image":"nginx:1.25","ports":[{"containerPort":80,"protocol":"TCP"}],"resources":{"limits":{"cpu":"500m","memory":"128Mi"},"requests":{"cpu":"0.25","memory":"64Mi"}},"livenessProbe":{"httpGet":{"path":"/healthz","port":8080},"initialDelaySeconds":5},"securityContext":{"seLinuxOptions":{"type":"spc_t"}}},{"name":"sidecar","image":"busybox","args":["sleep","3600"],"env":[{"name":"A","value":"1"}]}]}}}}`

// BenchmarkWebhookAdmit decodes a review, mutates its pod, builds the JSON
// patch, and encodes the response, as injector.Admit does.
func BenchmarkWebhookAdmit(b *testing.B) {
	body := []byte(webhookBenchReview)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		review := &admv1beta1.AdmissionReview{}
		if err := json.Unmarshal(body, review); err != nil {
			b.Fatal(err)
		}
		pod := &v1.Pod{}
		if err := json.Unmarshal(review.Request.Object.Raw, pod); err != nil {
			b.Fatal(err)
		}
		podCopy := pod.DeepCopy()
		gvisor := "gvisor"
		podCopy.Spec.RuntimeClassName = &gvisor
		if sc := podCopy.Spec.SecurityContext; sc != nil {
			sc.SELinuxOptions = nil
		}
		for j := range podCopy.Spec.Containers {
			if sc := podCopy.Spec.Containers[j].SecurityContext; sc != nil {
				sc.SELinuxOptions = nil
			}
		}
		updated, err := json.Marshal(podCopy)
		if err != nil {
			b.Fatal(err)
		}
		ops, err := jsonpatch.CreatePatch(review.Request.Object.Raw, updated)
		if err != nil {
			b.Fatal(err)
		}
		patch, err := json.Marshal(ops)
		if err != nil {
			b.Fatal(err)
		}
		pt := admv1beta1.PatchTypeJSONPatch
		review.Response = &admv1beta1.AdmissionResponse{Allowed: true, Patch: patch, PatchType: &pt}
		if _, err := json.Marshal(review); err != nil {
			b.Fatal(err)
		}
	}
}
