// C# twin of oracle/bench_webhook_test.go: one pod admission through the
// webhook handler (decode the review, mutate the pod, build the JSON patch,
// encode the response).
using BenchmarkDotNet.Attributes;
using Gvx.Webhook;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class WebhookBench
{
    private readonly byte[] _body = System.Text.Encoding.UTF8.GetBytes(
        """{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1beta1","request":{"uid":"u-1","kind":{"group":"","version":"v1","kind":"Pod"},"resource":{"group":"","version":"v1","resource":"pods"},"namespace":"default","operation":"CREATE","userInfo":{"username":"admin"},"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"default","labels":{"app":"web","tier":"frontend"},"annotations":{"a/b":"1"}},"spec":{"securityContext":{"runAsUser":1000,"seLinuxOptions":{"level":"s0"}},"containers":[{"name":"app","image":"nginx:1.25","ports":[{"containerPort":80,"protocol":"TCP"}],"resources":{"limits":{"cpu":"500m","memory":"128Mi"},"requests":{"cpu":"0.25","memory":"64Mi"}},"livenessProbe":{"httpGet":{"path":"/healthz","port":8080},"initialDelaySeconds":5},"securityContext":{"seLinuxOptions":{"type":"spc_t"}}},{"name":"sidecar","image":"busybox","args":["sleep","3600"],"env":[{"name":"A","value":"1"}]}]}}}}""");

    [Benchmark]
    public int WebhookAdmit()
    {
        (int status, byte[] body) = Injector.Admit(_body);
        return status + body.Length;
    }
}
