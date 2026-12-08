// Twin of BenchmarkSpecs in oracle/bench_specs_test.go.

using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Specs;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class SpecsBench
{
    private const string Config = """
        {"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0,"additionalGids":[1,2]},
        "args":["/cstatic","-v"],"env":["PATH=/bin","HOME=/root"],"cwd":"/","noNewPrivileges":true,
        "capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"],"permitted":["CAP_CHOWN","CAP_KILL"]},
        "rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}]},
        "root":{"path":"rootfs","readonly":false},"hostname":"runsc",
        "mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev"]}],
        "annotations":{"dev.gvisor.spec.mount.vol.type":"tmpfs"},
        "linux":{"namespaces":[{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}],
        "resources":{"memory":{"limit":536870912},"cpu":{"shares":1024,"quota":100000,"period":100000}},
        "maskedPaths":["/proc/kcore"],"readonlyPaths":["/proc/sys"]}}
        """;

    private readonly byte[] _data = Encoding.UTF8.GetBytes(Config);

    [Benchmark(Description = "Specs/UnmarshalSpec")]
    public int UnmarshalSpec()
    {
        var s = new Spec();
        string? err = SpecJson.Unmarshal(_data, s);
        if (err is not null)
        {
            throw new InvalidOperationException(err);
        }
        return s.Process!.Args!.Count;
    }
}
