// Twin of oracle/bench_shimutils_test.go: the volume annotation pass of a
// container create and the pod UID lookup.

using BenchmarkDotNet.Attributes;
using Gvx.Specs;
using UtilsPkg = Gvx.Shim.V1.Utils.Utils;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class ShimUtilsBench
{
    private Spec _spec = null!;

    [GlobalSetup]
    public void Setup()
    {
        _spec = new Spec
        {
            Annotations = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["io.kubernetes.cri.container-type"] = "container",
                ["io.kubernetes.cri.sandbox-log-directory"] = "/var/log/pods/ns_name_0123-4567",
            },
            Mounts = [],
        };
        for (int i = 0; i < 4; i++)
        {
            _spec.Annotations[$"dev.gvisor.spec.mount.vol{i}.type"] = "tmpfs";
            _spec.Annotations[$"dev.gvisor.spec.mount.vol{i}.share"] = "pod";
        }
        for (int i = 0; i < 6; i++)
        {
            _spec.Mounts.Add(new Mount { Destination = $"/data/{i}", Source = $"/srv/data/vol{i}", Type = "bind" });
        }
        if (UpdateVolumes() || PodUID() != "0123-4567")
        {
            throw new InvalidOperationException("ShimUtils setup failed");
        }
    }

    [Benchmark(Description = "ShimUtils/UpdateVolumes")]
    public bool UpdateVolumes() => UtilsPkg.UpdateVolumeAnnotations(_spec);

    [Benchmark(Description = "ShimUtils/PodUID")]
    public string PodUID() => UtilsPkg.PodUID(_spec, "");
}
