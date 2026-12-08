// Port of runsc/specutils/cri.go.

using Gvx.Specs;

namespace Gvx.Runsc.Specutils;

/// <summary>Whether a container starts a new sandbox or joins one (Go: specutils.ContainerType).</summary>
public enum ContainerType
{
    /// <summary>No known container type annotation was found.</summary>
    Unspecified,

    /// <summary>A container type was given but is unknown.</summary>
    Unknown,

    /// <summary>The container runs in a new sandbox.</summary>
    Sandbox,

    /// <summary>The container runs in an existing sandbox.</summary>
    Container,
}

public static partial class Specutils
{
    /// <summary>The containerd annotation that says whether a container gets its own sandbox.</summary>
    public const string ContainerdContainerTypeAnnotation = "io.kubernetes.cri.container-type";

    /// <summary>The containerd type value for a container in an existing sandbox.</summary>
    public const string ContainerdContainerTypeContainer = "container";

    /// <summary>The containerd type value for a container in a new sandbox.</summary>
    public const string ContainerdContainerTypeSandbox = "sandbox";

    /// <summary>The containerd annotation that names the sandbox to join.</summary>
    public const string ContainerdSandboxIDAnnotation = "io.kubernetes.cri.sandbox-id";

    /// <summary>The containerd annotation that holds the container name.</summary>
    public const string ContainerdContainerNameAnnotation = "io.kubernetes.cri.container-name";

    /// <summary>The CRI-O annotation that says whether a container gets its own sandbox.</summary>
    public const string CRIOContainerTypeAnnotation = "io.kubernetes.cri-o.ContainerType";

    /// <summary>The CRI-O type value for a container in an existing sandbox.</summary>
    public const string CRIOContainerTypeContainer = "container";

    /// <summary>The CRI-O type value for a container in a new sandbox.</summary>
    public const string CRIOContainerTypeSandbox = "sandbox";

    /// <summary>The CRI-O annotation that names the sandbox to join.</summary>
    public const string CRIOSandboxIDAnnotation = "io.kubernetes.cri-o.SandboxID";

    private static string? Annotation(Spec spec, string key) =>
        spec.Annotations is not null && spec.Annotations.TryGetValue(key, out string? v) ? v : null;

    /// <summary>Returns the container type from the spec annotations.</summary>
    public static ContainerType SpecContainerType(Spec spec)
    {
        if (Annotation(spec, ContainerdContainerTypeAnnotation) is { } t)
        {
            return t switch
            {
                ContainerdContainerTypeSandbox => ContainerType.Sandbox,
                ContainerdContainerTypeContainer => ContainerType.Container,
                _ => ContainerType.Unknown,
            };
        }
        if (Annotation(spec, CRIOContainerTypeAnnotation) is { } c)
        {
            return c switch
            {
                CRIOContainerTypeSandbox => ContainerType.Sandbox,
                CRIOContainerTypeContainer => ContainerType.Container,
                _ => ContainerType.Unknown,
            };
        }
        return ContainerType.Unspecified;
    }

    /// <summary>Reports whether the spec is for a root container.</summary>
    public static bool IsRootContainer(Spec spec) => SpecContainerType(spec) != ContainerType.Container;

    /// <summary>Returns the sandbox ID annotation, if any.</summary>
    public static bool SandboxID(Spec spec, out string id)
    {
        if (Annotation(spec, ContainerdSandboxIDAnnotation) is { } a)
        {
            id = a;
            return true;
        }
        if (Annotation(spec, CRIOSandboxIDAnnotation) is { } b)
        {
            id = b;
            return true;
        }
        id = "";
        return false;
    }
}
