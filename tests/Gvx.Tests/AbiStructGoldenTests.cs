using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Tests;

/// <summary>
/// Checks every generated Gvx.Abi struct against go_marshal output in
/// tests/golden/abi/structs.txt. Both sides fill exported leaf fields with
/// the same offset-derived pattern; blank and unexported fields stay zero.
/// </summary>
public sealed class AbiStructGoldenTests
{
    private static readonly Assembly s_abi = typeof(Gvx.Abi.Linux).Assembly;

    private static byte Pattern(int off) => (byte)(off * 31 + 7);

    [Fact]
    public void LayoutsMatchGoMarshal()
    {
        Assert.SkipUnless(!Gvx.Abi.Arch.IsArm64, "golden data is linux/amd64");
        var failures = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("abi", "structs.txt"))
        {
            string[] f = line.Split(' ');
            var t = s_abi.GetType($"{f[0]}.{f[1]}") ?? throw new InvalidOperationException($"missing {f[0]}.{f[1]}");
            int size = (int)typeof(Unsafe).GetMethod(nameof(Unsafe.SizeOf))!.MakeGenericMethod(t).Invoke(null, null)!;
            if (size != int.Parse(f[2]))
            {
                failures.Add($"{f[1]}: size {size}, Go SizeBytes {f[2]}");
                continue;
            }
            var bytes = new byte[size];
            Fill(t, bytes, 0);
            string got = Convert.ToHexStringLower(bytes);
            if (got != f[3])
            {
                failures.Add($"{f[1]}:\n want {f[3]}\n  got {got}");
            }
            n++;
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
        Assert.True(n > 150);
    }

    /// <summary>Writes the pattern for every exported leaf field of struct type t placed at base.</summary>
    private static void Fill(Type t, byte[] buf, int @base)
    {
        foreach (var fi in t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
        {
            if (fi.Name.StartsWith("_pad", StringComparison.Ordinal) || !char.IsUpper(fi.Name.TrimStart('@')[0]))
            {
                continue;
            }
            int off = @base + fi.GetCustomAttribute<FieldOffsetAttribute>()!.Value;
            FillValue(fi.FieldType, buf, off);
        }
    }

    private static void FillValue(Type t, byte[] buf, int off)
    {
        if (t.IsPrimitive)
        {
            int size = Marshal.SizeOf(t);
            for (int k = 0; k < size; k++)
            {
                buf[off + k] = Pattern(off + k);
            }
            return;
        }
        if (t.GetCustomAttribute<InlineArrayAttribute>() is { } ia)
        {
            Type elem = t.GetFields(BindingFlags.Instance | BindingFlags.NonPublic)[0].FieldType;
            int es = SizeOf(elem);
            for (int j = 0; j < ia.Length; j++)
            {
                FillValue(elem, buf, off + j * es);
            }
            return;
        }
        Fill(t, buf, off);
    }

    private static int SizeOf(Type t) =>
        (int)typeof(Unsafe).GetMethod(nameof(Unsafe.SizeOf))!.MakeGenericMethod(t).Invoke(null, null)!;
}
