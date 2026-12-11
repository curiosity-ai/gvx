// Port of pkg/urpc/urpc.go.
//
// Wire format: one JSON value per message. A call is
// {"method":"Type.Method","arg":ARG}; a reply is
// {"success":BOOL,"err":"TEXT","result":RESULT}. Files travel as SCM_RIGHTS
// on the first byte of a message. Payloads use System.Text.Json contracts and
// GoJson rewrites them into the bytes Go's encoding/json produces.
//
// Go error returns map as follows: Call throws UrpcRemoteException for a
// remote error and UrpcException for everything else; registered methods
// throw to fail, and the exception message becomes the remote error text.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Gvx.Errors;
using Gvx.Unet;
using Microsoft.Win32.SafeHandles;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Urpc;

/// <summary>A failed urpc call (Go: the error values Call returns, other than RemoteError).</summary>
public class UrpcException(string message, Errno errno = Errno.NOERRNO) : Exception(message)
{
    /// <summary>The unet errno behind the failure, if any.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>The remote method returned an error (Go: RemoteError).</summary>
public sealed class UrpcRemoteException(string message) : UrpcException(message);

/// <summary>
/// Files sent with an argument or result (Go: FilePayload). Derive argument
/// and result types from it. Files are not serialized; they travel as
/// SCM_RIGHTS.
/// </summary>
public class FilePayload
{
    /// <summary>The files. Received handles own their fds.</summary>
    [JsonIgnore]
    public SafeFileHandle[]? Files { get; set; }

    /// <summary>Closes all files in the payload.</summary>
    public void Close() => Urpc.CloseAll(Files);
}

/// <summary>An empty result or argument (Go: struct{}); it encodes as {}.</summary>
public sealed class Empty
{
}

/// <summary>Called when the server stops (Go: Stopper).</summary>
public interface IStopper
{
    void Stop();
}

/// <summary>Package-level values of pkg/urpc.</summary>
public static class Urpc
{
    /// <summary>The most files one message may carry.</summary>
    public const int MaxFiles = 128;

    /// <summary>ErrTooManyFiles text.</summary>
    public const string ErrTooManyFiles = "too many files";

    /// <summary>ErrUnknownMethod text.</summary>
    public const string ErrUnknownMethod = "unknown method";

    private static JsonSerializerOptions? s_defaultOptions;

    /// <summary>
    /// Reflection-based serializer options matching Go's encoding/json
    /// defaults: public fields included, case-insensitive member names on
    /// input. Source-generated contexts should set the same two options.
    /// </summary>
    public static JsonSerializerOptions DefaultOptions
    {
        [RequiresUnreferencedCode("Uses reflection-based JSON serialization.")]
        [RequiresDynamicCode("Uses reflection-based JSON serialization.")]
        get => s_defaultOptions ??= new JsonSerializerOptions
        {
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
            IncludeFields = true,
            PropertyNameCaseInsensitive = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            MaxDepth = 10000,
            Converters = { new GoFloatConverter<double>("float64"), new GoFloatConverter<float>("float32") },
        };
    }

    /// <summary>
    /// Rejects JSON numbers that overflow to infinity, as Go's decoder does
    /// ("json: cannot unmarshal number 1e400 into Go value of type float64").
    /// </summary>
    public sealed class GoFloatConverter<T>(string goType) : JsonConverter<T>
        where T : struct, System.Numerics.IFloatingPointIeee754<T>
    {
        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            T v = typeof(T) == typeof(double) ? (T)(object)reader.GetDouble() : (T)(object)reader.GetSingle();
            if (T.IsInfinity(v))
            {
                throw new JsonException($"json: cannot unmarshal number {Encoding.UTF8.GetString(reader.ValueSpan)} into Go value of type {goType}");
            }
            return v;
        }

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        {
            if (typeof(T) == typeof(double))
            {
                writer.WriteNumberValue((double)(object)value);
            }
            else
            {
                writer.WriteNumberValue((float)(object)value);
            }
        }
    }

    internal static void CloseAll(SafeFileHandle[]? files)
    {
        if (files is null)
        {
            return;
        }
        foreach (var f in files)
        {
            f?.Dispose();
        }
    }

    [ThreadStatic]
    private static Utf8JsonWriter? t_writer;

    [ThreadStatic]
    private static GoJsonBuffer? t_scratch;

    /// <summary>Appends value as Go's encoding/json would encode it. A null reference encodes as null.</summary>
    public static void WriteValue<T>(GoJsonBuffer dst, T value, JsonTypeInfo<T> info)
    {
        if (value is null)
        {
            dst.Write("null"u8);
            return;
        }
        GoJsonBuffer scratch = t_scratch ??= new GoJsonBuffer(512);
        scratch.Clear();
        Utf8JsonWriter w = t_writer ??= new Utf8JsonWriter(scratch, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, SkipValidation = true });
        w.Reset(scratch);
        JsonSerializer.Serialize(w, value, info);
        w.Flush();
        GoJson.Transcode(scratch.WrittenSpan, dst);
    }

    /// <summary>Encodes a call message: {"method":M,"arg":A}.</summary>
    public static void EncodeCall<TArg>(GoJsonBuffer dst, string method, TArg arg, JsonTypeInfo<TArg> info)
    {
        dst.Write("{\"method\":"u8);
        GoJson.WriteString(method, dst);
        dst.Write(",\"arg\":"u8);
        WriteValue(dst, arg, info);
        dst.Write("}"u8);
    }

    /// <summary>Encodes a failed reply: {"success":false,"err":E,"result":null}.</summary>
    public static void EncodeError(GoJsonBuffer dst, string err)
    {
        dst.Write("{\"success\":false,\"err\":"u8);
        GoJson.WriteString(err, dst);
        dst.Write(",\"result\":null}"u8);
    }

    /// <summary>Encodes a successful reply: {"success":true,"err":"","result":R}.</summary>
    public static void EncodeResult<TResult>(GoJsonBuffer dst, TResult result, JsonTypeInfo<TResult> info)
    {
        dst.Write("{\"success\":true,\"err\":\"\",\"result\":"u8);
        WriteValue(dst, result, info);
        dst.Write("}"u8);
    }

    /// <summary>
    /// Decodes a call message (Go: serverCall). arg is the raw "arg" value;
    /// hasArg is false when the member is absent. Member names match
    /// case-insensitively; the last duplicate wins.
    /// </summary>
    public static void DecodeCall(ReadOnlySpan<byte> json, out string method, out ReadOnlySpan<byte> arg, out bool hasArg)
    {
        method = "";
        arg = default;
        hasArg = false;
        var r = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 10000 });
        r.Read();
        if (r.TokenType == JsonTokenType.Null)
        {
            return;
        }
        if (r.TokenType != JsonTokenType.StartObject)
        {
            throw new UrpcDecodeException($"json: cannot unmarshal {Kind(r.TokenType)} into Go value of type urpc.serverCall");
        }
        while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
        {
            if (NameIs(ref r, "method"u8))
            {
                r.Read();
                if (r.TokenType == JsonTokenType.String)
                {
                    method = r.GetString()!;
                }
                else if (r.TokenType != JsonTokenType.Null)
                {
                    throw new UrpcDecodeException($"json: cannot unmarshal {Kind(r.TokenType)} into Go struct field serverCall.method of type string");
                }
            }
            else if (NameIs(ref r, "arg"u8))
            {
                r.Read();
                int start = (int)r.TokenStartIndex;
                r.Skip();
                arg = json[start..(int)r.BytesConsumed];
                hasArg = true;
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
    }

    /// <summary>
    /// Decodes a reply (Go: callResult). An object result is merged into an
    /// existing result object, as Go decodes into the caller's pointer:
    /// members absent from the JSON keep their values. An absent or null
    /// result leaves result unchanged.
    /// </summary>
    public static void DecodeResult<TResult>(ReadOnlySpan<byte> json, JsonTypeInfo<TResult> info, out bool success, out string err, ref TResult result)
    {
        success = false;
        err = "";
        var r = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 10000 });
        r.Read();
        if (r.TokenType == JsonTokenType.Null)
        {
            return;
        }
        if (r.TokenType != JsonTokenType.StartObject)
        {
            throw new UrpcDecodeException($"json: cannot unmarshal {Kind(r.TokenType)} into Go value of type urpc.callResult");
        }
        while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
        {
            if (NameIs(ref r, "success"u8))
            {
                r.Read();
                if (r.TokenType is JsonTokenType.True or JsonTokenType.False)
                {
                    success = r.GetBoolean();
                }
                else if (r.TokenType != JsonTokenType.Null)
                {
                    throw new UrpcDecodeException($"json: cannot unmarshal {Kind(r.TokenType)} into Go struct field callResult.success of type bool");
                }
                else
                {
                    r.Skip();
                }
            }
            else if (NameIs(ref r, "err"u8))
            {
                r.Read();
                if (r.TokenType == JsonTokenType.String)
                {
                    err = r.GetString()!;
                }
                else if (r.TokenType != JsonTokenType.Null)
                {
                    throw new UrpcDecodeException($"json: cannot unmarshal {Kind(r.TokenType)} into Go struct field callResult.err of type string");
                }
                else
                {
                    r.Skip();
                }
            }
            else if (NameIs(ref r, "result"u8))
            {
                r.Read();
                if (r.TokenType == JsonTokenType.Null)
                {
                    continue;
                }
                if (result is not null && !typeof(TResult).IsValueType && r.TokenType == JsonTokenType.StartObject && info.Kind == JsonTypeInfoKind.Object)
                {
                    Populate(ref r, result, info);
                }
                else
                {
                    result = JsonSerializer.Deserialize(ref r, info)!;
                }
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
    }

    // Decodes a JSON object into target member by member (Go's decoding into
    // an existing struct). Nested objects merge into existing nested objects.
    // Null sets reference members to null and leaves value members alone.
    private static void Populate(ref Utf8JsonReader r, object target, JsonTypeInfo info)
    {
        while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
        {
            string name = r.GetString()!;
            JsonPropertyInfo? prop = null;
            foreach (JsonPropertyInfo p in info.Properties)
            {
                if (p.Name == name)
                {
                    prop = p;
                    break;
                }
                if (prop is null && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    prop = p;
                }
            }
            r.Read();
            if (prop is null || prop.Set is null)
            {
                r.Skip();
                continue;
            }
            if (r.TokenType == JsonTokenType.Null)
            {
                if (!prop.PropertyType.IsValueType || Nullable.GetUnderlyingType(prop.PropertyType) is not null)
                {
                    prop.Set(target, null);
                }
                continue;
            }
            // A member with its own converter ([JsonConverter] on the member)
            // decodes through it, as the serializer does.
            JsonTypeInfo pinfo = prop.CustomConverter is { } conv
                ? WithConverter(info.Options, conv).GetTypeInfo(prop.PropertyType)
                : info.Options.GetTypeInfo(prop.PropertyType);
            if (r.TokenType == JsonTokenType.StartObject && pinfo.Kind == JsonTypeInfoKind.Object && !prop.PropertyType.IsValueType &&
                prop.Get?.Invoke(target) is { } current)
            {
                Populate(ref r, current, pinfo);
                continue;
            }
            prop.Set(target, JsonSerializer.Deserialize(ref r, pinfo));
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(JsonSerializerOptions, JsonConverter), JsonSerializerOptions> s_withConverter = new();

    // Options that decode with conv first, cached per options and converter.
    private static JsonSerializerOptions WithConverter(JsonSerializerOptions options, JsonConverter conv) =>
        s_withConverter.GetOrAdd((options, conv), static k =>
        {
            var o = new JsonSerializerOptions(k.Item1);
            o.Converters.Insert(0, k.Item2);
            return o;
        });

    private static bool NameIs(ref Utf8JsonReader r, ReadOnlySpan<byte> lower)
    {
        if (r.HasValueSequence || r.ValueIsEscaped)
        {
            return string.Equals(r.GetString(), Encoding.UTF8.GetString(lower), StringComparison.OrdinalIgnoreCase);
        }
        return Ascii.EqualsIgnoreCase(r.ValueSpan, lower);
    }

    internal static string Kind(JsonTokenType t) => t switch
    {
        JsonTokenType.StartObject => "object",
        JsonTokenType.StartArray => "array",
        JsonTokenType.String => "string",
        JsonTokenType.Number => "number",
        JsonTokenType.True or JsonTokenType.False => "bool",
        _ => "null",
    };

    // marshal sends the message in buf with fds on its first sendmsg.
    internal static Errno Marshal(UnetSocket s, ReadOnlySpan<byte> data, SafeFileHandle[]? fs)
    {
        var w = s.Writer(true);
        if (fs is not null)
        {
            Span<int> fds = fs.Length <= 16 ? stackalloc int[fs.Length] : new int[fs.Length];
            for (int i = 0; i < fs.Length; i++)
            {
                fds[i] = (int)fs[i].DangerousGetHandle();
            }
            w.PackFDs(fds);
        }
        for (long n = 0; n < data.Length;)
        {
            Errno err = w.Write(data[(int)n..], out long cur);
            if (n == 0 && cur < data.Length)
            {
                // Send the fds only with the first successful write.
                w.PackFDs();
            }
            n += cur;
            if (err != Errno.NOERRNO)
            {
                Cold.WriteFailed(err);
                GC.KeepAlive(fs);
                return err;
            }
        }
        // The kernel holds references now; until here fs may hold the last ones.
        GC.KeepAlive(fs);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Receives one JSON message (Go: unmarshal). The first byte is read
    /// alone with room for <see cref="MaxFiles"/> fds; the rest is read
    /// until the value is complete. Bytes after the value in the last read
    /// are dropped, as Go's per-call json.Decoder drops its buffer.
    /// </summary>
    internal static Errno Unmarshal(UnetSocket s, GoJsonBuffer buf, byte[] control, out SafeFileHandle[]? files, out int length, out string? decodeError)
    {
        files = null;
        length = 0;
        decodeError = null;
        buf.Clear();
        var r = s.Reader(true);
        r.ControlMessage.Buffer = control;
        r.ControlMessage.Length = control.Length;
        Errno err = r.Read(buf.GetSpan(1)[..1], out long n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        buf.Advance((int)n);
        err = r.ExtractFDs(out int[] fds);
        if (err != Errno.NOERRNO)
        {
            Cold.ExtractFailed(err);
            return err;
        }
        if (fds.Length > 0)
        {
            files = new SafeFileHandle[fds.Length];
            for (int i = 0; i < fds.Length; i++)
            {
                files[i] = new SafeFileHandle(fds[i], ownsHandle: true);
            }
        }
        try
        {
            while (true)
            {
                if (GoJson.TryFrame(buf.WrittenSpan, final: false, out length))
                {
                    return Errno.NOERRNO;
                }
                Span<byte> dst = buf.GetSpan(Math.Max(512, buf.WrittenCount));
                err = s.Read(dst, out n);
                if (err == GoErr.EOF)
                {
                    GoJson.TryFrame(buf.WrittenSpan, final: true, out length);
                    return Errno.NOERRNO;
                }
                if (err != Errno.NOERRNO)
                {
                    CloseAll(files);
                    files = null;
                    return err;
                }
                buf.Advance((int)n);
            }
        }
        catch (UrpcDecodeException e)
        {
            Cold.DecodeFailed(e.Message);
            CloseAll(files);
            files = null;
            decodeError = e.Message;
            return Errno.EINVAL;
        }
    }

    private static class Cold
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void WriteFailed(Errno e) => Log.Warningf($"urpc: error writing: {Unet.Unet.Message(e)}");

        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void ExtractFailed(Errno e) => Log.Warningf($"urpc: error extracting fds: {Unet.Unet.Message(e)}");

        [MethodImpl(MethodImplOptions.NoInlining)]
        public static void DecodeFailed(string m) => Log.Warningf($"urpc: error decoding: {m}");
    }
}

/// <summary>A urpc client (Go: Client). Calls are serialized.</summary>
public sealed class Client
{
    private readonly Lock _mu = new();
    private readonly GoJsonBuffer _out = new(512);
    private readonly GoJsonBuffer _in = new(512);
    private readonly byte[] _control;

    /// <summary>Creates a client over socket (Go: NewClient).</summary>
    public Client(UnetSocket socket)
    {
        Socket = socket;
        var cm = default(ControlMessage);
        cm.EnableFDs(Urpc.MaxFiles);
        _control = cm.Buffer ?? [];
    }

    /// <summary>The underlying socket. Close it with <see cref="Close"/>.</summary>
    public UnetSocket Socket { get; }

    /// <summary>
    /// If set, runs with the files of each call (possibly empty) before
    /// sending, under the client lock. Throwing aborts the call.
    /// </summary>
    public Action<SafeFileHandle[]>? CheckFiles { get; init; }

    /// <summary>
    /// Calls method with arg and replaces result with the reply's result
    /// unless it is null (Go: Call). Throws UrpcRemoteException when the
    /// method failed and UrpcException for transport and decode errors.
    /// </summary>
    public void Call<TArg, TResult>(string method, TArg arg, ref TResult result, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo)
    {
        lock (_mu)
        {
            SafeFileHandle[]? fs = (arg as FilePayload)?.Files;
            if (fs is { Length: > Urpc.MaxFiles })
            {
                throw new UrpcException(Urpc.ErrTooManyFiles);
            }
            CheckFiles?.Invoke(fs ?? []);
            _out.Clear();
            try
            {
                Urpc.EncodeCall(_out, method, arg, argInfo);
            }
            catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException or InvalidOperationException)
            {
                throw new UrpcException(e.Message);
            }
            Errno err = Urpc.Marshal(Socket, _out.WrittenSpan, fs);
            if (err != Errno.NOERRNO)
            {
                throw new UrpcException(Unet.Unet.Message(err), err);
            }

            err = Urpc.Unmarshal(Socket, _in, _control, out SafeFileHandle[]? newFs, out int length, out string? decodeError);
            if (err != Errno.NOERRNO)
            {
                throw new UrpcException($"urpc method {GoText.Quote(method)} failed: {decodeError ?? Unet.Unet.Message(err)}", err);
            }
            bool success;
            string remoteErr;
            try
            {
                Urpc.DecodeResult(_in.WrittenSpan[..length], resultInfo, out success, out remoteErr, ref result);
            }
            catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException)
            {
                Urpc.CloseAll(newFs);
                throw new UrpcException($"urpc method {GoText.Quote(method)} failed: {e.Message}");
            }
            if (result is FilePayload fp)
            {
                fp.Files = newFs;
            }
            else
            {
                Urpc.CloseAll(newFs);
            }
            if (!success)
            {
                throw new UrpcRemoteException(remoteErr);
            }
        }
    }

    /// <summary>Reflection-based <see cref="Call{TArg, TResult}(string, TArg, ref TResult, JsonTypeInfo{TArg}, JsonTypeInfo{TResult})"/> using <see cref="Urpc.DefaultOptions"/>.</summary>
    [RequiresUnreferencedCode("Uses reflection-based JSON serialization.")]
    [RequiresDynamicCode("Uses reflection-based JSON serialization.")]
    public void Call<TArg, TResult>(string method, TArg arg, ref TResult result) =>
        Call(method, arg, ref result, (JsonTypeInfo<TArg>)Urpc.DefaultOptions.GetTypeInfo(typeof(TArg)), (JsonTypeInfo<TResult>)Urpc.DefaultOptions.GetTypeInfo(typeof(TResult)));

    /// <summary>Closes the underlying socket.</summary>
    public Errno Close()
    {
        lock (_mu)
        {
            return Socket.Close();
        }
    }
}

/// <summary>An RPC server (Go: Server).</summary>
public sealed class Server
{
    private enum ClientState
    {
        Idle,
        Processing,
        CloseRequested,
        Closed,
    }

    private sealed class Registered(Type argType, Func<object> newArg, Func<ReadOnlySpan<byte>, object?> decodeArg, Func<object?> newResult, Func<object, object?, object?> invoke, Action<GoJsonBuffer, object?> encodeResult)
    {
        public readonly Type ArgType = argType;
        public readonly Func<object> NewArg = newArg;
        public readonly Func<ReadOnlySpan<byte>, object?> DecodeArg = decodeArg;
        public readonly Func<object?> NewResult = newResult;
        // Runs the method and returns the result to encode.
        public readonly Func<object, object?, object?> Invoke = invoke;
        public readonly Action<GoJsonBuffer, object?> EncodeResult = encodeResult;
    }

    private readonly Lock _mu = new();
    private readonly Dictionary<string, Registered> _methods = [];
    private readonly List<IStopper> _stoppers = [];
    private readonly Dictionary<UnetSocket, ClientState> _clients = new(ReferenceEqualityComparer.Instance);
    private readonly CountdownEvent _wg = new(1);
    private readonly Action? _afterRPCCallback;

    /// <summary>Creates a server (Go: NewServer).</summary>
    public Server()
    {
    }

    /// <summary>Creates a server that calls afterRPCCallback after each RPC (Go: NewServerWithCallback).</summary>
    public Server(Action? afterRPCCallback) => _afterRPCCallback = afterRPCCallback;

    /// <summary>
    /// Registers one method as "name" with typed contracts. The AOT-safe form
    /// of <see cref="Register(object)"/>.
    /// </summary>
    public void Register<TArg, TResult>(string name, Action<TArg, TResult> fn, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo)
        where TArg : class, new()
        where TResult : class, new()
    {
        lock (_mu)
        {
            if (_methods.ContainsKey(name))
            {
                throw new InvalidOperationException($"method {name} is duplicated.");
            }
            _methods[name] = new Registered(
                typeof(TArg),
                () => new TArg(),
                span => JsonSerializer.Deserialize(span, argInfo),
                () => new TResult(),
                (a, r) =>
                {
                    fn((TArg)a, (TResult)r!);
                    return r;
                },
                (dst, r) => Urpc.EncodeResult(dst, (TResult)r!, resultInfo));
        }
    }

    /// <summary>
    /// Registers one method as "name" whose result the function returns,
    /// for results that are not objects (Go: *int, *[]*T, *struct{}).
    /// zeroArg makes the Go zero value of the argument, used when the call
    /// sends "arg":null.
    /// </summary>
    public void Register<TArg, TResult>(string name, Func<TArg, TResult> fn, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo, Func<TArg> zeroArg)
    {
        lock (_mu)
        {
            if (_methods.ContainsKey(name))
            {
                throw new InvalidOperationException($"method {name} is duplicated.");
            }
            _methods[name] = new Registered(
                typeof(TArg),
                () => zeroArg()!,
                span => JsonSerializer.Deserialize(span, argInfo),
                () => null,
                (a, _) => fn((TArg)a),
                (dst, r) => Urpc.EncodeResult(dst, (TResult)r!, resultInfo));
        }
    }

    /// <summary>
    /// Registers a method as the overload with a zeroArg does, but resolves
    /// the JSON contracts on the first call. A source-generated contract
    /// configures itself and its property types when first read, which
    /// costs milliseconds per type under Native AOT; most methods are never
    /// called.
    /// </summary>
    public void Register<TArg, TResult>(string name, Func<TArg, TResult> fn, Func<JsonTypeInfo<TArg>> argInfo, Func<JsonTypeInfo<TResult>> resultInfo, Func<TArg> zeroArg)
    {
        lock (_mu)
        {
            if (_methods.ContainsKey(name))
            {
                throw new InvalidOperationException($"method {name} is duplicated.");
            }
            _methods[name] = new Registered(
                typeof(TArg),
                () => zeroArg()!,
                span => JsonSerializer.Deserialize(span, argInfo()),
                () => null,
                (a, _) => fn((TArg)a),
                (dst, r) => Urpc.EncodeResult(dst, (TResult)r!, resultInfo()));
        }
    }

    /// <summary>
    /// Adds a Stop callback, as Register does for a handler with a Stop
    /// method. Use it with the typed Register overloads.
    /// </summary>
    public void AddStopper(IStopper stopper)
    {
        lock (_mu)
        {
            _stoppers.Add(stopper);
        }
    }

    /// <summary>
    /// Registers every public instance method of obj as "TypeName.Method"
    /// (Go: Register). Methods take (TArg arg, TResult result), both
    /// reference types, and return void; they throw to fail. A Stop method
    /// of an <see cref="IStopper"/> runs at Stop instead. Non-conforming
    /// methods throw with Go's panic text.
    /// </summary>
    [RequiresUnreferencedCode("Uses reflection to find methods and to serialize their types.")]
    [RequiresDynamicCode("Uses reflection-based JSON serialization.")]
    public void Register(object obj)
    {
        lock (_mu)
        {
            Type typ = obj.GetType();
            if (typ.Name.Length == 0 || typ.IsDefined(typeof(CompilerGeneratedAttribute)))
            {
                throw new InvalidOperationException("type not named.");
            }
            var stopper = obj as IStopper;
            foreach (MethodInfo method in typ.GetMethods(BindingFlags.Public | BindingFlags.Instance))
            {
                if (method.IsSpecialName || method.GetBaseDefinition().DeclaringType == typeof(object) || method.IsGenericMethodDefinition)
                {
                    continue;
                }
                if (stopper is not null && method.Name == "Stop" && method.GetParameters().Length == 0)
                {
                    _stoppers.Add(stopper);
                    continue;
                }
                string prettyName = typ.Name + "." + method.Name;
                if (_methods.ContainsKey(prettyName))
                {
                    throw new InvalidOperationException($"method {prettyName} is duplicated.");
                }
                ParameterInfo[] ps = method.GetParameters();
                if (ps.Length != 2)
                {
                    throw new InvalidOperationException($"method {prettyName} has wrong number of arguments.");
                }
                Type argType = ps[0].ParameterType;
                if (argType.IsValueType || argType.IsByRef)
                {
                    throw new InvalidOperationException($"method {prettyName} has non-pointer first argument.");
                }
                Type resultType = ps[1].ParameterType;
                if (resultType.IsValueType || resultType.IsByRef)
                {
                    throw new InvalidOperationException($"method {prettyName} has non-pointer second argument.");
                }
                if (method.ReturnType != typeof(void))
                {
                    throw new InvalidOperationException($"method {prettyName} has non-error return value.");
                }
                JsonTypeInfo argInfo = Urpc.DefaultOptions.GetTypeInfo(argType);
                JsonTypeInfo resultInfo = Urpc.DefaultOptions.GetTypeInfo(resultType);
                _methods[prettyName] = new Registered(
                    argType,
                    () => Activator.CreateInstance(argType)!,
                    span => JsonSerializer.Deserialize(span, argInfo),
                    () => Activator.CreateInstance(resultType)!,
                    (a, r) =>
                    {
                        try
                        {
                            method.Invoke(obj, [a, r]);
                        }
                        catch (TargetInvocationException e) when (e.InnerException is not null)
                        {
                            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(e.InnerException);
                        }
                        return r;
                    },
                    (dst, r) =>
                    {
                        dst.Write("{\"success\":true,\"err\":\"\",\"result\":"u8);
                        WriteUntyped(dst, r!, resultInfo);
                        dst.Write("}"u8);
                    });
            }
        }
    }

    [ThreadStatic]
    private static Utf8JsonWriter? t_writer;

    private static void WriteUntyped(GoJsonBuffer dst, object value, JsonTypeInfo info)
    {
        var scratch = new GoJsonBuffer(512);
        Utf8JsonWriter w = t_writer ??= new Utf8JsonWriter(scratch, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, SkipValidation = true });
        w.Reset(scratch);
        JsonSerializer.Serialize(w, value, info);
        w.Flush();
        GoJson.Transcode(scratch.WrittenSpan, dst);
    }

    private Registered? Lookup(string method)
    {
        lock (_mu)
        {
            return _methods.GetValueOrDefault(method);
        }
    }

    private sealed class Buffers
    {
        public readonly GoJsonBuffer In = new(512);
        public readonly GoJsonBuffer Out = new(512);
        public readonly byte[] Control;

        public Buffers()
        {
            var cm = default(ControlMessage);
            cm.EnableFDs(Urpc.MaxFiles);
            Control = cm.Buffer ?? [];
        }
    }

    // handleOne handles a single call. A non-null return means the client is dead.
    private string? HandleOne(UnetSocket client, Buffers b)
    {
        Errno uerr = Urpc.Unmarshal(client, b.In, b.Control, out SafeFileHandle[]? newFs, out int length, out string? decodeError);
        if (uerr != Errno.NOERRNO)
        {
            return decodeError ?? Unet.Unet.Message(uerr);
        }
        string method;
        ReadOnlySpan<byte> argJson;
        bool hasArg;
        try
        {
            Urpc.DecodeCall(b.In.WrittenSpan[..length], out method, out argJson, out hasArg);
        }
        catch (JsonException e)
        {
            Urpc.CloseAll(newFs);
            return e.Message;
        }
        Log.Debugf($"urpc: handling RPC call for method {method}");
        string resultErr = "";
        bool success = false;
        try
        {
            if (!ClientBeginRequest(client))
            {
                return "stopped";
            }
            try
            {
                b.Out.Clear();
                Registered? rm = Lookup(method);
                if (rm is null)
                {
                    resultErr = Urpc.ErrUnknownMethod;
                    return Send(client, b, resultErr, null);
                }
                object? arg;
                try
                {
                    if (!hasArg)
                    {
                        throw new UrpcDecodeException("unexpected end of JSON input");
                    }
                    arg = rm.DecodeArg(argJson) ?? rm.NewArg();
                }
                catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException or ArgumentException)
                {
                    resultErr = e.Message;
                    return Send(client, b, resultErr, null);
                }
                if (arg is FilePayload afp)
                {
                    afp.Files = newFs;
                }
                object? res = rm.NewResult();
                try
                {
                    res = rm.Invoke(arg, res);
                }
                catch (Exception e)
                {
                    // The client sees only the message; the debug log keeps
                    // the stack, which Go's panics print.
                    Log.Debugf($"urpc: {method}: {e}");
                    resultErr = e.Message;
                    return Send(client, b, resultErr, null);
                }
                SafeFileHandle[]? fs = null;
                if (res is FilePayload rfp)
                {
                    fs = rfp.Files;
                    if (fs is { Length: > Urpc.MaxFiles })
                    {
                        // Report an error to the client, despite success.
                        resultErr = Urpc.ErrTooManyFiles;
                        return Send(client, b, resultErr, null);
                    }
                }
                success = true;
                try
                {
                    rm.EncodeResult(b.Out, res);
                }
                catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException or InvalidOperationException)
                {
                    Log.Warningf($"urpc: error marshalling {res}: {e.Message}");
                    return e.Message;
                }
                Errno err = Urpc.Marshal(client, b.Out.WrittenSpan, fs);
                return err == Errno.NOERRNO ? null : Unet.Unet.Message(err);
            }
            finally
            {
                ClientEndRequest(client);
            }
        }
        finally
        {
            LogRequest(method, resultErr, success);
            _afterRPCCallback?.Invoke();
            // Files received with the call stay open for its duration only.
            Urpc.CloseAll(newFs);
        }
    }

    private static string? Send(UnetSocket client, Buffers b, string err, SafeFileHandle[]? fs)
    {
        b.Out.Clear();
        Urpc.EncodeError(b.Out, err);
        Errno e = Urpc.Marshal(client, b.Out.WrittenSpan, fs);
        return e == Errno.NOERRNO ? null : Unet.Unet.Message(e);
    }

    private static void LogRequest(string method, string err, bool success)
    {
        if (err.Length != 0)
        {
            Log.Warningf($"urpc: RPC call for method {method} failed: {err}");
        }
        else if (!success)
        {
            Log.Warningf($"urpc: RPC call for method {method} failed with unspecified error.");
        }
        else
        {
            Log.Debugf($"urpc: RPC call for method {method} succeeded.");
        }
    }

    private bool ClientBeginRequest(UnetSocket client)
    {
        lock (_mu)
        {
            ClientState state = _clients.GetValueOrDefault(client);
            switch (state)
            {
                case ClientState.Idle:
                    _clients[client] = ClientState.Processing;
                    return true;
                case ClientState.Closed:
                    // Closed right after deserialization; skip the call.
                    return false;
                default:
                    throw new InvalidOperationException($"expected idle or closed, got {(int)state}");
            }
        }
    }

    private void ClientEndRequest(UnetSocket client)
    {
        lock (_mu)
        {
            ClientState state = _clients.GetValueOrDefault(client);
            switch (state)
            {
                case ClientState.Processing:
                    _clients[client] = ClientState.Idle;
                    break;
                case ClientState.CloseRequested:
                    client.Close();
                    _clients[client] = ClientState.Closed;
                    break;
                default:
                    throw new InvalidOperationException($"expected processing or requestClose, got {(int)state}");
            }
        }
    }

    private void ClientRegister(UnetSocket client)
    {
        Log.Debugf($"urpc: registering client with FD {client.FD()}");
        lock (_mu)
        {
            _clients[client] = ClientState.Idle;
            _wg.AddCount();
        }
    }

    private void ClientUnregister(UnetSocket client)
    {
        Log.Debugf($"urpc: unregistering client with FD {client.FD()}");
        lock (_mu)
        {
            ClientState state = _clients.GetValueOrDefault(client);
            switch (state)
            {
                case ClientState.Idle:
                    client.Close();
                    break;
                case ClientState.Closed:
                    break;
                default:
                    throw new InvalidOperationException($"expected idle or closed, got {(int)state}");
            }
            _clients.Remove(client);
            _wg.Signal();
        }
    }

    private string HandleRegistered(UnetSocket client)
    {
        var b = new Buffers();
        while (true)
        {
            string? err = HandleOne(client, b);
            if (err is not null)
            {
                return err;
            }
        }
    }

    /// <summary>
    /// Handles one client until it disconnects and returns the error that
    /// ended it (Go: Handle).
    /// </summary>
    public string Handle(UnetSocket client)
    {
        ClientRegister(client);
        try
        {
            return HandleRegistered(client);
        }
        finally
        {
            ClientUnregister(client);
        }
    }

    /// <summary>Handles one client on a new thread (Go: StartHandling).</summary>
    public void StartHandling(UnetSocket client)
    {
        ClientRegister(client);
        var t = new Thread(() =>
        {
            try
            {
                HandleRegistered(client);
            }
            finally
            {
                ClientUnregister(client);
            }
        })
        { IsBackground = true, Name = "urpc-client" };
        t.Start();
    }

    /// <summary>
    /// Runs stoppers, then closes clients once their pending RPCs finish,
    /// waiting at most timeoutNs nanoseconds before forcing it (0: at once).
    /// Blocks until every client has disconnected (Go: Stop).
    /// </summary>
    public void Stop(long timeoutNs)
    {
        IStopper[] stoppers;
        lock (_mu)
        {
            stoppers = [.. _stoppers];
        }
        foreach (var s in stoppers)
        {
            s.Stop();
        }
        using var done = new ManualResetEventSlim();
        var closer = new Thread(() =>
        {
            if (timeoutNs != 0 && done.Wait(TimeSpan.FromTicks(Math.Max(1, timeoutNs / 100))))
            {
                return;
            }
            lock (_mu)
            {
                foreach (var (client, state) in _clients.ToArray())
                {
                    switch (state)
                    {
                        case ClientState.Idle:
                            client.Close();
                            _clients[client] = ClientState.Closed;
                            break;
                        case ClientState.Processing:
                            _clients[client] = ClientState.CloseRequested;
                            break;
                    }
                }
            }
        })
        { IsBackground = true };
        closer.Start();
        // Wait for all outstanding requests. The count starts at 1 so it can grow.
        lock (_mu)
        {
            _wg.Signal();
        }
        _wg.Wait();
        lock (_mu)
        {
            _wg.Reset(1);
        }
        done.Set();
        closer.Join();
    }
}
