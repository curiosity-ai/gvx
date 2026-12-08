// Port of the runsc/sandbox/sandbox.go control calls that runsc/cmd uses
// for running sandboxes: Processes, Event, Stacks, WaitFSCheckpoint,
// WaitFSRestore, ChangeLogging, the cgroup control file calls, and
// DrainDentryCache.

using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Urpc;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    /// <summary>The processes running in container cid.</summary>
    public Process[]? Processes(string cid)
    {
        Log.Debugf($"Getting processes for container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}");
        Process[]? pl = null;
        try
        {
            Call(Sentryapi.ContMgrProcesses, cid, ref pl, SentryapiJson.Default.String, ControlapiJson.Default.ProcessArray);
        }
        catch (RunscException e)
        {
            throw new RunscException($"retrieving process data from sandbox: {e.Message}", e);
        }
        return pl;
    }

    /// <summary>The event and usage data of container cid.</summary>
    public EventOut Event(string cid)
    {
        Log.Debugf($"Getting events for container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}");
        EventOut e = new();
        try
        {
            Call(Sentryapi.ContMgrEvent, cid, ref e, SentryapiJson.Default.String, SentryapiJson.Default.EventOut);
        }
        catch (RunscException ex)
        {
            throw new RunscException($"retrieving event data from sandbox: {ex.Message}", ex);
        }
        return e;
    }

    /// <summary>The stacks of the sandbox's goroutines.</summary>
    public string Stacks()
    {
        Log.Debugf($"Stacks sandbox {GoText.Quote(ID)}");
        string stacks = "";
        try
        {
            Call<Empty?, string>(Sentryapi.DebugStacks, null, ref stacks, SentryapiJson.Default.Empty!, SentryapiJson.Default.String);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting sandbox {GoText.Quote(ID)} stacks: {e.Message}", e);
        }
        return stacks;
    }

    /// <summary>Waits for the next filesystem checkpoint to complete.</summary>
    public void WaitFSCheckpoint()
    {
        Log.Debugf($"Waiting for filesystem checkpoint to complete in sandbox {GoText.Quote(ID)}");
        CallNoResult<Empty?>(Sentryapi.ContMgrWaitFSCheckpoint, null, SentryapiJson.Default.Empty!);
    }

    /// <summary>Waits for the filesystem restore of container cid to complete.</summary>
    public void WaitFSRestore(string cid)
    {
        Log.Debugf($"Waiting for filesystem restore to complete in container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ContMgrWaitFSRestore, new WaitFSRestoreArgs { CID = cid }, SentryapiJson.Default.WaitFSRestoreArgs);
    }

    /// <summary>Changes the sandbox's logging options.</summary>
    public void ChangeLogging(LoggingArgs args)
    {
        Log.Debugf($"Change logging start {GoText.Quote(ID)}");
        try
        {
            CallNoResult(Sentryapi.LoggingChange, args, ControlapiJson.Default.LoggingArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"changing sandbox {GoText.Quote(ID)} logging: {e.Message}", e);
        }
    }

    /// <summary>Reads a cgroup control file inside the sandbox.</summary>
    public string CgroupsReadControlFile(CgroupControlFile file)
    {
        Log.Debugf($"CgroupsReadControlFiles sandbox {GoText.Quote(ID)}");
        var args = new CgroupsReadArgs { Args = [new CgroupsReadArg { File = file }] };
        CgroupsResults output = new();
        Call(Sentryapi.CgroupsReadControlFiles, args, ref output, ControlapiJson.Default.CgroupsReadArgs, ControlapiJson.Default.CgroupsResults);
        if (output.Results is not { Length: 1 })
        {
            throw new RunscException($"expected 1 result, got {output.Results?.Length ?? 0}, raw: {ResultsPlusV(output)}");
        }
        try
        {
            return output.Results[0].Unpack();
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException(e.Message, e);
        }
    }

    /// <summary>Writes value to a cgroup control file inside the sandbox.</summary>
    public void CgroupsWriteControlFile(CgroupControlFile file, string value)
    {
        Log.Debugf($"CgroupsReadControlFiles sandbox {GoText.Quote(ID)}");
        var args = new CgroupsWriteArgs { Args = [new CgroupsWriteArg { File = file, Value = value }] };
        CgroupsResults output = new();
        Call(Sentryapi.CgroupsWriteControlFiles, args, ref output, ControlapiJson.Default.CgroupsWriteArgs, ControlapiJson.Default.CgroupsResults);
        if (output.Results is not { Length: 1 })
        {
            throw new RunscException($"expected 1 result, got {output.Results?.Length ?? 0}, raw: {ResultsPlusV(output)}");
        }
        if (output.Results[0].AsError() is { } err)
        {
            throw new RunscException(err.Message, err);
        }
    }

    /// <summary>Drains unused dentries of the file system holding path in container cid.</summary>
    public void DrainDentryCache(string cid, string path) =>
        CallNoResult(Sentryapi.ContMgrDrainDentryCache, new DrainDentryCacheArgs { ContainerID = cid, Path = path }, SentryapiJson.Default.DrainDentryCacheArgs);

    // Go's %+v of a CgroupsResults value.
    private static string ResultsPlusV(CgroupsResults r)
    {
        var sb = new System.Text.StringBuilder("{Results:[");
        for (int i = 0; i < (r.Results?.Length ?? 0); i++)
        {
            CgroupsResult x = r.Results![i];
            sb.Append(i == 0 ? "" : " ").Append("{Data:").Append(x.Data).Append(" IsError:").Append(x.IsError ? "true" : "false").Append('}');
        }
        return sb.Append("]}").ToString();
    }
}
