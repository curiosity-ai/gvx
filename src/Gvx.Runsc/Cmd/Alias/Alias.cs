// Port of runsc/cmd/alias/aliases.go and the command of
// runsc/cmd/alias/bwrap/cli.go. The parser and the sandbox preparation are
// in Bwrap.cs; the sandbox launch (sandboxexec/sandbox) is not ported.

using Gvx.Runsc.Cmd.Util;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using Gvx.Runsc.Subcommands;
using OciSpec = Gvx.Specs.Spec;

namespace Gvx.Runsc.Cmd.Alias
{

/// <summary>Package-level functions of runsc/cmd/alias.</summary>
public static class AliasFuncs
{
    /// <summary>
    /// Routes a run of the binary under an alias name: as "bwrap", inserts
    /// the "bwrap" subcommand after the program name (Go: HandleAlias).
    /// </summary>
    public static string[] HandleAlias(string[] osArgs)
    {
        switch (GoPath.Base(osArgs[0]))
        {
            case "bwrap":
                return [osArgs[0], "bwrap", .. osArgs[1..]];
            case "nsjail":
                throw new InvalidOperationException("Nsjail alias not implemented");
        }
        return osArgs;
    }

    /// <summary>The alias subcommands and their groups (Go: Commands).</summary>
    public static List<(ISubCommand Cmd, string Group)> Commands() => [(new Bwrap.Cli(), "")];
}

namespace Bwrap
{
    /// <summary>Implements the "bwrap" command (Go: bwrap.Cli).</summary>
    public sealed class Cli : ISubCommand
    {
        private const string BubblewrapVersion = "0.11.0";

        private readonly StringValue _bind = new();
        private readonly StringValue _roBind = new();
        private readonly StringValue _tmpfs = new();
        private readonly BoolValue _unshareNet = new();
        private readonly StringValue _chdir = new();
        private readonly StringValue _setEnv = new();
        private readonly BoolValue _clearEnv = new();
        private readonly StringValue _unsetEnv = new();
        private readonly IntValue _uid = new();
        private readonly IntValue _gid = new();
        private readonly BoolValue _unshareUser = new();
        private readonly BoolValue _unshareIPC = new();
        private readonly BoolValue _unsharePID = new();
        private readonly BoolValue _unshareUTS = new();
        private readonly BoolValue _unshareCgroup = new();
        private readonly BoolValue _unshareAll = new();
        private readonly StringValue _hostname = new();
        private readonly StringValue _proc = new();
        private readonly StringValue _capDrop = new();
        private readonly StringValue _capAdd = new();
        private readonly BoolValue _newSession = new();
        private readonly BoolValue _dieWithParent = new();
        private readonly StringValue _argv0 = new();
        private readonly StringValue _perms = new();
        private readonly StringValue _dir = new();
        private readonly BoolValue _asPID1 = new();
        private readonly StringValue _dev = new();
        private readonly BoolValue _version = new();

        public string Name() => "bwrap";

        public string Synopsis() => "Bubblewrap-compatible sandboxing command.";

        public string Usage() => "bwrap [flags] <cmd> - runs command in gVisor sandbox with a bubblewrap-like cli.\n";

        public void SetFlags(FlagSet f)
        {
            f.StringVar(_bind, "bind", "", "Bind mount SRC to DEST.");
            f.StringVar(_roBind, "ro-bind", "", "Read-only bind mount SRC to DEST.");
            f.StringVar(_tmpfs, "tmpfs", "", "Mount tmpfs at DEST.");
            f.BoolVar(_unshareNet, "unshare-net", false, "Unshare network namespace.");
            f.StringVar(_chdir, "chdir", "", "Change directory to DIR.");
            f.StringVar(_setEnv, "setenv", "", "Set an environment variable");
            f.BoolVar(_clearEnv, "clearenv", false, "Unset all environment variables");
            f.StringVar(_unsetEnv, "unsetenv", "", "Unset an environment variable");
            f.IntVar(_uid, "uid", -1, "Custom uid in the sandbox (requires --unshare-user or --userns)");
            f.IntVar(_gid, "gid", -1, "Custom gid in the sandbox (requires --unshare-user or --userns)");
            f.BoolVar(_unshareUser, "unshare-user", false, "Create new user namespace (may be automatically implied if not root)");
            f.BoolVar(_unshareIPC, "unshare-ipc", false, "Create new ipc namespace");
            f.BoolVar(_unsharePID, "unshare-pid", false, "Create new pid namespace");
            f.BoolVar(_unshareUTS, "unshare-uts", false, "Create new uts namespace");
            f.StringVar(_hostname, "hostname", "", "Custom hostname in the sandbox");
            f.StringVar(_proc, "proc", "", "Mount new procfs on DEST");
            f.BoolVar(_unshareCgroup, "unshare-cgroup", false, "Create new cgroup namespace");
            f.BoolVar(_unshareAll, "unshare-all", false, "Unshare every namespace we support by default");
            f.StringVar(_capDrop, "cap-drop", "", "Drop capabilities when running as privileged user");
            f.StringVar(_capAdd, "cap-add", "", "Add capabilities when running as privileged user");
            f.BoolVar(_newSession, "new-session", false, "Create a new terminal session");
            f.BoolVar(_dieWithParent, "die-with-parent", false, "Kills with SIGKILL child process (COMMAND) when runsc or runsc's parent dies");
            f.StringVar(_argv0, "argv0", "", "Set argv[0] to VALUE before running the program");
            f.StringVar(_perms, "perms", "", "Set permissions of the next argument (--tmpfs, --dir)");
            f.StringVar(_dir, "dir", "", "Create dir at DEST");
            f.BoolVar(_asPID1, "as-pid-1", false, "Do not install a reaper process with PID=1");
            f.StringVar(_dev, "dev", "", "Mount new dev on DEST");
            f.BoolVar(_version, "version", false, "Print the version and exit.");
            f.Usage = () =>
            {
                var sb = new System.Text.StringBuilder(Usage());
                sb.Append("\nSupported flags:\n");
                f.VisitAll(fl => sb.Append("  --").Append(Subcommands.Commander.PadRight(fl.Name, 20)).Append(' ').Append(fl.Usage).Append('\n'));
                f.Output.Write(sb.ToString());
            };
        }

        public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            string[] bwrapArgs = CmdFuncs.CommandLineArgs.Length > 0 ? CmdFuncs.CommandLineArgs[1..] : [];
            BwrapConfig cfg;
            try
            {
                cfg = BwrapConfig.Parse(bwrapArgs, [.. GoOs.Environ()], Environment.CurrentDirectory);
            }
            catch (BwrapException e)
            {
                return RunscUtil.Errorf($"bwrap: {e.Message}");
            }
            if (cfg.PrintVersion)
            {
                GoProcess.Stdout.Write($"bubblewrap {BubblewrapVersion} (runsc {Version.Version.Get()})\n");
                return ExitStatus.ExitSuccess;
            }
            cfg.RunscConfig = (Config)args[0]!;
            // Go: do. The checks and host directories come first.
            try
            {
                cfg.PrepareSandbox();
            }
            catch (BwrapException e)
            {
                return RunscUtil.Errorf(e.Message);
            }
            throw CmdFuncs.Unported("bwrap sandbox launch (sandboxexec/sandbox: New and Exec)");
        }
    }
}
}
