// Port of runsc/cmd/sentry/sentry_main.go: the gvisor_sentry sidecar binary.

using Gvx.Runsc;
using Gvx.Runsc.Cli;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;

string[] osArgs = GoArgv.Read(args);
GoProcess.Args = osArgs;
Sentrycli.Main(GvisorbinariesPkg.GvisorSentry, osArgs);
return 0;
