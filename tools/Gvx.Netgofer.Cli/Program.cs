// Port of runsc/cmd/netgofer/main.go: the runsc-netgofer sidecar binary.

using Gvx.Runsc;
using Gvx.Runsc.Cli;

string[] osArgs = GoArgv.Read(args);
GoProcess.Args = osArgs;
Netgofercli.Main(osArgs);
return 0;
