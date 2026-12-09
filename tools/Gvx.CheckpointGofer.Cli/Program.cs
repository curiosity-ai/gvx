// Port of runsc/checkpointgofer/main.go: the checkpointgofer sidecar binary.

using Gvx.Runsc;
using Gvx.Runsc.Checkpointgofer;

string[] osArgs = GoArgv.Read(args);
GoProcess.Args = osArgs;
CheckpointGofercli.Main(osArgs);
return 0;
