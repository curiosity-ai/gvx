// Port of runsc/cmd/metricserver/metricserver_main.go: the runsc-metric-server
// sidecar binary.

using Gvx.Runsc;
using Gvx.Runsc.Cmd.Metricserver;

string[] osArgs = GoArgv.Read(args);
int code = MetricserverMain.Main(osArgs);
GoProcess.Exit(code);
return code;
