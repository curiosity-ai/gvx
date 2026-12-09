// Port of webhook/main.go: the binary that serves the mutating Kubernetes
// admission webhook.

using Gvx.Runsc;
using Gvx.Webhook;

string[] osArgs = GoArgv.Read(args);
int code = WebhookCli.Main(osArgs);
GoProcess.Exit(code);
return code;
