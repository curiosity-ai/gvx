// Port of runsc/main.go: the runsc binary.
//
// Go runs runsc/coretagprime from a package init function, before flag
// parsing. .NET has no package init, so Main primes it first.

using Gvx.Runsc;
using Gvx.Runsc.Cli;

string[] osArgs = GoArgv.Read(args);
Gvx.Runsc.Coretagprime.Coretagprime.Prime(osArgs[1..]);
GoProcess.Args = osArgs;
Maincli.Main(osArgs);
return 0;
