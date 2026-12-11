// Long-lived host threads for task goroutines. Go runs each task goroutine on
// a runtime thread that never exits; it goes back to the scheduler when the
// goroutine ends. Platforms depend on that: ptrace ties each traced stub
// thread to the host thread that attached it, and PTRACE_O_EXITKILL kills the
// stub, and with it the address space, when that thread exits. A task thread
// that ended would kill the stub that other tasks still use, so finished
// task threads park here and run the next task goroutine instead of exiting.

namespace Gvx.Sentry.Kernel;

/// <summary>A pool of host threads that run task goroutines and never exit.</summary>
internal static class GoroutineThreads
{
    private static readonly Lock s_mu = new();
    private static readonly Stack<Worker> s_idle = new();

    /// <summary>
    /// Runs body on an idle pooled thread, or on a new one. body runs in the
    /// caller's execution context, as a new thread's would, not in the one of
    /// the code that first started the pooled thread, so async locals (such
    /// as a test's random source) follow the caller.
    /// </summary>
    public static void Go(System.Action body, string name)
    {
        Worker? w;
        lock (s_mu)
        {
            s_idle.TryPop(out w);
        }
        if (w is null)
        {
            w = new Worker();
            w.Body = body;
            var th = new Thread(w.Loop) { IsBackground = true, Name = name };
            th.Start();
            return;
        }
        w.Start(body, ExecutionContext.Capture());
    }

    private sealed class Worker
    {
        private readonly SemaphoreSlim _wake = new(0);
        public System.Action? Body;
        private ExecutionContext? _context;

        public void Start(System.Action body, ExecutionContext? context)
        {
            Body = body;
            _context = context;
            _wake.Release();
        }

        public void Loop()
        {
            while (true)
            {
                System.Action body = Body!;
                ExecutionContext? context = _context;
                Body = null;
                _context = null;
                if (context is null)
                {
                    body();
                }
                else
                {
                    ExecutionContext.Run(context, static b => ((System.Action)b!)(), body);
                }
                lock (s_mu)
                {
                    s_idle.Push(this);
                }
                _wake.Wait();
            }
        }
    }
}
