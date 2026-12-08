// Optional interfaces that the gvx syscall handlers of
// pkg/sentry/syscalls/linux (sys_file_xplat.go, sys_inotify_xplat.go) test
// for on file and dentry implementations.

using Gvx.Errors;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// Marks a file description that serves fallocate modes other than 0, such
/// as FALLOC_FL_PUNCH_HOLE (Go: fallocateModeServer).
/// </summary>
public interface IFallocateModeServer
{
}

/// <summary>
/// Lets a dentry refuse a new guest inotify watch, as when the host event
/// bridge of its filesystem is full (Go: inotifyWatchAdmitter).
/// </summary>
public interface IInotifyWatchAdmitter
{
    Errno AdmitInotifyWatch();
}
