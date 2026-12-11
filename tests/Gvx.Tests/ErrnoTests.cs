using Gvx.Errors;

namespace Gvx.Tests;

public sealed class ErrnoTests
{
    [Theory]
    [InlineData(Errno.EFAULT, "bad address")]
    [InlineData(Errno.EUCLEAN, "structure needs cleaning")]
    [InlineData(Errno.EHWPOISON, "memory page has hardware error")]
    [InlineData(Errno.ECANCELED, "operation Canceled")]
    public void MessagesMatchLinuxErr(Errno e, string message) => Assert.Equal(message, e.Message());

    [Fact]
    public void GapsAreInvalid()
    {
        // linuxerr marks ELOOP+1 and EBADSLT+1 as errNotValidError.
        Assert.False(((Errno)((uint)Errno.ELOOP + 1)).IsValid());
        Assert.Throws<InvalidOperationException>(() => LinuxErr.FromUnix((int)Errno.EBADSLT + 1));
        Assert.Equal(Errno.ENOENT, LinuxErr.FromUnix(2));
        Assert.Equal(Errno.EAGAIN, Errno.EWOULDBLOCK);
    }
}
