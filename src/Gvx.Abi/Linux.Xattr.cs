// Port of the name constants in pkg/abi/linux/xattr.go.

namespace Gvx.Abi;

public static partial class Linux
{
    public const string XATTR_SECURITY_PREFIX = "security.";
    public const string XATTR_SECURITY_CAPABILITY = XATTR_SECURITY_PREFIX + "capability";
    public const string XATTR_SYSTEM_PREFIX = "system.";
    public const string XATTR_TRUSTED_PREFIX = "trusted.";
    public const string XATTR_USER_PREFIX = "user.";
    public const string XATTR_NAME_POSIX_ACL_ACCESS = XATTR_SYSTEM_PREFIX + "posix_acl_access";
    public const string XATTR_NAME_POSIX_ACL_DEFAULT = XATTR_SYSTEM_PREFIX + "posix_acl_default";
}
