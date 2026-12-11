package syscallsgolden

// The socket providers register themselves in init, as runsc imports them.
import (
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
)
