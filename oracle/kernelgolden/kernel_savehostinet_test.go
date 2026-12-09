package kernelgolden

// The host network stack of the hostinet kernelsave scenario.

import (
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/hostinet"
)

// kernelSaveHostinet names the scenarios whose root network namespace holds
// the host network stack (kernelHostinetNetNS).
var kernelSaveHostinet = map[string]bool{"hostinet": true}

// kernelUseHostinet makes kernelSaveScenario build kernelHostinetNetNS.
var kernelUseHostinet bool

// kernelHostinetNetNS builds a root network namespace on the host network
// stack. The stack reads nothing from the host: ResetConfig only allows the
// socket types runsc allows, so the saved stack does not depend on the host.
func kernelHostinetNetNS(userNS *auth.UserNamespace) *inet.Namespace {
	s := hostinet.NewStack()
	s.ResetConfig()
	return inet.NewRootNamespace(s, nil, userNS)
}
