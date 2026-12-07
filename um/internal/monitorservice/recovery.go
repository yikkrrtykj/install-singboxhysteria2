package monitorservice

// The recovery plane's process-wide state.
//
// It lives on the runtime rather than on the HTTP server for one reason: the limiter
// and the guard must survive a server rebuild. A limiter that was recreated whenever
// the surface was assembled would reset its own lockout, which is exactly the bug a
// rate limiter cannot have.

import (
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
)

// RecoveryState is the per-address limiter plus the global verification guard.
type RecoveryState struct {
	Limiter *monitorauth.LoginRateLimiter
	Guard   *monitorauth.RecoveryGuard
}

// NewRecoveryState builds the recovery plane's bounds.
func NewRecoveryState(clock func() time.Time) *RecoveryState {
	return &RecoveryState{
		Limiter: monitorauth.NewRecoveryLimiter(clock),
		Guard:   monitorauth.NewRecoveryGuard(clock),
	}
}
