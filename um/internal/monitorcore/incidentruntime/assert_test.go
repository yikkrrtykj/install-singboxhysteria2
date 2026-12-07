package incidentruntime

// The compiler is the first test: the concrete history store must satisfy the History
// interface this package depends on. Declaring it here rather than in the package's own
// file keeps the dependency direction honest -- the store does not import the scanner,
// and a signature drift surfaces as a build failure at the one place that cares.

import "github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"

// A nil *history.Store still satisfies the interface at compile time.
var _ History = (*history.Store)(nil)
