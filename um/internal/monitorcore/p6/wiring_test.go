package p6

import (
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
)

// The wiring ports are satisfied by the already-ported production types, so the
// HTTP surface can pass the broker and the readers directly instead of building
// adapters that could drift.
var (
	_ RPC = (*e3broker.Broker)(nil)
)

// store implementations satisfy their ports.
var (
	_ ArtifactStore     = artifactStore{}
	_ DistributionStore = distributionStore{}
	_ QualityStore      = qualityStore{}
)
