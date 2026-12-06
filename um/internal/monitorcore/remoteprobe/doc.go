// Package remoteprobe is the Go port of the P6 remote-probe server plane:
// the independent Remote Probes v1 SQLite store, the closed probe registry and
// its desired-state lifecycle, and the HMAC machine ingest plane.
//
// The sub-packages mirror the Python oracle modules one-to-one:
//
//	wire      remote_probe/__init__.py + payload.py + direct_probe.py vocabularies
//	store     monitor-v2/web/remote_store.py
//	registry  monitor-v2/web/remote_registry.py + sbox-cm/p6_provision.py
//	ingest    monitor-v2/web/remote_ingest.py
//
// There is no HTTP handler here: the packages expose closed interfaces and the
// HTTP layer owns route dispatch and byte framing only. DARK is the default
// (an absent registry config reports not_configured and the route answers a
// plain 404), and the machine-auth entry point has no session, password or CSRF
// fallback.
//
// The cross-runtime test in interop_test.go drives the REAL Python modules in
// monitor-v2: Python seeds a Remote Probes v1 database and a registry, Go reads
// and writes both planes, and Python reopens the result to validate schema,
// canonical bytes, continuity, duplicate/replay rejection, identity and
// revocation terminal state.
package remoteprobe
