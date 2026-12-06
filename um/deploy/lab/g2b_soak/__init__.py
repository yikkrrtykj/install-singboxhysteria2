# Package marker for the UM-G2-B Checkpoint D active data-plane soak helpers.
#
# This package exists so the soak driver (`um/deploy/lab/g2b_active_soak.py`) can
# keep its measurement, load-generation, capacity and evidence code reviewable in
# separate files. It is lab code: nothing here is imported by the product.
#
# Layout:
#   evidence.py    counter registry, JSONL/heartbeat/phase writers, verdict and
#                  error classification (closed vocabularies, no free text)
#   procmetrics.py per-process CPU/RSS/FD/thread samples read from /proc
#   loadgen.py     REAL connection churn (real sing-box socks clients), HTTP
#                  readers, an SSE reader, and the restricted-export watcher
#   capacity.py    near-capacity history SQLite pre-fill through the REAL
#                  monitor-v2 store, plus query/write latency probes at that size
#
# Linux only: the soak lane is a Linux qualification lane. On other platforms the
# driver refuses with a precondition error before doing anything (never a SKIP).

__all__ = ["capacity", "evidence", "loadgen", "procmetrics"]
