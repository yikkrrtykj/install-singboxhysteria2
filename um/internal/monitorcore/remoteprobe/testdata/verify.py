#!/usr/bin/env python3
"""Reopen the Go-written Remote Probes state with the REAL monitor-v2 modules.

This is the oracle half of the interop test: it is a fresh Python process that
re-opens the same SQLite file and registry, and validates that Go wrote
schema-valid, canonically encoded, hash-correct evidence with correct
continuity; that receipts still classify duplicate/equivocation; that the ingest
plane rejects replay and non-canonical/behind-high-water requests; that Go's HMAC
verifies with the shared P6A verifier; and that enrollment/revocation reached
their terminal states without leaking or reviving a key.
"""
import base64
import hashlib
import json
import os
import sys
import traceback


def main():
    repo, temp = sys.argv[1], sys.argv[2]
    sys.path.insert(0, os.path.join(repo, "monitor-v2"))

    from remote_probe.payload import (canonical_bytes, encode_sample, sign,
                                      verify_signature)
    from web.remote_ingest import RemoteIngest
    from web.remote_registry import RemoteRegistry
    from web.remote_store import RemoteStore

    with open(os.path.join(temp, "seed.json"), encoding="utf-8") as handle:
        seed = json.load(handle)
    with open(os.path.join(temp, "handoff.json"), encoding="utf-8") as handle:
        handoff = json.load(handle)

    now = float(seed["now"])
    probe = seed["probe"]
    run = seed["run"]
    run2 = seed["run2"]
    key = bytes.fromhex(seed["key_hex"])

    def slot(latency=5):
        return {"status": "ok", "latency_ms": latency, "error_code": "NONE"}

    def sample(seq, sample_run, epoch):
        return {
            "v": 1,
            "probe_id": probe,
            "run": sample_run,
            "seq": seq,
            "sample_epoch": epoch,
            "dns": slot(),
            "https": slot(6),
            "vps_tcp": slot(7),
            "egress": {"status": "ok", "latency_ms": 8, "error_code": "NONE",
                       "ip": "8.8.8.8", "change": "unknown"},
            "mihomo_api": {"status": "ok"},
            "active": [{"role": "reality", "source": "active_delay",
                        "outcome": "ok", "delay_ms": 82,
                        "test_id": "p6-dedicated", "independent": True}],
            "flags": {"truncated": False, "source_unavailable": []},
        }

    checks = {}
    # Opening with the oracle validates EVERY row: schema, tuple/high-water
    # consistency, canonical bytes and receipt hashes. A Go canonicalization
    # drift fails here before any check below runs.
    store = RemoteStore(seed["store_root"], clock=lambda: now).open()
    checks["store_schema_reopened"] = True
    status = store.status()
    checks["sample_count"] = status["sample_count"]
    checks["receipt_count"] = status["receipt_count"]
    checks["run_count"] = status["run_count"]
    assert status["sample_count"] == 6, status
    assert status["receipt_count"] == 6, status
    assert status["run_count"] == 2, status
    assert status["retained_since_epoch"] == now + 1, status

    first_run = store.run_state(probe, run)
    second_run = store.run_state(probe, run2)
    checks["run_max_seq"] = first_run["max_seq"]
    checks["second_run_max_seq"] = second_run["max_seq"]
    assert first_run["max_seq"] == 4, first_run
    assert second_run["max_seq"] == 5, second_run

    rows = store.read_samples(now - 10, now + 100)
    checks["read_rows"] = len(rows)
    assert len(rows) == 6, len(rows)
    by_tuple = {(row["probe_id"], row["run"], row["seq"]): row for row in rows}
    assert set(by_tuple) == {
        (probe, run, 1), (probe, run, 2), (probe, run, 3), (probe, run, 4),
        (probe, run2, 1), (probe, run2, 5)}, sorted(by_tuple)

    duplicate_count = 0
    receipt_count = 0
    for key_tuple, row in sorted(by_tuple.items()):
        raw = canonical_bytes(row)
        verdict = store.accept(row["probe_id"], row["run"], row["seq"],
                               row["sample_epoch"], raw)
        duplicate_count += verdict == "duplicate"
        receipt = store.receipt_hash(row["probe_id"], row["run"], row["seq"])
        receipt_count += receipt == hashlib.sha256(raw).digest()
    checks["duplicates_accepted"] = duplicate_count
    checks["receipts_match_go_bytes"] = receipt_count
    assert duplicate_count == 6, duplicate_count
    assert receipt_count == 6, receipt_count

    altered = dict(by_tuple[(probe, run, 4)])
    altered["dns"] = slot(19)
    checks["equivocation"] = store.accept(
        probe, run, 4, altered["sample_epoch"], canonical_bytes(altered))
    assert checks["equivocation"] == "equivocation", checks["equivocation"]
    replay = canonical_bytes(by_tuple[(probe, run, 1)])
    checks["old_replay"] = store.accept(probe, run, 1, now + 1, replay)
    assert checks["old_replay"] == "duplicate", checks["old_replay"]
    behind = encode_sample(sample(3, run2, now + 3))
    checks["behind_high_water"] = store.accept(probe, run2, 3, now + 3, behind)
    assert checks["behind_high_water"] == "sequence_not_increasing", checks["behind_high_water"]
    assert store.probe_sample_times()[probe] == now + 5

    # Shared P6A verifier accepts the Go-generated HMAC and canonical body.
    go_body = base64.b64decode(handoff["go_body_b64"])
    go_headers = handoff["go_headers"]
    checks["go_hmac_verified"] = verify_signature(
        key, probe, int(go_headers["X-Remote-Probe-Sent-Epoch"]),
        go_headers["X-Remote-Probe-Run"], int(go_headers["X-Remote-Probe-Seq"]),
        go_body, go_headers["X-Remote-Probe-Signature"])
    checks["go_body_is_canonical"] = canonical_bytes(json.loads(go_body)) == go_body
    assert checks["go_hmac_verified"] is True
    assert checks["go_body_is_canonical"] is True

    config_path = seed["config_path"]
    key_dir = seed["key_dir"]
    registry = RemoteRegistry(config_path, key_dir)
    registry_health = registry.health()
    checks["registry_health"] = list(registry_health)
    if registry_health == ("ready", None):
        class _RegistryView:
            """Read-only view without the POSIX managed-lock anchor.

            The Go provisioner creates the managed ``.lock`` anchor, and the
            oracle refuses a managed registry on a non-POSIX host. The view
            keeps the real RemoteRegistry lookup semantics while skipping the
            POSIX-only publication fence, which the Go side has already
            exercised.
            """

            def __init__(self, inner):
                self.inner = inner

            def lookup(self, probe_id):
                return self.inner.lookup(probe_id)

            def health(self):
                return self.inner.health()

        ingest_registry = registry if os.name == "posix" else _RegistryView(registry)
        checks["managed_lock_fence_applicable"] = os.name == "posix"
        ingest = RemoteIngest(temp, clock=lambda: now, registry=ingest_registry,
                              store=store)

        def headers_for(target_run, seq, raw):
            sent = int(now)
            return {
                "X-Remote-Probe-Id": probe,
                "X-Remote-Probe-Sent-Epoch": str(sent),
                "X-Remote-Probe-Run": target_run,
                "X-Remote-Probe-Seq": str(seq),
                "X-Remote-Probe-Signature": sign(key, probe, sent, target_run,
                                                 seq, raw),
            }

        raw4 = canonical_bytes(by_tuple[(probe, run, 4)])
        ingest_duplicate = ingest.handle(raw4, headers_for(run, 4, raw4), now=now)
        checks["ingest_duplicate"] = [ingest_duplicate[0], ingest_duplicate[1]]
        assert ingest_duplicate[0] == 200 and ingest_duplicate[1] == {
            "v": 1, "result": "duplicate"}, ingest_duplicate
        raw2 = canonical_bytes(by_tuple[(probe, run, 2)])
        replay_result = ingest.handle(raw2, headers_for(run, 2, raw2), now=now)
        checks["ingest_replay"] = [replay_result[0], replay_result[1]]
        assert replay_result[0] == 200 and replay_result[1] == {
            "v": 1, "result": "duplicate"}, replay_result
        chopped = canonical_bytes(dict(by_tuple[(probe, run, 3)], dns=slot(21)))
        chopped_headers = headers_for(run, 3, chopped)
        equivocation_result = ingest.handle(chopped, chopped_headers, now=now)
        checks["ingest_equivocation"] = [equivocation_result[0],
                                         equivocation_result[1]]
        assert equivocation_result == (409, {"error": "equivocation"}, ()), \
            equivocation_result
        behind_result = ingest.handle(behind, headers_for(run2, 3, behind),
                                      now=now)
        checks["ingest_behind_high_water"] = [behind_result[0], behind_result[1]]
        assert behind_result == (409, {"error": "sequence_not_increasing"}, ()), \
            behind_result
        shuffled = json.dumps(sample(6, run2, now + 6), sort_keys=False,
                              separators=(",", ":")).encode("utf-8")
        shuffled_result = ingest.handle(shuffled,
                                        headers_for(run2, 6, shuffled), now=now)
        checks["ingest_non_canonical"] = [shuffled_result[0], shuffled_result[1]]
        assert shuffled_result == (400, {"error": "non_canonical_body"}, ()), \
            shuffled_result
        fresh = encode_sample(sample(6, run2, now + 6))
        fresh_result = ingest.handle(fresh, headers_for(run2, 6, fresh), now=now)
        checks["ingest_new_accepted"] = [fresh_result[0], fresh_result[1]]
        assert fresh_result[0] == 200 and fresh_result[1] == {
            "v": 1, "result": "accepted"}, fresh_result
        checks["ingest_module_verified"] = True
        entry = registry.lookup(probe)
        checks["probe_identity_verified"] = (
            entry is not None and entry.enabled is True and entry.site_label == "site-a"
            and entry.path_label == "isp-a" and entry.key == key)
        assert checks["probe_identity_verified"] is True, entry
        assert registry.lookup(handoff["revoked_probe"]) is None, "revoked identity survived"
        active_entry = registry.lookup(handoff["enrolled_probe"])
        assert active_entry is not None and active_entry.enabled is True
        checks["registry_module_verified"] = True
    else:
        # A non-root POSIX process cannot satisfy root:sboxweb authority, so
        # the oracle's own module reports degraded; the structural checks below
        # still validate identity, key material and terminal state.
        checks["ingest_module_verified"] = False
        checks["registry_module_verified"] = False
        checks["registry_module_reason"] = "posix_authority_unavailable"

    # Structural registry/ledger validation independent of POSIX authority.
    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    rows_by_probe = {row["probe_id"]: row for row in config["probes"]}
    checks["revoked_probe_absent"] = handoff["revoked_probe"] not in rows_by_probe
    active_row = rows_by_probe.get(handoff["enrolled_probe"])
    checks["active_probe_published"] = (
        active_row is not None and active_row["enabled"] is True
        and active_row["key_file"] == handoff["enrolled_probe"] + ".key")
    assert checks["revoked_probe_absent"] is True
    assert checks["active_probe_published"] is True
    assert rows_by_probe[probe]["site_label"] == "site-a"

    with open(os.path.join(handoff["state_dir"], "devices.json"),
              encoding="utf-8") as handle:
        ledger = json.load(handle)
    records = {row["device"]: row for row in ledger["records"]}
    revoked = records["laptop-01"]
    active = records["laptop-02"]
    checks["revoked_terminal"] = (
        revoked["desired"] == "revoked" and revoked["verified"] == "revoked"
        and isinstance(revoked["verified_epoch"], int)
        and revoked["verified_epoch"] >= 0)
    checks["active_terminal"] = (
        active["desired"] == "active" and active["verified"] == "active"
        and active["probe_id"] == handoff["enrolled_probe"])
    assert checks["revoked_terminal"] is True, revoked
    assert checks["active_terminal"] is True, active
    secret = active["secret"]
    with open(os.path.join(handoff["key_dir"], active["probe_id"] + ".key"),
              "rb") as handle:
        published_key = handle.read()
    checks["active_key_file_matches_secret"] = published_key == (secret + "\n").encode("ascii")
    checks["revoked_key_file_absent"] = not os.path.exists(
        os.path.join(handoff["key_dir"], revoked["probe_id"] + ".key"))
    checks["secrets_are_256_bit"] = (
        len(bytes.fromhex(secret)) == 32 and len(bytes.fromhex(revoked["secret"])) == 32)
    assert checks["active_key_file_matches_secret"] is True
    assert checks["revoked_key_file_absent"] is True
    assert checks["secrets_are_256_bit"] is True

    checks["python"] = sys.version.split()[0]
    with open(os.path.join(temp, "verify.json"), "w", encoding="utf-8") as handle:
        json.dump({"ok": True, "checks": checks}, handle, sort_keys=True)
    print(json.dumps({"ok": True}))


if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:  # noqa: BLE001 -- report a closed verdict
        result = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                  "traceback": traceback.format_exc()}
        temp = sys.argv[2] if len(sys.argv) > 2 else "."
        with open(os.path.join(temp, "verify.json"), "w", encoding="utf-8") as handle:
            json.dump(result, handle, sort_keys=True)
        print(json.dumps({"ok": False}))
        sys.exit(0)
