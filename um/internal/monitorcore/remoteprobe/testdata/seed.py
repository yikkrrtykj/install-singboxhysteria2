#!/usr/bin/env python3
"""Seed the Remote Probes oracle state used by the Go interop test.

This script uses ONLY the real monitor-v2 modules: it creates a v1 SQLite store
with two accepted samples (evidence + immutable receipts + run continuity) and
publishes a registry config/key pair that the Go registry loader and ingest
plane must accept. It also emits one correctly signed ingest request so the Go
HMAC verifier can be exercised against a real Python signature.
"""
import hashlib
import json
import os
import sys


def main():
    repo, temp = sys.argv[1], sys.argv[2]
    sys.path.insert(0, os.path.join(repo, "monitor-v2"))

    import remote_probe  # noqa: F401  (module presence check)
    from remote_probe.payload import encode_sample, sign
    from web.remote_registry import RemoteRegistry
    from web.remote_store import RemoteStore

    now = 1700000000.0
    probe = "office-sg-isp-a"
    run = "0123456789abcdef" * 2
    run2 = "fedcba9876543210" * 2
    key_hex = "0123456789abcdef" * 4
    key = bytes.fromhex(key_hex)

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

    store_root = os.path.join(temp, "store")
    store = RemoteStore(store_root, clock=lambda: now).open()
    bodies = {}
    for seq in (1, 2):
        raw = encode_sample(sample(seq, run, now + seq))
        verdict = store.accept(probe, run, seq, now + seq, raw)
        assert verdict == "accepted", verdict
        bodies[seq] = raw
    run_state = store.run_state(probe, run)
    receipt_hashes = {seq: store.receipt_hash(probe, run, seq).hex()
                      for seq in (1, 2)}
    assert run_state["max_seq"] == 2, run_state
    store.close()

    config_dir = os.path.join(temp, "config")
    key_dir = os.path.join(config_dir, "remote-probes.d")
    os.makedirs(key_dir, exist_ok=True)
    key_file = probe + ".key"
    with open(os.path.join(key_dir, key_file), "wb") as handle:
        handle.write((key_hex + "\n").encode("ascii"))
    config = {"v": 1, "probes": [{"probe_id": probe, "enabled": True,
                                  "site_label": "site-a",
                                  "path_label": "isp-a",
                                  "key_file": key_file}]}
    config_path = os.path.join(config_dir, "remote-probes.json")
    with open(config_path, "w", encoding="utf-8") as handle:
        json.dump(config, handle, sort_keys=True)
    registry = RemoteRegistry(config_path, key_dir)
    registry_health = registry.health()
    registry_authority_ok = registry_health == ("ready", None)
    if registry_authority_ok:
        assert registry.lookup(probe).key == key

    r2_body = encode_sample(sample(1, run2, now + 1))
    sent = int(now)
    r2_headers = {
        "X-Remote-Probe-Id": probe,
        "X-Remote-Probe-Sent-Epoch": str(sent),
        "X-Remote-Probe-Run": run2,
        "X-Remote-Probe-Seq": "1",
        "X-Remote-Probe-Signature": sign(key, probe, sent, run2, 1, r2_body),
    }

    print(json.dumps({
        "python": sys.version.split()[0],
        "now": now,
        "probe": probe,
        "run": run,
        "run2": run2,
        "key_hex": key_hex,
        "store_root": store_root,
        "config_dir": config_dir,
        "config_path": config_path,
        "key_dir": key_dir,
        "bodies": {str(seq): raw.decode("utf-8") for seq, raw in bodies.items()},
        "receipt_hashes": {str(seq): digest for seq, digest in receipt_hashes.items()},
        "run_state": run_state,
        "run2_body": r2_body.decode("utf-8"),
        "run2_headers": r2_headers,
        "registry_authority_ok": registry_authority_ok,
        "registry_health": list(registry_health),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
