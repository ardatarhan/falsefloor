#!/usr/bin/env python3
"""Isolated regression tests for Falsefloor native-host protocol v2.

Every test runs the real ``nullvault_host.py`` as a subprocess inside a
``tempfile.TemporaryDirectory`` with ``HOME`` / ``LOCALAPPDATA`` pointed at it,
so no real on-disk vault, Keychain entry, or Touch ID helper is ever touched.
Tests that would need the macOS Touch ID helper detect its absence and skip
cleanly.
"""

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from pathlib import Path

if __package__:
    from .test_host_and_build import close_host, isolated_script
else:
    from test_host_and_build import close_host, isolated_script
CONTAINER_SIZE = 2097152
CHUNK_SIZE = 262144


def _vault_dir_name():
    return "NullVault" if sys.platform == "win32" else ".nullvault"


class HostFixture:
    """Spawn the real native host against an ephemeral vault directory."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.vault_dir = os.path.join(self.home, _vault_dir_name())
        env = os.environ.copy()
        env["HOME"] = self.home
        env["LOCALAPPDATA"] = self.home
        # Don't let the test runner's PYTHONPATH drag in other installed copies.
        env.pop("PYTHONPATH", None)
        self.proc = subprocess.Popen(
            [sys.executable, "-I", isolated_script(self.home)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )

    def send(self, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.proc.stdin.write(struct.pack("=I", len(raw)) + raw)
        self.proc.stdin.flush()
        hdr = self.proc.stdout.read(4)
        assert len(hdr) == 4, "host closed stdout prematurely"
        length = struct.unpack("=I", hdr)[0]
        body = self.proc.stdout.read(length)
        return json.loads(body.decode("utf-8"))

    def close(self):
        close_host(self.proc)
        self.tmp.cleanup()


def _vault_bytes(seed):
    """Deterministic 2 MiB payload for a given seed."""
    out = bytearray(CONTAINER_SIZE)
    # Fill with a fast-to-generate pattern distinct per seed.
    chunk = (f"vault-{seed}-".encode("ascii") * 4096)[:4096]
    for off in range(0, CONTAINER_SIZE, 4096):
        out[off:off + 4096] = chunk
    # Perturb first and last bytes so sha256 differs per seed.
    out[0] = seed & 0xFF
    out[-1] = (seed >> 8) & 0xFF
    return bytes(out)


def _write_chunks(fx, txid, data):
    for off in range(0, len(data), CHUNK_SIZE):
        chunk = data[off:off + CHUNK_SIZE]
        res = fx.send({
            "cmd": "write_chunk",
            "transactionId": txid,
            "offset": off,
            "data": base64.b64encode(chunk).decode("ascii"),
        })
        assert res["ok"] is True, res


def _commit(fx, txid, expected_revision, **extra):
    msg = {
        "cmd": "write_commit",
        "transactionId": txid,
        "expectedRevision": expected_revision,
    }
    msg.update(extra)
    return fx.send(msg)


def _read_vault(fx):
    out = bytearray()
    for off in range(0, CONTAINER_SIZE, CHUNK_SIZE):
        r = fx.send({"cmd": "read_chunk", "offset": off, "length": min(CHUNK_SIZE, CONTAINER_SIZE - off)})
        assert r["ok"] is True and r["exists"] is True, r
        out.extend(base64.b64decode(r["data"]))
    return bytes(out)


class ProtocolV2Tests(unittest.TestCase):
    def setUp(self):
        self.fx = HostFixture()

    def tearDown(self):
        self.fx.close()

    # ---- ping ---------------------------------------------------------------

    def test_ping_returns_revision_and_null_for_absent(self):
        r = self.fx.send({"cmd": "ping"})
        self.assertEqual(r["ok"], True)
        self.assertEqual(r["storageProtocol"], 2)
        self.assertEqual(r["exists"], False)
        self.assertIsNone(r["revision"])
        self.assertFalse(os.path.exists(self.fx.vault_dir))

        # After a commit, ping returns the matching sha256 hex.
        data = _vault_bytes(1)
        txid = secrets.token_hex(16)
        _write_chunks(self.fx, txid, data)
        res = _commit(self.fx, txid, expected_revision=None)
        self.assertTrue(res["ok"], res)

        r2 = self.fx.send({"cmd": "ping"})
        self.assertEqual(r2["exists"], True)
        self.assertEqual(r2["revision"], hashlib.sha256(data).hexdigest())
        self.assertEqual(r2["storageProtocol"], 2)

    def test_ping_does_not_delete_part_files(self):
        # Pre-seed stale artifacts from a prior interrupted run.
        os.makedirs(self.fx.vault_dir, exist_ok=True)
        legacy_part = os.path.join(self.fx.vault_dir, "vault.bin.part")
        tx_part = os.path.join(self.fx.vault_dir, "vault.bin.tx-aa" + "0" * 30 + ".part")
        legacy_staged = os.path.join(self.fx.vault_dir, ".device_key.staged")
        tx_staged = os.path.join(self.fx.vault_dir, ".device_key.tx-bb" + "0" * 30 + ".staged")
        for p in (legacy_part, tx_part, legacy_staged, tx_staged):
            with open(p, "wb") as f:
                f.write(b"do not touch")

        r = self.fx.send({"cmd": "ping"})
        self.assertEqual(r["ok"], True)

        for p in (legacy_part, tx_part, legacy_staged, tx_staged):
            self.assertTrue(os.path.exists(p), f"ping must not delete {p}")
            with open(p, "rb") as f:
                self.assertEqual(f.read(), b"do not touch")

    def test_ping_rejects_wrong_sized_vault_with_error(self):
        os.makedirs(self.fx.vault_dir, exist_ok=True)
        vault_path = os.path.join(self.fx.vault_dir, "vault.bin")
        with open(vault_path, "wb") as f:
            f.write(b"\x00" * 1024)  # not 2 MiB
        r = self.fx.send({"cmd": "ping"})
        self.assertEqual(r["ok"], False, r)
        self.assertIn("error", r)
        # The wrong-sized vault stays on disk so an operator can recover.
        self.assertTrue(os.path.exists(vault_path))

    # ---- legacy rejection ---------------------------------------------------

    def test_write_requires_transaction_id(self):
        r = self.fx.send({
            "cmd": "write_chunk",
            "offset": 0,
            "data": base64.b64encode(b"x" * 16).decode("ascii"),
        })
        self.assertEqual(r["ok"], False)
        self.assertIn("legacy", r["error"].lower())

        r2 = self.fx.send({"cmd": "write_commit"})
        self.assertEqual(r2["ok"], False)
        self.assertIn("legacy", r2["error"].lower())

        # Nothing was written to disk.
        vault_path = os.path.join(self.fx.vault_dir, "vault.bin")
        self.assertFalse(os.path.exists(vault_path))

    # ---- concurrent transactions -------------------------------------------

    def test_two_concurrent_transactions_do_not_mix_bytes(self):
        dataA = _vault_bytes(2)
        dataB = _vault_bytes(3)
        self.assertNotEqual(dataA, dataB)
        txA = secrets.token_hex(16)
        txB = secrets.token_hex(16)

        # Interleave chunk writes from both transactions.
        a_offsets = list(range(0, CONTAINER_SIZE, CHUNK_SIZE))
        b_offsets = list(range(0, CONTAINER_SIZE, CHUNK_SIZE))
        while a_offsets or b_offsets:
            if a_offsets:
                off = a_offsets.pop(0)
                chunk = dataA[off:off + CHUNK_SIZE]
                r = self.fx.send({
                    "cmd": "write_chunk", "transactionId": txA, "offset": off,
                    "data": base64.b64encode(chunk).decode("ascii"),
                })
                self.assertTrue(r["ok"], r)
            if b_offsets:
                off = b_offsets.pop(0)
                chunk = dataB[off:off + CHUNK_SIZE]
                r = self.fx.send({
                    "cmd": "write_chunk", "transactionId": txB, "offset": off,
                    "data": base64.b64encode(chunk).decode("ascii"),
                })
                self.assertTrue(r["ok"], r)

        # The two temp files hold their own bytes, un-interleaved.
        part_a = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{txA}.part")
        part_b = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{txB}.part")
        with open(part_a, "rb") as f:
            self.assertEqual(f.read(), dataA)
        with open(part_b, "rb") as f:
            self.assertEqual(f.read(), dataB)

        # Commit A succeeds (vault empty → expectedRevision null).
        okA = _commit(self.fx, txA, expected_revision=None)
        self.assertTrue(okA["ok"], okA)
        revA = okA["revision"]
        self.assertEqual(revA, hashlib.sha256(dataA).hexdigest())

        # Commit B with stale expectedRevision (None) MUST fail cleanly and
        # report the current (just-committed) revision.
        staleB = _commit(self.fx, txB, expected_revision=None)
        self.assertEqual(staleB["ok"], False, staleB)
        self.assertEqual(staleB["revision"], revA)
        self.assertIn("stale", staleB["error"].lower())

        # Vault still has A's bytes.
        self.assertEqual(_read_vault(self.fx), dataA)

        # B's temp is gone (clean failure reclaim).
        self.assertFalse(os.path.exists(part_b))

        # Retry B with correct expectedRevision after re-staging bytes.
        txB2 = secrets.token_hex(16)
        _write_chunks(self.fx, txB2, dataB)
        okB = _commit(self.fx, txB2, expected_revision=revA)
        self.assertTrue(okB["ok"], okB)
        self.assertEqual(okB["revision"], hashlib.sha256(dataB).hexdigest())
        self.assertEqual(_read_vault(self.fx), dataB)

    def test_stale_commit_fails_with_current_revision_returned(self):
        dataA = _vault_bytes(4)
        txA = secrets.token_hex(16)
        _write_chunks(self.fx, txA, dataA)
        okA = _commit(self.fx, txA, expected_revision=None)
        self.assertTrue(okA["ok"], okA)
        revA = okA["revision"]

        # New transaction that *claims* the vault is still empty must be denied.
        dataB = _vault_bytes(5)
        txB = secrets.token_hex(16)
        _write_chunks(self.fx, txB, dataB)
        staleB = _commit(self.fx, txB, expected_revision=None)
        self.assertFalse(staleB["ok"])
        self.assertEqual(staleB["revision"], revA)

    def test_write_abort_removes_only_its_temp(self):
        dataA = _vault_bytes(6)
        dataB = _vault_bytes(7)
        txA = secrets.token_hex(16)
        txB = secrets.token_hex(16)
        _write_chunks(self.fx, txA, dataA)
        _write_chunks(self.fx, txB, dataB)

        part_a = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{txA}.part")
        part_b = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{txB}.part")
        rec_a = os.path.join(self.fx.vault_dir, ".txn", f"{txA}.json")
        rec_b = os.path.join(self.fx.vault_dir, ".txn", f"{txB}.json")
        self.assertTrue(os.path.exists(part_a))
        self.assertTrue(os.path.exists(part_b))
        self.assertTrue(os.path.exists(rec_a))
        self.assertTrue(os.path.exists(rec_b))

        r = self.fx.send({"cmd": "write_abort", "transactionId": txA})
        self.assertTrue(r["ok"], r)

        self.assertFalse(os.path.exists(part_a), "aborted txn's part file must be gone")
        self.assertFalse(os.path.exists(rec_a), "aborted txn's record must be gone")
        self.assertTrue(os.path.exists(part_b), "untouched txn's part file must remain")
        self.assertTrue(os.path.exists(rec_b), "untouched txn's record must remain")

        # B can still commit afterwards.
        okB = _commit(self.fx, txB, expected_revision=None)
        self.assertTrue(okB["ok"], okB)
        self.assertEqual(_read_vault(self.fx), dataB)

    def test_janitor_reaps_dead_transactions_only(self):
        # Alive transaction belonging to the running host.
        alive_data = _vault_bytes(8)
        alive_txid = secrets.token_hex(16)
        _write_chunks(self.fx, alive_txid, alive_data)
        alive_part = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{alive_txid}.part")
        alive_rec = os.path.join(self.fx.vault_dir, ".txn", f"{alive_txid}.json")
        self.assertTrue(os.path.exists(alive_part))
        self.assertTrue(os.path.exists(alive_rec))

        # Forge a dead-owner transaction record: launch a child, let it exit,
        # reuse its PID (still-not-recycled by the OS on this short timescale).
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait(timeout=5)
        dead_pid = dead.pid
        dead_txid = secrets.token_hex(16)
        dead_part = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{dead_txid}.part")
        dead_rec = os.path.join(self.fx.vault_dir, ".txn", f"{dead_txid}.json")
        os.makedirs(os.path.dirname(dead_rec), exist_ok=True)
        with open(dead_part, "wb") as f:
            f.write(b"stale bytes")
        old_ts = int(time.time()) - 7200  # two hours ago
        with open(dead_rec, "w", encoding="utf-8") as f:
            json.dump({
                "pid": dead_pid,
                "started_at": old_ts,
                "last_chunk_at": old_ts,
            }, f)
        os.utime(dead_rec, (old_ts, old_ts))
        os.utime(dead_part, (old_ts, old_ts))

        # Also a dead-but-RECENT record: must NOT be reaped (age guard).
        recent_dead_txid = secrets.token_hex(16)
        recent_dead_part = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{recent_dead_txid}.part")
        recent_dead_rec = os.path.join(self.fx.vault_dir, ".txn", f"{recent_dead_txid}.json")
        with open(recent_dead_part, "wb") as f:
            f.write(b"recent stale")
        with open(recent_dead_rec, "w", encoding="utf-8") as f:
            json.dump({
                "pid": dead_pid,
                "started_at": int(time.time()),
                "last_chunk_at": int(time.time()),
            }, f)

        self.fx.send({"cmd": "ping"})
        self.assertTrue(os.path.exists(dead_part))
        self.assertTrue(os.path.exists(dead_rec))
        _write_chunks(self.fx, secrets.token_hex(16), b"new upload")

        self.assertFalse(os.path.exists(dead_part), "stale dead-owner artifacts must be reaped")
        self.assertFalse(os.path.exists(dead_rec))
        self.assertTrue(os.path.exists(alive_part), "live transaction must survive janitor")
        self.assertTrue(os.path.exists(alive_rec))
        self.assertTrue(os.path.exists(recent_dead_part), "recent dead txn must not be reaped yet")
        self.assertTrue(os.path.exists(recent_dead_rec))

    def test_crash_mid_write_leaves_vault_untouched_until_commit(self):
        # Establish baseline vault.
        baseline = _vault_bytes(9)
        base_tx = secrets.token_hex(16)
        _write_chunks(self.fx, base_tx, baseline)
        ok = _commit(self.fx, base_tx, expected_revision=None)
        self.assertTrue(ok["ok"], ok)
        vault_path = os.path.join(self.fx.vault_dir, "vault.bin")
        with open(vault_path, "rb") as f:
            self.assertEqual(f.read(), baseline)

        # Stage a brand-new value but NEVER commit.
        other = _vault_bytes(10)
        tx = secrets.token_hex(16)
        _write_chunks(self.fx, tx, other)

        # Baseline vault bytes must be unchanged on disk.
        with open(vault_path, "rb") as f:
            self.assertEqual(f.read(), baseline)
        # Reading through the host also returns baseline.
        self.assertEqual(_read_vault(self.fx), baseline)
        # Temp file exists with the staged payload.
        part = os.path.join(self.fx.vault_dir, f"vault.bin.tx-{tx}.part")
        with open(part, "rb") as f:
            self.assertEqual(f.read(), other)

    # ---- device key error path ---------------------------------------------

    def test_contiguous_offsets_only(self):
        tx = "a" * 32
        _write_chunks(self.fx, tx, b"abc")
        for offset in (0, 2, 4, CONTAINER_SIZE - 1, 3.5):
            self.assertFalse(self.fx.send({"cmd": "write_chunk", "transactionId": tx,
                                           "offset": offset, "data": "ZA=="})["ok"])
        self.assertFalse(_commit(self.fx, tx, None)["ok"])
        self.assertFalse(self.fx.send({"cmd": "ping"})["exists"])

    def test_no_legacy_cas_bypass(self):
        tx = "b" * 32
        _write_chunks(self.fx, tx, _vault_bytes(12))
        self.assertFalse(self.fx.send({"cmd": "write_commit", "transactionId": tx})["ok"])
        self.assertFalse(self.fx.send({"cmd": "ping"})["exists"])

    def test_wrong_staged_key_cannot_replace_old_pair(self):
        root = Path(self.fx.vault_dir)
        root.mkdir()
        (root / ".txn").mkdir()
        tx = "c" * 32
        original = _vault_bytes(13)
        old_key = b'{"seKeyB64":"AAAA","peerPubB64":"BBBB"}'
        (root / "vault.bin").write_bytes(original)
        (root / ".device_key").write_bytes(old_key)
        (root / ".txn" / (tx + ".json")).write_text(json.dumps({
            "pid": self.fx.proc.pid, "started_at": time.time(),
            "key_digest": hashlib.sha256(old_key).hexdigest(),
        }))
        (root / f".device_key.tx-{tx}.staged").write_bytes(old_key.replace(b"AAAA", b"CCCC"))
        _write_chunks(self.fx, tx, _vault_bytes(14))
        result = _commit(self.fx, tx, hashlib.sha256(original).hexdigest(),
                         deviceKeyAction="commit", shredFirst=True)
        self.assertFalse(result["ok"])
        self.assertEqual((root / "vault.bin").read_bytes(), original)
        self.assertEqual((root / ".device_key").read_bytes(), old_key)

    def test_interrupted_panic_before_rename_keeps_original_pair(self):
        root = Path(self.fx.vault_dir)
        root.mkdir()
        original = _vault_bytes(16)
        key = b'{"seKeyB64":"AAAA","peerPubB64":"BBBB"}'
        (root / "vault.bin").write_bytes(original)
        (root / ".device_key").write_bytes(key)
        os.link(root / "vault.bin", root / ".retired")
        (root / ".pending").write_text(json.dumps({
            "txid": "e" * 32, "before": hashlib.sha256(original).hexdigest(),
            "after": "0" * 64, "action": "clear", "panic": True,
        }))
        self.assertTrue(self.fx.send({"cmd": "se_status"})["enabled"])
        self.assertEqual((root / ".device_key").read_bytes(), key)
        self.assertEqual(_read_vault(self.fx), original)
        self.assertFalse((root / ".retired").exists())

    def test_interrupted_key_promotion_recovered_before_abort(self):
        root = Path(self.fx.vault_dir)
        root.mkdir()
        tx = "d" * 32
        new = _vault_bytes(15)
        key = b'{"seKeyB64":"AAAA","peerPubB64":"BBBB"}'
        (root / "vault.bin").write_bytes(new)
        (root / f".device_key.tx-{tx}.staged").write_bytes(key)
        journal = root / ".pending"
        journal.write_text(json.dumps({
            "txid": tx, "before": None, "after": hashlib.sha256(new).hexdigest(),
            "action": "commit", "key_digest": hashlib.sha256(key).hexdigest(),
        }))
        self.assertTrue(self.fx.send({"cmd": "ping"})["ok"])
        self.assertTrue(journal.exists())
        self.assertTrue(self.fx.send({"cmd": "write_abort", "transactionId": tx})["ok"])
        self.assertEqual((root / ".device_key").read_bytes(), key)
        self.assertFalse(journal.exists())
        self.assertEqual(_read_vault(self.fx), new)

    def test_se_status_malformed_device_key_returns_error(self):
        os.makedirs(self.fx.vault_dir, exist_ok=True)
        dk_path = os.path.join(self.fx.vault_dir, ".device_key")
        # Not valid JSON and missing required fields.
        with open(dk_path, "wb") as f:
            f.write(b"<<< corrupt blob >>>")
        r = self.fx.send({"cmd": "se_status"})
        self.assertEqual(r["ok"], False, r)
        self.assertIn("malformed", r["error"].lower())

    # ---- shred_delete CAS ---------------------------------------------------

    def test_shred_delete_honors_expected_revision(self):
        data = _vault_bytes(11)
        txid = secrets.token_hex(16)
        _write_chunks(self.fx, txid, data)
        ok = _commit(self.fx, txid, expected_revision=None)
        self.assertTrue(ok["ok"], ok)
        rev = ok["revision"]
        vault_path = os.path.join(self.fx.vault_dir, "vault.bin")

        # Wrong expected revision → refusal + vault intact.
        bad = self.fx.send({"cmd": "shred_delete", "expectedRevision": "deadbeef" * 8})
        self.assertEqual(bad["ok"], False, bad)
        self.assertEqual(bad["revision"], rev)
        self.assertTrue(os.path.exists(vault_path))
        with open(vault_path, "rb") as f:
            self.assertEqual(f.read(), data)

        # Correct expected revision → vault is gone.
        okd = self.fx.send({"cmd": "shred_delete", "expectedRevision": rev})
        self.assertEqual(okd["ok"], True, okd)
        self.assertFalse(os.path.exists(vault_path))


if __name__ == "__main__":
    unittest.main()
