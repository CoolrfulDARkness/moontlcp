#!/usr/bin/env python3
"""Negative compile check: external consumers must not read sensitive fields.

Creates a temporary external MoonBit workspace that includes this repository as
a member module, then verifies that direct field access to sensitive state
(session keys, round keys, private keys, PRNG seeds, etc.) is rejected by the
compiler. Also verifies that the supported accessors and config builders compile.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NEGATIVE_SNIPPETS = {
    "ClientConn.master_secret": """
test "neg" {
  let c = @state.ClientConn::new(@state.ClientConfig::new([], b"seed"))
  let _ = c.master_secret
}
""",
    "ClientConn.key_block": """
test "neg" {
  let c = @state.ClientConn::new(@state.ClientConfig::new([], b"seed"))
  let _ = c.key_block
}
""",
    "ServerConn.server_eph_priv": """
test "neg" {
  let pki = @x509.generate_test_pki(b"seed")
  let s = @state.ServerConn::new(
    @state.ServerConfig::new(
      pki.server_sign_cert(),
      pki.server_sign_priv(),
      pki.server_enc_cert(),
      pki.server_enc_priv(),
      b"seed",
    ),
  )
  let _ = s.server_eph_priv
}
""",
    "Sm4Key.rk": """
test "neg" {
  let k = @sm4.Sm4Key::new(b"0123456789abcdef")
  let _ = k.rk
}
""",
    "Sm3.state": """
test "neg" {
  let h = @sm3.Sm3::new()
  let _ = h.state
}
""",
    "TestPki.server_sign_priv": """
test "neg" {
  let pki = @x509.generate_test_pki(b"seed")
  let _ = pki.server_sign_priv
}
""",
    "SessionStore.entries": """
test "neg" {
  let store = @state.SessionStore::new()
  let _ = store.entries
}
""",
    "ResumedSession.master_secret": """
test "neg" {
  let rs = @state.ResumedSession::new(
    b"sid",
    @handshake.EccSm4GcmSm3,
    Bytes::make(48, b'\\x01'),
    None,
  )
  let _ = rs.master_secret
}
""",
    "ClientConfig.seed": """
test "neg" {
  let cfg = @state.ClientConfig::new([], b"seed")
  let _ = cfg.seed
}
""",
    "ServerConfig.sign_priv": """
test "neg" {
  let pki = @x509.generate_test_pki(b"seed")
  let cfg = @state.ServerConfig::new(
    pki.server_sign_cert(),
    pki.server_sign_priv(),
    pki.server_enc_cert(),
    pki.server_enc_priv(),
    b"seed",
  )
  let _ = cfg.sign_priv
}
""",
    "RecordLayer.seq": """
test "neg" {
  let rl = @record.RecordLayer::new()
  let _ = rl.seq
}
""",
    "Transcript.raw": """
test "neg" {
  let tr = @handshake.Transcript::new()
  let _ = tr.raw
}
""",
    "KeyBlock.client_write_key": """
test "neg" {
  let kb = @handshake.derive_key_block(
    Bytes::make(48, b'\\x01'),
    Bytes::make(32, b'\\x02'),
    Bytes::make(32, b'\\x03'),
    @handshake.EccSm4GcmSm3,
  )
  let _ = kb.client_write_key
}
""",
}

POSITIVE_SNIPPET = """
test "pos" {
  let pki = @x509.generate_test_pki(b"seed")
  let cfg = @state.ClientConfig::new([pki.ca_cert()], b"seed")
    .with_cipher_suites([@handshake.EccSm4GcmSm3])
    .with_client_certs(None)
    .with_resume_session(None)
  let c = @state.ClientConn::new(cfg)
  assert_true(!c.is_established())
  let k = @sm4.Sm4Key::new(b"0123456789abcdef")
  let _ = k.encrypt_block(b"0123456789abcdef")
  let kb = @handshake.derive_key_block(
    Bytes::make(48, b'\\x01'),
    Bytes::make(32, b'\\x02'),
    Bytes::make(32, b'\\x03'),
    @handshake.EccSm4GcmSm3,
  )
  assert_eq(kb.client_write_key().length(), 16)
  let rs = @state.ResumedSession::new(
    b"sid",
    @handshake.EccSm4GcmSm3,
    Bytes::make(48, b'\\x01'),
    None,
  )
  assert_eq(rs.master_secret().length(), 48)
  let _ = @sm3.sm3(b"abc")
  let _ = @record.RecordLayer::new()
}
"""


def run_check(workdir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    moon_home = Path.home() / ".capy" / "work" / "moon-rc3"
    if moon_home.exists():
        env["MOON_HOME"] = str(moon_home)
        env["PATH"] = str(moon_home / "bin") + os.pathsep + env.get("PATH", "")
    return subprocess.run(
        ["moon", "check", "-d"],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="moontlcp-private-fields-") as td:
        work = Path(td)
        root_posix = str(ROOT).replace("\\", "/")
        (work / "moon.work").write_text(
            f'members = ["{root_posix}", "."]\n', encoding="utf-8"
        )
        (work / "moon.mod").write_text(
            'name = "check/private-fields"\nversion = "0.1.0"\n\n'
            'import {\n  "CoolrfulDARkness/moontlcp@0.5.0",\n}\n',
            encoding="utf-8",
        )
        (work / "moon.pkg").write_text(
            'import {\n'
            '  "CoolrfulDARkness/moontlcp/crypto/sm3",\n'
            '  "CoolrfulDARkness/moontlcp/crypto/sm4",\n'
            '  "CoolrfulDARkness/moontlcp/handshake",\n'
            '  "CoolrfulDARkness/moontlcp/record",\n'
            '  "CoolrfulDARkness/moontlcp/state",\n'
            '  "CoolrfulDARkness/moontlcp/x509",\n'
            '} for "test"\n',
            encoding="utf-8",
        )
        (work / "check_test.mbt").write_text("", encoding="utf-8")

        failures = []
        for name, snippet in NEGATIVE_SNIPPETS.items():
            (work / "check_test.mbt").write_text(snippet, encoding="utf-8")
            res = run_check(work)
            if res.returncode == 0:
                failures.append(f"{name}: field access unexpectedly compiled")
            else:
                combined = res.stdout + res.stderr
                if (
                    "abstract type" not in combined
                    and "no field" not in combined
                    and "not a struct" not in combined
                ):
                    failures.append(
                        f"{name}: failed for an unexpected reason:\n{combined[:800]}"
                    )

        (work / "check_test.mbt").write_text(POSITIVE_SNIPPET, encoding="utf-8")
        res = run_check(work)
        if res.returncode != 0:
            failures.append(
                "positive accessor/builder snippet failed to compile:\n"
                + (res.stdout + res.stderr)[:1200]
            )

        if failures:
            print("FAILED private-field negative compile checks:", file=sys.stderr)
            for f in failures:
                print(" -", f, file=sys.stderr)
            return 1
        print(
            f"OK: {len(NEGATIVE_SNIPPETS)} sensitive field accesses rejected; "
            "accessor/builder positive snippet compiled."
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
