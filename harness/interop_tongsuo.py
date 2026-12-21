#!/usr/bin/env python3
"""
Bidirectional Live-TCP TLCP 1.1 (GM/T 0024-2023 / GB/T 38636-2020)
Interoperability Harness: Tongsuo (enable-ntls) <-> MoonTLCP (pure MoonBit).

Matrix verified when Tongsuo (`enable-ntls`) is available:
  1. Tongsuo `s_server -enable_ntls` <-> MoonTLCP client (`ECC-SM2-SM4-GCM-SM3`, 0xE053)
  2. Tongsuo `s_server -enable_ntls` <-> MoonTLCP client (`ECC-SM2-SM4-CBC-SM3`, 0xE013)
  3. MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` (`ECC-SM2-SM4-GCM-SM3`, 0xE053)
  4. MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` (`ECC-SM2-SM4-CBC-SM3`, 0xE013)

All temporary certificates, keys, and logs are created inside a `tempfile.TemporaryDirectory`
and deleted automatically, leaving the git worktree completely clean.

When Tongsuo is NOT installed locally (e.g. developer Windows/macOS workstation), the
harness still builds `harness/tongsuo_bridge` and executes the real-TCP loopback
self-test (`MoonTLCP client <-> MoonTLCP server` for both GCM and CBC), then exits 0
with an informative skip message unless `--require-tongsuo` is passed (used in Linux CI).
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PEER_SCRIPT = ROOT / "harness" / "tongsuo_peer.mjs"

SUITES = [
    ("ECC-SM2-SM4-GCM-SM3", "ECC_SM4_GCM_SM3"),
    ("ECC-SM2-SM4-CBC-SM3", "ECC_SM4_CBC_SM3"),
]


def find_moon() -> str:
    candidates = [
        shutil.which("moon"),
        str(Path.home() / ".moon" / "bin" / ("moon.exe" if os.name == "nt" else "moon")),
    ]
    for c in candidates:
        if c and Path(c).exists():
            return str(c)
    raise RuntimeError("moon binary not found in PATH or ~/.moon/bin")


def find_node() -> str:
    n = shutil.which("node")
    if not n:
        raise RuntimeError("node binary not found in PATH")
    return n


def supports_ntls(bin_path: str) -> bool:
    """Return True iff the binary is Tongsuo built with `enable-ntls`."""
    try:
        res = subprocess.run(
            [bin_path, "s_client", "-help"],
            capture_output=True,
            timeout=10,
        )
    except OSError:
        return False
    combined = (res.stdout + res.stderr).decode("utf-8", errors="ignore")
    return "-enable_ntls" in combined and "-ntls" in combined


def find_tongsuo() -> str | None:
    env_bin = os.environ.get("TONGSUO_BIN")
    if env_bin:
        if Path(env_bin).exists() and supports_ntls(env_bin):
            return env_bin
        raise RuntimeError(
            f"TONGSUO_BIN={env_bin} does not exist or was not compiled with enable-ntls"
        )

    candidates: list[str] = []
    for name in ("tongsuo", "openssl"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    candidates.extend(
        [
            "/opt/tongsuo/bin/openssl",
            "/opt/tongsuo/bin/tongsuo",
            "/usr/local/tongsuo/bin/openssl",
            "/usr/local/bin/tongsuo",
        ]
    )
    seen: set[str] = set()
    for c in candidates:
        norm = os.path.normcase(os.path.abspath(c))
        if norm in seen or not Path(c).exists():
            continue
        seen.add(norm)
        if supports_ntls(c):
            return c
    return None


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 60,
    inp: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    res = subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout.decode(errors='replace')}\n"
            f"STDERR:\n{res.stderr.decode(errors='replace')}"
        )
    return res


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def extract_sm2_priv32_hex(tongsuo: str, key_pem: Path) -> str:
    """Extract raw 32-byte big-endian SM2 private scalar from PEM via `tongsuo pkey -text`."""
    out = run_cmd([tongsuo, "pkey", "-in", str(key_pem), "-text", "-noout"]).stdout.decode(
        "utf-8"
    )
    parts: list[str] = []
    in_priv = False
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("priv:"):
            in_priv = True
            continue
        if in_priv:
            if s.startswith("pub:") or s.startswith("ASN1 OID:") or s.startswith("NIST CURVE:"):
                break
            parts.append(s.replace(":", ""))
    raw = bytes.fromhex("".join(parts))
    if len(raw) == 33 and raw[0] == 0:
        raw = raw[1:]
    priv32 = raw.rjust(32, b"\x00")
    assert len(priv32) == 32, f"unexpected SM2 private scalar length: {len(priv32)}"
    return priv32.hex()


def generate_tlcp_pki(tongsuo: str, td: Path) -> dict[str, Path | str]:
    """Generate a fresh SM2 Root CA + dual Server Sign & Enc certs with Tongsuo."""
    cnf = td / "openssl.cnf"
    cnf.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
    ca_key = td / "ca.key"
    ca_pem = td / "ca.pem"
    ca_der = td / "ca.der"
    sign_key = td / "server_sign.key"
    sign_csr = td / "server_sign.csr"
    sign_pem = td / "server_sign.pem"
    sign_der = td / "server_sign.der"
    sign_ext = td / "server_sign.ext"
    enc_key = td / "server_enc.key"
    enc_csr = td / "server_enc.csr"
    enc_pem = td / "server_enc.pem"
    enc_der = td / "server_enc.der"
    enc_ext = td / "server_enc.ext"

    # 1. SM2 Root CA
    run_cmd([tongsuo, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:SM2", "-out", str(ca_key)])
    run_cmd(
        [
            tongsuo,
            "req",
            "-config",
            str(cnf),
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-sm3",
            "-sigopt",
            "distid:1234567812345678",
            "-days",
            "365",
            "-subj",
            "/CN=Tongsuo-MoonTLCP-SM2-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            str(ca_pem),
        ]
    )
    run_cmd([tongsuo, "x509", "-in", str(ca_pem), "-outform", "DER", "-out", str(ca_der)])

    # 2. Server Sign Cert (digitalSignature, nonRepudiation)
    run_cmd([tongsuo, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:SM2", "-out", str(sign_key)])
    run_cmd(
        [
            tongsuo,
            "req",
            "-config",
            str(cnf),
            "-new",
            "-key",
            str(sign_key),
            "-sm3",
            "-sigopt",
            "distid:1234567812345678",
            "-subj",
            "/CN=localhost",
            "-out",
            str(sign_csr),
        ]
    )
    sign_ext.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\n",
        encoding="ascii",
    )
    run_cmd(
        [
            tongsuo,
            "x509",
            "-req",
            "-in",
            str(sign_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-sm3",
            "-sigopt",
            "distid:1234567812345678",
            "-days",
            "365",
            "-extfile",
            str(sign_ext),
            "-out",
            str(sign_pem),
        ]
    )
    run_cmd([tongsuo, "x509", "-in", str(sign_pem), "-outform", "DER", "-out", str(sign_der)])

    # 3. Server Enc Cert (keyEncipherment, dataEncipherment, keyAgreement)
    run_cmd([tongsuo, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:SM2", "-out", str(enc_key)])
    run_cmd(
        [
            tongsuo,
            "req",
            "-config",
            str(cnf),
            "-new",
            "-key",
            str(enc_key),
            "-sm3",
            "-sigopt",
            "distid:1234567812345678",
            "-subj",
            "/CN=localhost",
            "-out",
            str(enc_csr),
        ]
    )
    enc_ext.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\n",
        encoding="ascii",
    )
    run_cmd(
        [
            tongsuo,
            "x509",
            "-req",
            "-in",
            str(enc_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-sm3",
            "-sigopt",
            "distid:1234567812345678",
            "-days",
            "365",
            "-extfile",
            str(enc_ext),
            "-out",
            str(enc_pem),
        ]
    )
    run_cmd([tongsuo, "x509", "-in", str(enc_pem), "-outform", "DER", "-out", str(enc_der)])

    return {
        "ca_pem": ca_pem,
        "ca_der": ca_der,
        "sign_pem": sign_pem,
        "sign_der": sign_der,
        "sign_key": sign_key,
        "sign_priv_hex": extract_sm2_priv32_hex(tongsuo, sign_key),
        "enc_pem": enc_pem,
        "enc_der": enc_der,
        "enc_key": enc_key,
        "enc_priv_hex": extract_sm2_priv32_hex(tongsuo, enc_key),
    }


def test_tongsuo_server_vs_moontlcp_client(
    tongsuo: str, node: str, pki: dict[str, Path | str], tongsuo_suite: str
) -> None:
    """Direction A: Tongsuo `s_server -enable_ntls` <-> MoonTLCP client over real TCP."""
    port = pick_free_port()
    c2s_token = f"MOONTCLP-CLIENT-TO-TONGSUO-SERVER-{tongsuo_suite}\n"
    s2c_token = f"TONGSUO-SERVER-TO-MOONTCLP-CLIENT-{tongsuo_suite}\n"

    # Use -naccept 1 and read stdout until "ACCEPT" (never probe with dummy TCP!)
    srv_cmd = [
        tongsuo,
        "s_server",
        "-accept",
        f"127.0.0.1:{port}",
        "-enable_ntls",
        "-sign_cert",
        str(pki["sign_pem"]),
        "-sign_key",
        str(pki["sign_key"]),
        "-enc_cert",
        str(pki["enc_pem"]),
        "-enc_key",
        str(pki["enc_key"]),
        "-cipher",
        tongsuo_suite,
        "-naccept",
        "1",
    ]
    srv = subprocess.Popen(
        srv_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert srv.stdout is not None and srv.stdin is not None
        ready = False
        banner_lines: list[str] = []
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if srv.poll() is not None:
                err_out = srv.stderr.read().decode(errors="replace") if srv.stderr else ""
                raise RuntimeError(
                    f"tongsuo s_server exited prematurely ({srv.returncode}):\n"
                    f"STDOUT: {''.join(banner_lines)}\nSTDERR: {err_out}"
                )
            line = srv.stdout.readline().decode("utf-8", errors="replace")
            if line:
                banner_lines.append(line)
                if "ACCEPT" in line:
                    ready = True
                    break
        if not ready:
            raise RuntimeError(f"tongsuo s_server did not print ACCEPT: {''.join(banner_lines)}")

        # Pre-queue the server's application message on s_server stdin; s_server sends
        # it as soon as the TLCP handshake completes.
        srv.stdin.write(s2c_token.encode("utf-8"))
        srv.stdin.flush()

        cli = run_cmd(
            [
                node,
                str(PEER_SCRIPT),
                "--mode",
                "client",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--suite",
                tongsuo_suite,
                "--ca-der",
                str(pki["ca_der"]),
                "--send",
                c2s_token,
                "--expect",
                s2c_token.strip(),
            ],
            cwd=ROOT,
            timeout=20,
        )

        srv.stdin.close()
        srv_out, srv_err = srv.communicate(timeout=10)
        srv_text = srv_out.decode("utf-8", errors="replace")
        srv_err_text = srv_err.decode("utf-8", errors="replace")
        if c2s_token.strip() not in srv_text:
            raise RuntimeError(
                f"Tongsuo s_server did not receive client plaintext!\n"
                f"Expected: {c2s_token.strip()!r}\n"
                f"s_server stdout:\n{srv_text}\n"
                f"s_server stderr:\n{srv_err_text}\n"
                f"client stdout:\n{cli.stdout.decode(errors='replace')}"
            )
        print(
            f"  [PASS] Tongsuo s_server <-> MoonTLCP client ({tongsuo_suite}): "
            f"bidirectional TLCP 1.1 handshake + encrypted app data verified"
        )
    finally:
        if srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()


def test_moontlcp_server_vs_tongsuo_client(
    tongsuo: str, node: str, pki: dict[str, Path | str], tongsuo_suite: str
) -> None:
    """Direction B: MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` over real TCP."""
    c2s_token = f"TONGSUO-CLIENT-TO-MOONTCLP-SERVER-{tongsuo_suite}\n"
    s2c_token = f"MOONTCLP-SERVER-TO-TONGSUO-CLIENT-{tongsuo_suite}\n"

    srv = subprocess.Popen(
        [
            node,
            str(PEER_SCRIPT),
            "--mode",
            "server",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--suite",
            tongsuo_suite,
            "--sign-der",
            str(pki["sign_der"]),
            "--sign-priv-hex",
            str(pki["sign_priv_hex"]),
            "--enc-der",
            str(pki["enc_der"]),
            "--enc-priv-hex",
            str(pki["enc_priv_hex"]),
            "--expect",
            c2s_token.strip(),
            "--reply",
            s2c_token,
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert srv.stdout is not None
        first_line = srv.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line.startswith("LISTENING "):
            err_out = srv.stderr.read().decode(errors="replace") if srv.stderr else ""
            raise RuntimeError(
                f"MoonTLCP server failed to start: stdout={first_line!r}, stderr={err_out}"
            )
        port = int(first_line.split()[1])

        cli_cmd = [
            tongsuo,
            "s_client",
            "-connect",
            f"127.0.0.1:{port}",
            "-enable_ntls",
            "-ntls",
            "-CAfile",
            str(pki["ca_pem"]),
            "-verify_return_error",
            "-cipher",
            tongsuo_suite,
            "-ign_eof",
        ]
        cli = subprocess.run(
            cli_cmd,
            input=c2s_token.encode("utf-8"),
            capture_output=True,
            timeout=20,
        )
        srv_out, srv_err = srv.communicate(timeout=15)
        if srv.returncode != 0:
            raise RuntimeError(
                f"MoonTLCP server failed ({srv.returncode}):\n"
                f"STDOUT:\n{srv_out.decode(errors='replace')}\n"
                f"STDERR:\n{srv_err.decode(errors='replace')}\n"
                f"s_client rc={cli.returncode}\n"
                f"s_client STDOUT:\n{cli.stdout.decode(errors='replace')}\n"
                f"s_client STDERR:\n{cli.stderr.decode(errors='replace')}"
            )
        cli_text = cli.stdout.decode("utf-8", errors="replace")
        cli_err_text = cli.stderr.decode("utf-8", errors="replace")
        if cli.returncode != 0 or s2c_token.strip() not in cli_text:
            raise RuntimeError(
                f"Tongsuo s_client failed or missed server reply (rc={cli.returncode})!\n"
                f"Expected: {s2c_token.strip()!r}\n"
                f"s_client stdout:\n{cli_text}\n"
                f"s_client stderr:\n{cli_err_text}\n"
                f"server stdout:\n{srv_out.decode(errors='replace')}"
            )
        if "Verify return code: 0 (ok)" not in cli_text:
            raise RuntimeError(
                f"Tongsuo s_client did not report Verify return code: 0 (ok)!\n{cli_text}"
            )
        print(
            f"  [PASS] MoonTLCP server <-> Tongsuo s_client ({tongsuo_suite}): "
            f"CA-verified bidirectional TLCP 1.1 handshake + encrypted app data verified"
        )
    finally:
        if srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="MoonTLCP <-> Tongsuo TLCP 1.1 live TCP interop")
    parser.add_argument(
        "--require-tongsuo",
        action="store_true",
        help="Fail instead of skipping if Tongsuo (enable-ntls) is not installed (used in CI).",
    )
    args = parser.parse_args()

    moon = find_moon()
    node = find_node()

    print("[1/3] Building MoonTLCP Tongsuo bridge (`harness/tongsuo_bridge`, JS ESM release)...")
    run_cmd([moon, "build", "harness/tongsuo_bridge", "--target", "js", "--release"], cwd=ROOT, timeout=120)

    print("[2/3] Running real-TCP loopback bridge self-test (MoonTLCP <-> MoonTLCP, GCM + CBC)...")
    st = run_cmd([node, str(PEER_SCRIPT), "--mode", "self-test"], cwd=ROOT, timeout=30)
    print(f"  [PASS] Loopback self-test: {st.stdout.decode('utf-8', errors='replace').strip()}")

    tongsuo = find_tongsuo()
    if tongsuo is None:
        msg = (
            "[SKIP] Tongsuo (enable-ntls) binary not found locally. "
            "Set TONGSUO_BIN=/path/to/tongsuo-openssl or run Linux CI job `tongsuo-tlcp-interop` "
            "for live Tongsuo s_server/s_client TLCP 1.1 interop."
        )
        if args.require_tongsuo:
            print(f"[FAIL] {msg}", file=sys.stderr)
            return 1
        print(msg)
        return 0

    ver = run_cmd([tongsuo, "version"]).stdout.decode("utf-8", errors="replace").strip()
    print(f"[3/3] Running live bidirectional TCP TLCP 1.1 interop against {ver} ({tongsuo})...")

    with tempfile.TemporaryDirectory(prefix="moontlcp_tongsuo_") as tmp:
        pki = generate_tlcp_pki(tongsuo, Path(tmp))
        for tongsuo_suite, _ in SUITES:
            test_tongsuo_server_vs_moontlcp_client(tongsuo, node, pki, tongsuo_suite)
            test_moontlcp_server_vs_tongsuo_client(tongsuo, node, pki, tongsuo_suite)

    print("\nALL 4/4 LIVE TONGSUO (enable-ntls) <-> MOONTCLP TLCP 1.1 HANDSHAKES PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
