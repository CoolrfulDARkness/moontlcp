#!/usr/bin/env python3
"""
Bidirectional Live-TCP TLCP 1.1 (GM/T 0024-2023 / GB/T 38636-2020)
Interoperability Harness: Tongsuo (enable-ntls) <-> MoonTLCP (pure MoonBit).

Matrix verified when Tongsuo (`enable-ntls`) is available:
  1. Tongsuo `s_server -enable_ntls` <-> MoonTLCP client (`ECC-SM2-SM4-GCM-SM3`, 0xE053)
  2. Tongsuo `s_server -enable_ntls` <-> MoonTLCP client (`ECC-SM2-SM4-CBC-SM3`, 0xE013)
  3. MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` (`ECC-SM2-SM4-GCM-SM3`, 0xE053)
  4. MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` (`ECC-SM2-SM4-CBC-SM3`, 0xE013)
  5. Tongsuo `s_server -enable_ntls -Verify 1` <-> MoonTLCP mTLS client (`ECDHE-SM2-SM4-GCM-SM3`, 0xE051)
  6. Tongsuo `s_server -enable_ntls -Verify 1` <-> MoonTLCP mTLS client (`ECDHE-SM2-SM4-CBC-SM3`, 0xE011)
  7. MoonTLCP mTLS server <-> Tongsuo `s_client` with dual client certs (`ECDHE-SM2-SM4-GCM-SM3`, 0xE051)
  8. MoonTLCP mTLS server <-> Tongsuo `s_client` with dual client certs (`ECDHE-SM2-SM4-CBC-SM3`, 0xE011)
  9. Long-connection stress: 8 application records over one ECDHE mTLS session (both directions)
 10. Multi-connection stress: 4 concurrent ECDHE mTLS sessions x 8 records (both directions)

All temporary certificates, keys, and logs are created inside a `tempfile.TemporaryDirectory`
and deleted automatically, leaving the git worktree completely clean.

When Tongsuo is NOT installed locally (e.g. developer Windows/macOS workstation), the
harness still builds `harness/tongsuo_bridge` and executes the real-TCP loopback
self-test (`MoonTLCP <-> MoonTLCP` for ECC, ECDHE mTLS, long connection, and
multi-connection stress), then exits 0 with an informative skip message unless
`--require-tongsuo` is passed (used in Linux CI).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PEER_SCRIPT = ROOT / "harness" / "tongsuo_peer.mjs"

# (display name, Tongsuo cipher name, requires mTLS dual client certs)
SUITES = [
    ("ECC-SM2-SM4-GCM-SM3", "ECC_SM4_GCM_SM3", False),
    ("ECC-SM2-SM4-CBC-SM3", "ECC_SM4_CBC_SM3", False),
    ("ECDHE-SM2-SM4-GCM-SM3", "ECDHE_SM4_GCM_SM3", True),
    ("ECDHE-SM2-SM4-CBC-SM3", "ECDHE_SM4_CBC_SM3", True),
]

STRESS_SUITE = "ECDHE_SM4_GCM_SM3"
STRESS_DISPLAY = "ECDHE-SM2-SM4-GCM-SM3"
STRESS_CONNECTIONS = 4
STRESS_MESSAGES = 8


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


_SENSITIVE_FLAGS = {"--client-sign-priv-hex", "--client-enc-priv-hex", "--sign-priv-hex", "--enc-priv-hex", "--seed"}


def _mask_cmd(cmd: list[str]) -> str:
    masked: list[str] = []
    redact_next = False
    for arg in cmd:
        if redact_next:
            masked.append("<redacted>")
            redact_next = False
        elif arg in _SENSITIVE_FLAGS:
            masked.append(arg)
            redact_next = True
        else:
            masked.append(arg)
    return " ".join(masked)


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 120,
    inp: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    res = subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {_mask_cmd(cmd)}\n"
            f"STDOUT:\n{res.stdout.decode(errors='replace')}\n"
            f"STDERR:\n{res.stderr.decode(errors='replace')}"
        )
    return res


_PORT_LOCK = threading.Lock()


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


def issue_dual_certs(
    tongsuo: str,
    cnf: Path,
    ca_pem: Path,
    ca_key: Path,
    td: Path,
    prefix: str,
    cn: str,
) -> dict[str, Path | str]:
    """Issue a sign cert and an enc cert for `cn`, signed by the SM2 Root CA."""
    sign_key = td / f"{prefix}_sign.key"
    sign_csr = td / f"{prefix}_sign.csr"
    sign_pem = td / f"{prefix}_sign.pem"
    sign_der = td / f"{prefix}_sign.der"
    sign_ext = td / f"{prefix}_sign.ext"
    enc_key = td / f"{prefix}_enc.key"
    enc_csr = td / f"{prefix}_enc.csr"
    enc_pem = td / f"{prefix}_enc.pem"
    enc_der = td / f"{prefix}_enc.der"
    enc_ext = td / f"{prefix}_enc.ext"

    # Signing certificate (digitalSignature, nonRepudiation)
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
            f"/CN={cn}",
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

    # Encryption certificate (keyEncipherment, dataEncipherment, keyAgreement)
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
            f"/CN={cn}",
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
        "sign_pem": sign_pem,
        "sign_der": sign_der,
        "sign_key": sign_key,
        "sign_priv_hex": extract_sm2_priv32_hex(tongsuo, sign_key),
        "enc_pem": enc_pem,
        "enc_der": enc_der,
        "enc_key": enc_key,
        "enc_priv_hex": extract_sm2_priv32_hex(tongsuo, enc_key),
    }


def generate_tlcp_pki(tongsuo: str, td: Path) -> dict[str, Path | str]:
    """Generate a fresh SM2 Root CA + dual server and client certs with Tongsuo."""
    cnf = td / "openssl.cnf"
    cnf.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
    ca_key = td / "ca.key"
    ca_pem = td / "ca.pem"
    ca_der = td / "ca.der"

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

    server = issue_dual_certs(tongsuo, cnf, ca_pem, ca_key, td, "server", "localhost")
    client = issue_dual_certs(tongsuo, cnf, ca_pem, ca_key, td, "client", "client.moontlcp.local")

    return {
        "ca_pem": ca_pem,
        "ca_der": ca_der,
        "sign_pem": server["sign_pem"],
        "sign_der": server["sign_der"],
        "sign_key": server["sign_key"],
        "sign_priv_hex": server["sign_priv_hex"],
        "enc_pem": server["enc_pem"],
        "enc_der": server["enc_der"],
        "enc_key": server["enc_key"],
        "enc_priv_hex": server["enc_priv_hex"],
        "client_sign_pem": client["sign_pem"],
        "client_sign_der": client["sign_der"],
        "client_sign_key": client["sign_key"],
        "client_sign_priv_hex": client["sign_priv_hex"],
        "client_enc_pem": client["enc_pem"],
        "client_enc_der": client["enc_der"],
        "client_enc_key": client["enc_key"],
        "client_enc_priv_hex": client["enc_priv_hex"],
    }


def parse_result_line(stdout: bytes) -> dict:
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[len("RESULT ") :])
    raise RuntimeError(f"missing RESULT line in stdout:\n{stdout.decode(errors='replace')}")


def message_tokens(prefix: str, count: int) -> list[str]:
    if count == 1:
        return [prefix]
    return [f"{prefix}-{i}" for i in range(count)]


def test_tongsuo_server_vs_moontlcp_client(
    tongsuo: str,
    node: str,
    pki: dict[str, Path | str],
    display: str,
    suite: str,
    mtls: bool,
    messages: int = 1,
) -> None:
    """Direction A: Tongsuo `s_server -enable_ntls` <-> MoonTLCP client over real TCP."""
    c2s_prefix = f"MOONTCLP-CLIENT-TO-TONGSUO-SERVER-{suite}"
    s2c_prefix = f"TONGSUO-SERVER-TO-MOONTCLP-CLIENT-{suite}"
    c2s_tokens = message_tokens(c2s_prefix, messages)
    s2c_tokens = message_tokens(s2c_prefix, messages)

    srv_cmd = [
        tongsuo,
        "s_server",
        "-accept",
        "127.0.0.1:0",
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
        display,
        "-naccept",
        "1",
    ]
    if mtls:
        srv_cmd.extend(["-Verify", "1", "-CAfile", str(pki["ca_pem"])])

    # Serialize port selection + s_server bind/ACCEPT to avoid the bind(0)/close
    # TOCTOU race between concurrent Direction A stress workers.
    with _PORT_LOCK:
        port = pick_free_port()
        srv_cmd[srv_cmd.index("-accept") + 1] = f"127.0.0.1:{port}"
        err_file = tempfile.TemporaryFile()
        srv = subprocess.Popen(
            srv_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_file,
        )
        try:
            assert srv.stdout is not None and srv.stdin is not None
            ready = False
            banner_lines: list[str] = []
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if srv.poll() is not None:
                    err_file.seek(0)
                    err_out = err_file.read().decode(errors="replace")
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
                raise RuntimeError(
                    f"tongsuo s_server did not print ACCEPT: {''.join(banner_lines)}"
                )
        except Exception:
            if srv.poll() is None:
                srv.terminate()
                try:
                    srv.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    srv.kill()
            err_file.close()
            raise
    try:
        assert srv.stdout is not None and srv.stdin is not None

        # Pre-queue the server's application messages on s_server stdin; s_server sends
        # them as soon as the TLCP handshake completes.
        for tok in s2c_tokens:
            srv.stdin.write((tok + "\n").encode("utf-8"))
        srv.stdin.flush()

        cli_cmd = [
            node,
            str(PEER_SCRIPT),
            "--mode",
            "client",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--suite",
            suite,
            "--ca-der",
            str(pki["ca_der"]),
            "--seed",
            os.urandom(16).hex(),
            "--timeout",
            "120000",
        ]
        if mtls:
            cli_cmd.extend(
                [
                    "--client-sign-der",
                    str(pki["client_sign_der"]),
                    "--client-sign-priv-hex",
                    str(pki["client_sign_priv_hex"]),
                    "--client-enc-der",
                    str(pki["client_enc_der"]),
                    "--client-enc-priv-hex",
                    str(pki["client_enc_priv_hex"]),
                ]
            )
        if messages == 1:
            cli_cmd.extend(["--send", c2s_tokens[0] + "\n", "--expect", s2c_tokens[0]])
        else:
            cli_cmd.extend(
                [
                    "--send-count",
                    str(messages),
                    "--send-prefix",
                    c2s_prefix,
                    "--expect-count",
                    str(messages),
                    "--expect-prefix",
                    s2c_prefix,
                ]
            )

        try:
            cli = run_cmd(cli_cmd, cwd=ROOT, timeout=180)
        except Exception as exc:
            if srv.poll() is None:
                srv.terminate()
                try:
                    srv.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    srv.kill()
            err_file.seek(0)
            srv_err_text = err_file.read().decode("utf-8", errors="replace")
            err_file.close()
            srv_out = srv.stdout.read().decode("utf-8", errors="replace") if srv.stdout else ""
            raise RuntimeError(
                f"MoonTLCP client failed against Tongsuo s_server ({display}, mtls={mtls}): {exc}\n"
                f"s_server stdout:\n{srv_out}\ns_server stderr:\n{srv_err_text}"
            ) from exc
        result = parse_result_line(cli.stdout)
        if result.get("suite") != suite:
            raise RuntimeError(
                f"negotiated suite mismatch: got {result.get('suite')!r}, expected {suite!r}: {result}"
            )
        if result.get("peer_cn") != "localhost":
            raise RuntimeError(f"unexpected server peer_cn: {result}")

        srv.stdin.close()
        srv_out, _ = srv.communicate(timeout=30)
        err_file.seek(0)
        srv_err_text = err_file.read().decode("utf-8", errors="replace")
        err_file.close()
        srv_text = srv_out.decode("utf-8", errors="replace")
        missing = [tok for tok in c2s_tokens if tok not in srv_text]
        if missing:
            raise RuntimeError(
                f"Tongsuo s_server did not receive client plaintext tokens {missing}!\n"
                f"s_server stdout:\n{srv_text}\n"
                f"s_server stderr:\n{srv_err_text}\n"
                f"client stdout:\n{cli.stdout.decode(errors='replace')}"
            )
        mode = "mTLS" if mtls else "ECC"
        print(
            f"  [PASS] Tongsuo s_server <-> MoonTLCP client ({display}, {mode}, "
            f"{messages} msg): bidirectional TLCP 1.1 handshake + encrypted app data verified"
        )
    finally:
        if srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
        try:
            err_file.close()
        except Exception:
            pass


def run_s_client(
    cli_cmd: list[str],
    payload: bytes,
    timeout: int = 180,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cli_cmd,
        input=payload,
        capture_output=True,
        timeout=timeout,
    )


def test_moontlcp_server_vs_tongsuo_client(
    tongsuo: str,
    node: str,
    pki: dict[str, Path | str],
    display: str,
    suite: str,
    mtls: bool,
    messages: int = 1,
    connections: int = 1,
) -> None:
    """Direction B: MoonTLCP server <-> Tongsuo `s_client -enable_ntls -ntls` over real TCP."""
    c2s_prefix = f"TONGSUO-CLIENT-TO-MOONTCLP-SERVER-{suite}"
    s2c_prefix = f"MOONTCLP-SERVER-TO-TONGSUO-CLIENT-{suite}"
    c2s_tokens = message_tokens(c2s_prefix, messages)
    s2c_tokens = message_tokens(s2c_prefix, messages)

    srv_cmd = [
        node,
        str(PEER_SCRIPT),
        "--mode",
        "server",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--suite",
        suite,
        "--sign-der",
        str(pki["sign_der"]),
        "--sign-priv-hex",
        str(pki["sign_priv_hex"]),
        "--enc-der",
        str(pki["enc_der"]),
        "--enc-priv-hex",
        str(pki["enc_priv_hex"]),
        "--timeout",
        "180000",
    ]
    if mtls:
        srv_cmd.extend(
            [
                "--require-client-cert",
                "--client-ca-der",
                str(pki["ca_der"]),
                "--expect-peer-cn",
                "client.moontlcp.local",
            ]
        )
    if connections > 1:
        srv_cmd.extend(["--connections", str(connections)])
    if messages == 1:
        srv_cmd.extend(["--expect", c2s_tokens[0], "--reply", s2c_tokens[0] + "\n"])
    else:
        srv_cmd.extend(
            [
                "--expect-count",
                str(messages),
                "--expect-prefix",
                c2s_prefix,
                "--reply-count",
                str(messages),
                "--reply-prefix",
                s2c_prefix,
            ]
        )

    err_file = tempfile.TemporaryFile()
    srv = subprocess.Popen(
        srv_cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=err_file,
    )
    try:
        assert srv.stdout is not None
        first_line = srv.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line.startswith("LISTENING "):
            err_file.seek(0)
            err_out = err_file.read().decode(errors="replace")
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
            display,
            "-ign_eof",
        ]
        if mtls:
            cli_cmd.extend(
                [
                    "-sign_cert",
                    str(pki["client_sign_pem"]),
                    "-sign_key",
                    str(pki["client_sign_key"]),
                    "-enc_cert",
                    str(pki["client_enc_pem"]),
                    "-enc_key",
                    str(pki["client_enc_key"]),
                ]
            )

        if messages == 1:
            payload = (c2s_tokens[0] + "\n").encode("utf-8")
        else:
            payload = "".join(tok + "\n" for tok in c2s_tokens).encode("utf-8")

        with concurrent.futures.ThreadPoolExecutor(max_workers=connections) as pool:
            futures = [
                pool.submit(run_s_client, cli_cmd, payload) for _ in range(connections)
            ]
            clients = [f.result() for f in futures]

        srv_out, _ = srv.communicate(timeout=60)
        err_file.seek(0)
        srv_err = err_file.read()
        if srv.returncode != 0:
            raise RuntimeError(
                f"MoonTLCP server failed ({srv.returncode}):\n"
                f"STDOUT:\n{srv_out.decode(errors='replace')}\n"
                f"STDERR:\n{srv_err.decode(errors='replace')}"
            )
        srv_result = parse_result_line(srv_out)
        results = (
            srv_result["results"]
            if connections > 1
            else [srv_result]
        )
        if len(results) != connections:
            raise RuntimeError(
                f"expected {connections} server connection results, got {len(results)}: {srv_result}"
            )
        for res in results:
            if res.get("suite") != suite:
                raise RuntimeError(
                    f"negotiated suite mismatch: got {res.get('suite')!r}, expected {suite!r}: {res}"
                )
            if mtls and res.get("peer_cn") != "client.moontlcp.local":
                raise RuntimeError(f"unexpected client peer_cn: {res}")

        for idx, cli in enumerate(clients):
            cli_text = cli.stdout.decode("utf-8", errors="replace")
            cli_err_text = cli.stderr.decode("utf-8", errors="replace")
            missing = [tok for tok in s2c_tokens if tok not in cli_text]
            if cli.returncode != 0 or missing:
                raise RuntimeError(
                    f"Tongsuo s_client #{idx} failed or missed server replies (rc={cli.returncode}, missing={missing})!\n"
                    f"s_client stdout:\n{cli_text}\n"
                    f"s_client stderr:\n{cli_err_text}\n"
                    f"server stdout:\n{srv_out.decode(errors='replace')}"
                )
            if "Verify return code: 0 (ok)" not in cli_text:
                raise RuntimeError(
                    f"Tongsuo s_client #{idx} did not report Verify return code: 0 (ok)!\n{cli_text}"
                )
        mode = "mTLS" if mtls else "ECC"
        print(
            f"  [PASS] MoonTLCP server <-> Tongsuo s_client ({display}, {mode}, "
            f"{connections} conn x {messages} msg): CA-verified bidirectional TLCP 1.1 verified"
        )
    finally:
        if srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
        try:
            err_file.close()
        except Exception:
            pass


def run_stress_matrix(
    tongsuo: str,
    node: str,
    pki: dict[str, Path | str],
) -> None:
    """Long-connection and multi-connection ECDHE mTLS stress in both directions."""
    print(
        f"[4/4] Running ECDHE mTLS stress: {STRESS_CONNECTIONS} concurrent connections "
        f"x {STRESS_MESSAGES} records per direction..."
    )
    # Direction A: N independent Tongsuo s_server processes, N concurrent MoonTLCP clients.
    with concurrent.futures.ThreadPoolExecutor(max_workers=STRESS_CONNECTIONS) as pool:
        futures = [
            pool.submit(
                test_tongsuo_server_vs_moontlcp_client,
                tongsuo,
                node,
                pki,
                STRESS_DISPLAY,
                STRESS_SUITE,
                True,
                STRESS_MESSAGES,
            )
            for _ in range(STRESS_CONNECTIONS)
        ]
        for f in futures:
            f.result()
    # Direction B: one MoonTLCP server accepting N concurrent Tongsuo s_clients.
    test_moontlcp_server_vs_tongsuo_client(
        tongsuo,
        node,
        pki,
        STRESS_DISPLAY,
        STRESS_SUITE,
        True,
        messages=STRESS_MESSAGES,
        connections=STRESS_CONNECTIONS,
    )
    print(
        f"  [PASS] ECDHE mTLS stress: {STRESS_CONNECTIONS} connections x "
        f"{STRESS_MESSAGES} records passed in both directions"
    )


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

    print("[1/4] Building MoonTLCP Tongsuo bridge (`harness/tongsuo_bridge`, JS ESM release)...")
    run_cmd([moon, "build", "harness/tongsuo_bridge", "--target", "js", "--release"], cwd=ROOT, timeout=180)

    print(
        "[2/4] Running real-TCP loopback bridge self-test "
        "(ECC + ECDHE mTLS + long connection + multi-connection stress)..."
    )
    st = run_cmd([node, str(PEER_SCRIPT), "--mode", "self-test"], cwd=ROOT, timeout=180)
    print(f"  [PASS] Loopback self-test: {st.stdout.decode('utf-8', errors='replace').strip()[:160]}...")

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
    print(f"[3/4] Running live bidirectional TCP TLCP 1.1 interop against {ver} ({tongsuo})...")

    with tempfile.TemporaryDirectory(prefix="moontlcp_tongsuo_") as tmp:
        pki = generate_tlcp_pki(tongsuo, Path(tmp))
        for display, tongsuo_suite, mtls in SUITES:
            test_tongsuo_server_vs_moontlcp_client(
                tongsuo, node, pki, display, tongsuo_suite, mtls
            )
            test_moontlcp_server_vs_tongsuo_client(
                tongsuo, node, pki, display, tongsuo_suite, mtls
            )
        run_stress_matrix(tongsuo, node, pki)

    print(
        "\nALL 8/8 LIVE TONGSUO (enable-ntls) <-> MOONTCLP TLCP 1.1 HANDSHAKES "
        "+ ECDHE mTLS STRESS PASSED!"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
