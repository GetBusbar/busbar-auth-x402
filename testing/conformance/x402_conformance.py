#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Third-party x402 v2 conformance runner using pinned atsp-protocol/x402-conformance.

Implements Busbar's three-leg conformance protocol (control, negative control, subject) and writes
a `busbar.conformance.verdict/1` JSON document to `$CONFORMANCE_OUT/verdict.json` (or a default
directory under `target/conformance/x402-conformance` when `CONFORMANCE_OUT` is unset).

Pinned upstream instrument:
  Repository: https://github.com/atsp-protocol/x402-conformance
  Tag:        v2.2.1
  Commit:     eb962d0ddac9806b93b3f670b6b509836ddb2b15
  SHA-256:    ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f
"""

from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse

INSTRUMENT_HOST = "github.com"
INSTRUMENT_VERSION = "2.2.1"
INSTRUMENT_COMMIT = "eb962d0ddac9806b93b3f670b6b509836ddb2b15"
INSTRUMENT_PATH = f"/atsp-protocol/x402-conformance/archive/{INSTRUMENT_COMMIT}.tar.gz"
INSTRUMENT_SHA256 = "ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f"
ALLOWED_ARCHIVE_HOSTS = frozenset({"github.com", "codeload.github.com"})


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"127.0.0.1:{port} did not become ready within {timeout_s}s")


def fetch_pinned_archive() -> bytes:
    """Downloads the pinned GitHub archive over verified HTTPS only (no file:// schemes)."""
    ctx = ssl.create_default_context()
    host = INSTRUMENT_HOST
    path = INSTRUMENT_PATH
    for _ in range(3):
        if host not in ALLOWED_ARCHIVE_HOSTS:
            raise RuntimeError(f"refused redirect to untrusted host {host}")
        conn = http.client.HTTPSConnection(host, timeout=60, context=ctx)
        try:
            conn.request("GET", path, headers={"User-Agent": "busbar-conformance/1"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                parsed = urllib.parse.urlsplit(loc)
                if parsed.scheme != "https" or not parsed.hostname:
                    raise RuntimeError(f"refused non-HTTPS redirect {loc!r}")
                host = parsed.hostname.lower()
                path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
                continue
            if resp.status != 200:
                raise RuntimeError(f"GitHub archive fetch answered HTTP {resp.status}")
            return resp.read()
        finally:
            conn.close()
    raise RuntimeError("too many redirects fetching pinned x402-conformance archive")


def safe_extract_tar(tar_path: pathlib.Path, dest: pathlib.Path) -> None:
    """Safely extracts regular files from a pinned gzip tarball without tar-slip."""
    dest_resolved = dest.resolve()
    prefix = str(dest_resolved) + os.sep
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            rel = pathlib.PurePosixPath(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise RuntimeError(f"refused unsafe archive path {member.name!r}")
            target = (dest_resolved / pathlib.Path(*rel.parts)).resolve()
            if not str(target).startswith(prefix):
                raise RuntimeError(f"refused escaping archive path {member.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tf.extractfile(member)
            if src_fh is not None:
                with src_fh:
                    target.write_bytes(src_fh.read())


def stage_instrument(work: pathlib.Path) -> pathlib.Path:
    """Returns the Python `src` directory of pinned x402-conformance v2.2.1."""
    pre = os.environ.get("X402_CONFORMANCE_SRC")
    if pre:
        src = pathlib.Path(pre)
        if (src / "x402conf").is_dir():
            return src
        raise RuntimeError(f"X402_CONFORMANCE_SRC={pre} does not contain x402conf/")

    data = fetch_pinned_archive()
    digest = hashlib.sha256(data).hexdigest()
    if digest != INSTRUMENT_SHA256:
        raise RuntimeError(
            f"SHA-256 mismatch for pinned x402-conformance archive: got {digest}, expected {INSTRUMENT_SHA256}"
        )
    tar_path = work / f"x402-conformance-{INSTRUMENT_COMMIT}.tar.gz"
    tar_path.write_bytes(data)
    safe_extract_tar(tar_path, work)
    src = work / f"x402-conformance-{INSTRUMENT_COMMIT}" / "src"
    if not (src / "x402conf").is_dir():
        raise RuntimeError("extracted archive missing src/x402conf")
    return src


def run_x402conf(src: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src}{os.pathsep}{existing}" if existing else str(src)
    return subprocess.run(
        [sys.executable, "-m", "x402conf", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


class BrokenResourceHandler(http.server.BaseHTTPRequestHandler):
    """Deliberately non-conformant HTTP 402 server for the negative control leg."""

    def do_GET(self) -> None:
        # Missing PAYMENT-REQUIRED header and wrong status for malformed headers.
        if self.headers.get("PAYMENT-SIGNATURE") is not None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"leaked":true}')
            return
        self.send_response(402)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"x402Version": 1, "accepts": []}')

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        return


def write_verdict(out_dir: pathlib.Path, status: str, armed: bool, reason: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    suite = os.environ.get("CONFORMANCE_SUITE", "x402-conformance")
    verdict = {
        "schema": "busbar.conformance.verdict/1",
        "suite": suite,
        "status": status,
        "armed": armed,
        "standard": "x402 v2 (HTTP 402 Payment Protocol)",
        "plan": (
            f"atsp-protocol/x402-conformance v{INSTRUMENT_VERSION} "
            "(offline control F1-F24/S5, negative control, subject resource P1-P7/P11/P12/P15/R16a/R24 "
            "and facilitator live S0-S4)"
        ),
        "spec_version": "x402 v2",
        "reason": reason,
    }
    (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    out_dir = pathlib.Path(
        os.environ.get(
            "CONFORMANCE_OUT",
            str(repo_root / "target" / "conformance" / "x402-conformance"),
        )
    )
    built_example = repo_root / "target" / "debug" / "examples" / "x402_resource_server"

    with tempfile.TemporaryDirectory(prefix="busbar-x402-conf-") as tmp:
        work = pathlib.Path(tmp)
        try:
            src = stage_instrument(work)
        except Exception as exc:
            write_verdict(out_dir, "fail", False, f"instrument staging failed: {exc}")
            return 1

        # Leg 1: Control (official offline self-test: F1-F24, F3a, F14a, S5).
        ctrl = run_x402conf(src, ["offline"])
        if ctrl.returncode != 0:
            write_verdict(
                out_dir,
                "fail",
                False,
                f"control leg (x402conf offline) failed rc={ctrl.returncode}: {ctrl.stderr.strip()[:400]}",
            )
            return 1

        # Leg 2: Negative control (intentionally broken server MUST grade red).
        neg_port = free_port()
        neg_srv = http.server.ThreadingHTTPServer(("127.0.0.1", neg_port), BrokenResourceHandler)
        neg_thread = threading.Thread(target=neg_srv.serve_forever, daemon=True)
        neg_thread.start()
        try:
            neg = run_x402conf(
                src,
                [
                    "resource",
                    f"http://127.0.0.1:{neg_port}/paid",
                    "--malformed-header",
                    "--unpaid-head",
                    "--fail-on-error",
                ],
            )
        finally:
            neg_srv.shutdown()
            neg_srv.server_close()

        if neg.returncode == 0:
            write_verdict(
                out_dir,
                "fail",
                False,
                "negative control failed: broken 402 server unexpectedly passed x402conf resource",
            )
            return 1

        # Leg 3: Subject (live busbar-auth-x402 loopback resource server + facilitator,
        # either supplied via X402_RESOURCE_URL/X402_FACILITATOR_URL or booted from the built example).
        pre_res_url = os.environ.get("X402_RESOURCE_URL")
        pre_fac_url = os.environ.get("X402_FACILITATOR_URL")
        proc: subprocess.Popen[str] | None = None
        if pre_res_url and pre_fac_url:
            res_url = pre_res_url
            fac_url = pre_fac_url
        else:
            if not built_example.is_file():
                write_verdict(
                    out_dir,
                    "not-run",
                    False,
                    f"built example not found at {built_example}",
                )
                return 1
            res_port = free_port()
            fac_port = free_port()
            srv_env = os.environ.copy()
            srv_env["X402_LISTEN_ADDR"] = f"127.0.0.1:{res_port}"
            srv_env["X402_MOCK_FACILITATOR_ADDR"] = f"127.0.0.1:{fac_port}"
            proc = subprocess.Popen(
                [str(built_example)],
                env=srv_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            res_url = f"http://127.0.0.1:{res_port}/paid"
            fac_url = f"http://127.0.0.1:{fac_port}"

        try:
            if proc is not None:
                wait_port(int(res_url.rsplit(":", 1)[1].split("/", 1)[0]))
                wait_port(int(fac_url.rsplit(":", 1)[1].split("/", 1)[0]))

            res_check = run_x402conf(
                src,
                [
                    "resource",
                    res_url,
                    "--malformed-header",
                    "--unpaid-head",
                    "--fail-on-error",
                ],
            )
            fac_check = run_x402conf(
                src,
                [
                    "live",
                    fac_url,
                    "--fail-on-error",
                ],
            )
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

        if res_check.returncode != 0:
            write_verdict(
                out_dir,
                "fail",
                True,
                f"subject resource checks failed rc={res_check.returncode}: {res_check.stdout.strip()[:600]}",
            )
            return 1
        if fac_check.returncode != 0:
            write_verdict(
                out_dir,
                "fail",
                True,
                f"subject facilitator checks failed rc={fac_check.returncode}: {fac_check.stdout.strip()[:600]}",
            )
            return 1

    write_verdict(
        out_dir,
        "pass",
        True,
        (
            f"control (x402conf offline F1-F24/S5), negative control (broken 402 rejected), "
            f"and subject (x402conf resource P1-P7/P11/P12/P15/R16a/R24 + live S0-S4) passed "
            f"against atsp-protocol/x402-conformance v{INSTRUMENT_VERSION}"
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
