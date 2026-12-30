#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Third-party x402 v2 conformance runner using pinned atsp-protocol/x402-conformance.

Implements Busbar's three-leg conformance protocol (control, negative control, subject), preserves
raw upstream `x402conf` JSON output under `$CONFORMANCE_OUT/upstream/`, and writes both
`busbar.conformance.report/1` (`report.json`) and `busbar.conformance.verdict/1` (`verdict.json`)
to `$CONFORMANCE_OUT` (or `target/conformance/x402-conformance` when `CONFORMANCE_OUT` is unset).

Pinned upstream instrument:
  Repository: https://github.com/atsp-protocol/x402-conformance
  Tag:        v2.2.1
  Commit:     eb962d0ddac9806b93b3f670b6b509836ddb2b15
  SHA-256:    ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f
"""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import select
import shutil
import signal
import subprocess
import sys
import threading
import time

INSTRUMENT_VERSION = "2.2.1"
INSTRUMENT_COMMIT = "eb962d0ddac9806b93b3f670b6b509836ddb2b15"
INPUTS_SCHEMA = "busbar.native-conformance-inputs/1"


def read_ready_ports(
    proc: subprocess.Popen[str],
    timeout_s: float = 15.0,
) -> tuple[int, int]:
    stdout = proc.stdout
    if stdout is None:
        raise RuntimeError("resource server stdout pipe unavailable")
    fd = stdout.fileno()
    buf = bytearray()
    max_buf_bytes = 65_536
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None and not buf:
            raise RuntimeError(
                f"resource server exited early with rc={proc.returncode} before reporting ports"
            )
        remaining = max(0.05, min(0.5, deadline - time.monotonic()))
        readable, _, _ = select.select([fd], [], [], remaining)
        if readable:
            chunk = os.read(fd, 4096)
            if not chunk:
                rc = proc.poll()
                if rc is None:
                    try:
                        rc = proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        rc = None
                if rc is not None:
                    raise RuntimeError(
                        f"resource server exited early with rc={rc} before reporting ports"
                    )
                break
            if len(buf) + len(chunk) > max_buf_bytes:
                raise RuntimeError("resource server ready output exceeded 64 KiB without newline")
            buf.extend(chunk)
            if b"\n" in chunk:
                line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                data = json.loads(line)
                if not isinstance(data, dict):
                    raise RuntimeError(f"ready line is not a JSON object: {line!r}")
                res_port = data.get("resource_port")
                fac_port = data.get("facilitator_port")
                if (
                    isinstance(res_port, bool)
                    or isinstance(fac_port, bool)
                    or not isinstance(res_port, int)
                    or not isinstance(fac_port, int)
                    or not (1 <= res_port <= 65535)
                    or not (1 <= fac_port <= 65535)
                ):
                    raise RuntimeError(f"invalid ready ports payload: {line!r}")
                return res_port, fac_port
    raise RuntimeError(f"resource server did not report bound ports within {timeout_s}s")


def stage_instrument() -> pathlib.Path:
    """Returns the Python `src` directory of pinned x402-conformance v2.2.1."""
    pre = os.environ.get("X402_CONFORMANCE_SRC")
    if pre:
        src = pathlib.Path(pre)
        if (src / "x402conf").is_dir():
            return src
        raise RuntimeError(f"X402_CONFORMANCE_SRC={pre} does not contain x402conf/")

    inputs_path = os.environ.get("BUSBAR_CONFORMANCE_INPUTS")
    if inputs_path:
        manifest_file = pathlib.Path(inputs_path)
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise RuntimeError(f"BUSBAR_CONFORMANCE_INPUTS={inputs_path} is not a JSON object")
        if manifest.get("schema") != INPUTS_SCHEMA:
            raise RuntimeError(
                f"BUSBAR_CONFORMANCE_INPUTS={inputs_path} has schema {manifest.get('schema')!r}, "
                f"expected {INPUTS_SCHEMA!r}"
            )
        bundles = manifest.get("bundles")
        bundle = bundles.get("x402") if isinstance(bundles, dict) else None
        bundle_path = bundle.get("path") if isinstance(bundle, dict) else None
        if not isinstance(bundle_path, str) or not bundle_path:
            raise RuntimeError(f"BUSBAR_CONFORMANCE_INPUTS={inputs_path} missing bundles.x402.path")
        bundle_dir = pathlib.Path(bundle_path)
        rev_file = bundle_dir / "revision"
        if rev_file.is_file():
            rev = rev_file.read_text(encoding="utf-8").strip()
            if rev != INSTRUMENT_COMMIT:
                raise RuntimeError(
                    f"staged x402-conformance revision mismatch: got {rev}, expected {INSTRUMENT_COMMIT}"
                )
        for candidate in (bundle_dir / "src" / "src", bundle_dir / "src"):
            if (candidate / "x402conf").is_dir():
                return candidate
        raise RuntimeError(
            f"BUSBAR_CONFORMANCE_INPUTS bundle at {bundle_dir} does not contain src/src/x402conf/"
        )

    raise RuntimeError(
        "x402-conformance instrument not staged: set BUSBAR_CONFORMANCE_INPUTS or X402_CONFORMANCE_SRC"
    )


def build_example(repo_root: pathlib.Path, upstream_dir: pathlib.Path) -> str | None:
    if shutil.which("cargo") is None:
        return "cargo not found on PATH"

    target_dir = repo_root / "target"
    cmd = [
        "cargo",
        "build",
        "--locked",
        "--target-dir",
        str(target_dir),
        "-p",
        "busbar-auth-x402",
        "--example",
        "x402_resource_server",
    ]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if proc.returncode != 0:
        upstream_dir.mkdir(parents=True, exist_ok=True)
        (upstream_dir / "build.log").write_text(
            f"cmd: {' '.join(cmd)}\nrc: {proc.returncode}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n",
            encoding="utf-8",
        )
        tail = (proc.stderr or proc.stdout).strip()[-600:]
        return f"cargo build of x402_resource_server failed rc={proc.returncode}: {tail}"

    return None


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


def save_upstream(
    upstream_dir: pathlib.Path, name: str, proc: subprocess.CompletedProcess[str]
) -> None:
    upstream_dir.mkdir(parents=True, exist_ok=True)
    (upstream_dir / f"{name}.json").write_text(proc.stdout, encoding="utf-8")
    if proc.stderr:
        (upstream_dir / f"{name}.stderr.txt").write_text(proc.stderr, encoding="utf-8")


def parse_json_stdout(proc: subprocess.CompletedProcess[str], label: str) -> dict[str, object]:
    text = proc.stdout.strip()
    if not text:
        raise ValueError(f"{label} produced empty stdout (rc={proc.returncode})")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{label} stdout JSON is not an object")
    return data


def tally_target_doc(doc: dict[str, object]) -> tuple[int, int, int, dict[str, int], list[object]]:
    """Counts executed and skipped checks from x402conf resource/live JSON output."""
    rows = doc.get("results")
    if not isinstance(rows, list) or not rows:
        raise ValueError("x402conf JSON missing non-empty results[] list")
    passed = 0
    failed = 0
    skipped = 0
    skip_reasons: dict[str, int] = {}
    summaries: list[object] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("x402conf results[] entry is not an object")
        summary = row.get("summary")
        deprecated: set[str] = set()
        if isinstance(summary, dict):
            summaries.append(summary)
            raw_dep = summary.get("deprecated")
            if isinstance(raw_dep, list):
                deprecated = {str(x) for x in raw_dep}
        entries = row.get("results")
        if not isinstance(entries, list):
            entries = row.get("checks")
        if not isinstance(entries, list):
            raise ValueError("x402conf target result missing results/checks list")
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            check_id = str(entry.get("check", "")).split(" ", 1)[0]
            if check_id in deprecated:
                continue
            status = entry.get("status")
            if not isinstance(status, str) or not status:
                status = "pass" if entry.get("pass") else "fail"
            if status == "pass" and bool(entry.get("pass", True)):
                passed += 1
            elif status in ("unsupported", "not_applicable", "not_run"):
                skipped += 1
                skip_reasons[status] = skip_reasons.get(status, 0) + 1
            else:
                failed += 1
    return passed, failed, skipped, skip_reasons, summaries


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


def write_report(
    out_dir: pathlib.Path,
    *,
    passed: int,
    failed: int,
    skipped: int,
    skip_reasons: dict[str, int],
    control: str,
    negative_control: str,
    kit: dict[str, object] | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    # `total` counts executed checks (`passed + failed`); skipped checks are reported alongside it
    # (matching busbar-release-conformance upstream.rs / gate.rs).
    report: dict[str, object] = {
        "schema": "busbar.conformance.report/1",
        "kind": "conformance",
        "origin": "ours",
        "suite": {
            "name": "atsp-protocol/x402-conformance",
            "version": INSTRUMENT_VERSION,
            "commit": INSTRUMENT_COMMIT,
        },
        "passed": passed,
        "total": passed + failed,
        "failed": failed,
        "skipped": skipped,
        "controls": {
            "origin": "ours",
            "control": control,
            "negative_control": negative_control,
        },
    }
    if skip_reasons:
        report["skip_reasons"] = skip_reasons
    if kit is not None:
        report["kit"] = kit
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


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


def run_conformance(out_dir: pathlib.Path, repo_root: pathlib.Path) -> int:
    upstream_dir = out_dir / "upstream"

    src = stage_instrument()

    # Leg 1: Control (official offline self-test: F1-F24, F3a, F14a, S5).
    ctrl = run_x402conf(src, ["offline"])
    save_upstream(upstream_dir, "offline", ctrl)
    try:
        ctrl_doc = parse_json_stdout(ctrl, "x402conf offline")
        ctrl_results = ctrl_doc.get("results")
        if not isinstance(ctrl_results, dict) or not isinstance(
            ctrl_results.get("reference"), list
        ):
            raise ValueError("x402conf offline JSON missing results.reference list")
        ref_rows = ctrl_results["reference"]
        ref_ok = bool(ref_rows) and all(
            isinstance(r, dict) and bool(r.get("pass")) for r in ref_rows
        )
        fault_keys = [k for k in ctrl_results if k != "reference"]
        caught = bool(fault_keys) and all(
            isinstance(ctrl_results[k], list)
            and any(isinstance(r, dict) and not bool(r.get("pass")) for r in ctrl_results[k])
            for k in fault_keys
        )
    except (ValueError, json.JSONDecodeError) as exc:
        write_verdict(out_dir, "fail", True, f"control leg output unreadable: {exc}")
        return 1

    ctrl_verdict = str(ctrl_doc.get("verdict") or "")
    if ctrl.returncode != 0 or ctrl_verdict != "pass" or not ref_ok or not caught:
        write_verdict(
            out_dir,
            "fail",
            True,
            (
                f"control leg (x402conf offline) failed rc={ctrl.returncode} "
                f"verdict={ctrl_verdict!r} ref_ok={ref_ok} caught={caught}: "
                f"{ctrl.stderr.strip()[:400]}"
            ),
        )
        return 1

    # Leg 2: Negative control (intentionally broken server MUST grade red).
    neg_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BrokenResourceHandler)
    neg_thread: threading.Thread | None = None
    try:
        neg_port = int(neg_srv.server_address[1])
        neg_thread = threading.Thread(target=neg_srv.serve_forever, daemon=True)
        neg_thread.start()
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
        try:
            if neg_thread is not None and neg_thread.is_alive():
                neg_srv.shutdown()
                neg_thread.join(timeout=5.0)
        finally:
            neg_srv.server_close()

    save_upstream(upstream_dir, "negative-control", neg)
    neg_ok = neg.returncode == 1
    neg_verdict = ""
    if neg_ok:
        try:
            neg_doc = parse_json_stdout(neg, "x402conf negative control")
            neg_verdict = str(neg_doc.get("verdict") or "")
            neg_ok = neg_verdict == "fail"
        except (ValueError, json.JSONDecodeError):
            neg_ok = False
    if not neg_ok:
        write_verdict(
            out_dir,
            "fail",
            True,
            (
                f"negative control failed: broken 402 server did not grade red "
                f"(rc={neg.returncode}, verdict={neg_verdict!r})"
            ),
        )
        return 1

    # Leg 3: Subject (live busbar-auth-x402 loopback resource server + facilitator,
    # either supplied via X402_RESOURCE_URL/X402_FACILITATOR_URL or booted from the example).
    pre_res_url = os.environ.get("X402_RESOURCE_URL")
    pre_fac_url = os.environ.get("X402_FACILITATOR_URL")
    proc: subprocess.Popen[str] | None = None
    stderr_log = None
    try:
        if bool(pre_res_url) != bool(pre_fac_url):
            write_verdict(
                out_dir,
                "fail",
                True,
                "X402_RESOURCE_URL and X402_FACILITATOR_URL must both be set or both unset",
            )
            return 1
        if pre_res_url and pre_fac_url:
            res_url = pre_res_url
            fac_url = pre_fac_url
        else:
            build_err = build_example(repo_root, upstream_dir)
            if build_err is not None:
                write_verdict(out_dir, "fail", True, build_err)
                return 1
            srv_env = os.environ.copy()
            srv_env["X402_LISTEN_ADDR"] = "127.0.0.1:0"
            srv_env["X402_MOCK_FACILITATOR_ADDR"] = "127.0.0.1:0"
            upstream_dir.mkdir(parents=True, exist_ok=True)
            stderr_log = (upstream_dir / "resource_server.stderr.log").open(
                "w", encoding="utf-8"
            )
            proc = subprocess.Popen(
                [
                    "cargo",
                    "run",
                    "--locked",
                    "--target-dir",
                    str(repo_root / "target"),
                    "-p",
                    "busbar-auth-x402",
                    "--example",
                    "x402_resource_server",
                ],
                cwd=repo_root,
                env=srv_env,
                stdout=subprocess.PIPE,
                stderr=stderr_log,
                text=True,
                start_new_session=True,
            )
            res_port, fac_port = read_ready_ports(proc)
            res_url = f"http://127.0.0.1:{res_port}/paid"
            fac_url = f"http://127.0.0.1:{fac_port}"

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
        save_upstream(upstream_dir, "resource", res_check)

        fac_check = run_x402conf(
            src,
            [
                "live",
                fac_url,
                "--fail-on-error",
            ],
        )
        save_upstream(upstream_dir, "live", fac_check)
    finally:
        try:
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    # Ensure any child spawned by `cargo run` in the same process group is gone.
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
        finally:
            if proc is not None and proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if stderr_log is not None:
                try:
                    stderr_log.close()
                except OSError:
                    pass

    try:
        res_doc = parse_json_stdout(res_check, "x402conf resource")
        fac_doc = parse_json_stdout(fac_check, "x402conf live")
        res_passed, res_failed, res_skipped, res_skip_reasons, res_summaries = (
            tally_target_doc(res_doc)
        )
        fac_passed, fac_failed, fac_skipped, fac_skip_reasons, fac_summaries = (
            tally_target_doc(fac_doc)
        )
    except (ValueError, json.JSONDecodeError) as exc:
        write_verdict(out_dir, "fail", True, f"subject output unreadable: {exc}")
        return 1

    passed = res_passed + fac_passed
    failed = res_failed + fac_failed
    skipped = res_skipped + fac_skipped
    skip_reasons: dict[str, int] = dict(res_skip_reasons)
    for reason, count in fac_skip_reasons.items():
        skip_reasons[reason] = skip_reasons.get(reason, 0) + count

    res_verdict = str(res_doc.get("verdict") or "")
    fac_verdict = str(fac_doc.get("verdict") or "")
    kit: dict[str, object] = {
        "tool": "x402-conformance",
        "version": INSTRUMENT_VERSION,
        "commit": INSTRUMENT_COMMIT,
        "offline_verdict": ctrl_verdict,
        "resource_verdict": res_verdict,
        "resource_summary": res_summaries,
        "facilitator_verdict": fac_verdict,
        "facilitator_summary": fac_summaries,
    }
    write_report(
        out_dir,
        passed=passed,
        failed=failed,
        skipped=skipped,
        skip_reasons=skip_reasons,
        control="pass",
        negative_control="graded-red",
        kit=kit,
    )

    if res_check.returncode != 0 or res_verdict != "pass" or res_failed != 0 or res_passed == 0:
        write_verdict(
            out_dir,
            "fail",
            True,
            (
                f"subject resource checks failed rc={res_check.returncode} "
                f"verdict={res_verdict!r} ({res_passed}/{res_passed + res_failed} passed): "
                f"{res_check.stdout.strip()[:400]}"
            ),
        )
        return 1
    if fac_check.returncode != 0 or fac_verdict != "pass" or fac_failed != 0 or fac_passed == 0:
        write_verdict(
            out_dir,
            "fail",
            True,
            (
                f"subject facilitator checks failed rc={fac_check.returncode} "
                f"verdict={fac_verdict!r} ({fac_passed}/{fac_passed + fac_failed} passed): "
                f"{fac_check.stdout.strip()[:400]}"
            ),
        )
        return 1

    total = passed + failed
    skip_note = f", {skipped} skipped" if skipped else ""
    write_verdict(
        out_dir,
        "pass",
        True,
        (
            f"control (x402conf offline F1-F24/S5), negative control (broken 402 rejected), "
            f"and subject (x402conf resource + live: {passed}/{total} passed{skip_note}) passed "
            f"against atsp-protocol/x402-conformance v{INSTRUMENT_VERSION}"
        ),
    )
    return 0


def main() -> int:
    def _handle_term(signum: int, _frame: object) -> None:
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGHUP, _handle_term)

    repo_root = pathlib.Path(__file__).resolve().parents[2]
    out_dir = pathlib.Path(
        os.environ.get(
            "CONFORMANCE_OUT",
            str(repo_root / "target" / "conformance" / "x402-conformance"),
        )
    )
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        for stale in (out_dir / "verdict.json", out_dir / "report.json"):
            stale.unlink(missing_ok=True)
        return run_conformance(out_dir, repo_root)
    except Exception as exc:
        try:
            write_verdict(out_dir, "fail", True, f"conformance runner failed: {exc}")
        except OSError as write_exc:
            sys.stderr.write(
                f"conformance runner failed ({exc}); unable to write verdict: {write_exc}\n"
            )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
