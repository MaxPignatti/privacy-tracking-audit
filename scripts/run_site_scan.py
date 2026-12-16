#!/usr/bin/env python3
"""Cross-platform runner for the site output pipeline (generate_site_outputs.sh)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def resolve_python(root: Path) -> Path:
    override = os.environ.get("PYTHON_BIN")
    if override:
        candidate = Path(override)
        if not candidate.is_absolute():
            candidate = root / candidate
        if candidate.exists():
            return candidate
        return Path(override)

    for rel in (".venv/Scripts/python.exe", ".venv/bin/python"):
        candidate = root / rel
        if candidate.is_file():
            return candidate
    return Path(sys.executable)


def pythonpath(root: Path) -> str:
    parts = [str(root), str(root / "backend")]
    existing = os.environ.get("PYTHONPATH")
    if existing:
        parts.append(existing)
    return os.pathsep.join(parts)


def _running_in_container() -> bool:
    if os.environ.get("PLAYWRIGHT_DOCKER", "").lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("RENDER"):
        return True
    return Path("/.dockerenv").exists()


def cloud_tracking_audit_args() -> list[str]:
    """Safer defaults for Docker/Render (memory + /dev/shm limits)."""
    override = os.environ.get("TRACKING_AUDIT_ARGS", "").strip()
    if override:
        return override.split()
    if not _running_in_container():
        return []
    args = ["--timeout-ms", os.environ.get("TRACKING_AUDIT_TIMEOUT_MS", "60000"), "--no-script-bodies"]
    if os.environ.get("TRACKING_AUDIT_SINGLE_PHASE", "1") != "0":
        args.append("--single-phase")
    return args


def run_checked(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | str | None = None) -> None:
    result = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        if result.stderr.strip():
            print(result.stderr, file=sys.stderr, end="" if result.stderr.endswith("\n") else "\n")
        return
    detail = (result.stderr or result.stdout or "").strip()
    if len(detail) > 4000:
        detail = detail[-4000:]
    raise RuntimeError(
        f"Command {cmd!r} failed (exit {result.returncode})."
        + (f"\n{detail}" if detail else "")
    )


def site_label(root: Path, python: Path, site_url: str, explicit: str | None) -> str:
    if explicit:
        return explicit
    env = {**os.environ, "PYTHONPATH": pythonpath(root)}
    out = subprocess.check_output(
        [
            str(python),
            "-c",
            "from legal.url_candidates import site_nickname; import sys; print(site_nickname(sys.argv[1]))",
            site_url,
        ],
        env=env,
        text=True,
    )
    return out.strip()


def _portable_path(path: Path) -> str:
    """Store output paths relative to the repo root (forward slashes), never as absolute local paths."""
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(repo_root()).as_posix()
    except ValueError:
        return resolved.name


def write_run_meta(
    site_dir: Path,
    *,
    site_url: str,
    label: str,
    legal_scan_mode: str,
    paths: dict[str, Path],
) -> None:
    payload = {
        "site_url": site_url,
        "label": label,
        "generated_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "legal_scan_mode": legal_scan_mode,
        "outputs": {key: _portable_path(path) for key, path in paths.items()},
    }
    (site_dir / "run_meta.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def run_pipeline(
    site_url: str,
    *,
    label: str | None = None,
    data_dir: Path | None = None,
    legal_scan_mode: str | None = None,
    tracking_audit_args: list[str] | None = None,
) -> Path:
    root = repo_root()
    python = resolve_python(root)
    data_dir = data_dir or Path(os.environ.get("DATA_DIR", root / "data"))
    legal_scan_mode = legal_scan_mode or os.environ.get("LEGAL_SCAN_MODE", "deep")
    tracking_audit_args = cloud_tracking_audit_args() + list(tracking_audit_args or [])

    resolved_label = site_label(root, python, site_url, label)
    legal_nick = site_label(root, python, site_url, None)

    site_dir = data_dir / resolved_label
    site_dir.mkdir(parents=True, exist_ok=True)

    env = {
        **os.environ,
        "PYTHONPATH": pythonpath(root),
        "LEGAL_LLM_CACHE_DIR": os.environ.get(
            "LEGAL_LLM_CACHE_DIR", str(root / "backend" / ".legal_cache")
        ),
    }

    legal_tmp = Path(tempfile.mkdtemp(prefix="site-pipeline-legal-"))
    try:
        print(f"==> [{resolved_label}] legal ({legal_scan_mode}): {site_url}", flush=True)
        subprocess.run(
            [str(python), "-m", "legal.main", site_url, "--scan-mode", legal_scan_mode],
            cwd=legal_tmp,
            env=env,
            check=True,
        )

        legal_work = legal_tmp / "legal_results"
        full_src = legal_work / f"{legal_nick}_full.json"
        compact_src = legal_work / f"{legal_nick}_compact.json"
        if not full_src.is_file() or not compact_src.is_file():
            raise FileNotFoundError(
                f"Expected legal outputs under {legal_work}: {full_src.name}, {compact_src.name}"
            )

        shutil.copy2(full_src, site_dir / "legal_full.json")
        shutil.copy2(compact_src, site_dir / "legal_compact.json")

        tracking_out = site_dir / "tracking_audit.json"
        print(f"==> [{resolved_label}] tracking audit: {site_url}", flush=True)
        if tracking_audit_args:
            print(f"    args: {' '.join(tracking_audit_args)}", flush=True)
        run_checked(
            [str(python), "-m", "backend.tracking_audit", site_url, "-o", str(tracking_out), *tracking_audit_args],
            cwd=root,
            env=env,
        )

        tracking_score_out = site_dir / "tracking_score.json"
        print(f"==> [{resolved_label}] tracking score", flush=True)
        subprocess.run(
            [
                str(python),
                "-m",
                "backend.tracking_score",
                str(tracking_out),
                "-o",
                str(tracking_score_out),
                "--pretty",
            ],
            cwd=root,
            env=env,
            check=True,
        )

        policy_out = site_dir / "policy_compliance_score.json"
        print(f"==> [{resolved_label}] policy compliance score", flush=True)
        subprocess.run(
            [
                str(python),
                "-m",
                "backend.policy_compliance_score",
                str(tracking_out),
                str(site_dir / "legal_compact.json"),
                "--tracking-score",
                str(tracking_score_out),
                "-o",
                str(policy_out),
                "--pretty",
            ],
            cwd=root,
            env=env,
            check=True,
        )

        write_run_meta(
            site_dir,
            site_url=site_url,
            label=resolved_label,
            legal_scan_mode=legal_scan_mode,
            paths={
                "legal_full": site_dir / "legal_full.json",
                "legal_compact": site_dir / "legal_compact.json",
                "tracking_audit": tracking_out,
                "tracking_score": tracking_score_out,
                "policy_compliance_score": policy_out,
            },
        )
    finally:
        shutil.rmtree(legal_tmp, ignore_errors=True)

    print(f"Done. Outputs written to {site_dir}", flush=True)
    return site_dir


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--legal-scan-mode", choices=("fast", "deep"), default=None)
    parser.add_argument("--sync-frontend", action="store_true")
    parser.add_argument("site_url")
    parser.add_argument("label", nargs="?", default=None)
    parser.add_argument("tracking_audit_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    tracking_args = args.tracking_audit_args
    if tracking_args and tracking_args[0] == "--":
        tracking_args = tracking_args[1:]
    # Drop leaked pipeline flags (argparse REMAINDER quirk with mixed optionals).
    blocked = {"--data-dir", "--legal-scan-mode", "--sync-frontend"}
    cleaned: list[str] = []
    skip_next = False
    for token in tracking_args:
        if skip_next:
            skip_next = False
            continue
        if token in blocked:
            skip_next = True
            continue
        cleaned.append(token)
    tracking_args = cleaned

    site_dir = run_pipeline(
        args.site_url,
        label=args.label,
        data_dir=args.data_dir,
        legal_scan_mode=args.legal_scan_mode,
        tracking_audit_args=tracking_args,
    )

    if args.sync_frontend:
        _scripts = Path(__file__).resolve().parent
        if str(_scripts) not in sys.path:
            sys.path.insert(0, str(_scripts))
        from sync_frontend_data import sync_all  # noqa: PLC0415

        sync_all(labels=[site_dir.name])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
