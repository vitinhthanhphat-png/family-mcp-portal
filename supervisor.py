# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Zero-downtime container supervisor with atomic bundle promotion & automatic fast-crash rollback.
Matches TechshareVN-Music-Server-for-AI's supervisor design (exit code 42 -> swap staged & restart;
crash within 10s after update -> automatically roll back to previous bundle or baked-in image).
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [supervisor] %(levelname)s: %(message)s")
log = logging.getLogger("supervisor")

RESTART_EXIT_CODE = 42
FAST_CRASH_SECONDS = 10.0

_child: subprocess.Popen[bytes] | None = None
_shutdown = False


def _resolve_host(raw_host: str | None) -> str:
    candidate = (raw_host or "").strip()
    if not candidate:
        return "0.0.0.0"
    if candidate.startswith("-") or any(ch.isspace() for ch in candidate):
        log.warning("Invalid HOST value %r — falling back to default 0.0.0.0", raw_host)
        return "0.0.0.0"
    return candidate


def _resolve_port(raw_port: str | None) -> str:
    candidate = (raw_port or "").strip()
    if candidate:
        try:
            port_num = int(candidate)
            if 1 <= port_num <= 65535:
                return str(port_num)
        except ValueError:
            pass
        log.warning("Invalid PORT value %r — falling back to default 8090", raw_port)
    return "8090"


def _make_tree_writable(path: Path) -> None:
    """Restore owner write/exec bits on copied bundles so cleanups succeed under non-root."""
    if not path.exists():
        return
    try:
        for current_root, _dirs, files in os.walk(path):
            root_path = Path(current_root)
            if not root_path.is_symlink():
                try:
                    root_path.chmod(root_path.stat().st_mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                except OSError:
                    pass
            for name in files:
                file_path = root_path / name
                if not file_path.is_symlink():
                    try:
                        file_path.chmod(file_path.stat().st_mode | stat.S_IRUSR | stat.S_IWUSR)
                    except OSError:
                        pass
    except OSError:
        pass


def _safe_rmtree(path: Path) -> None:
    if not path.exists():
        return
    _make_tree_writable(path)
    shutil.rmtree(path, ignore_errors=True)


def _handle_signal(signum: int, _frame: object) -> None:
    global _shutdown
    _shutdown = True
    log.info("Received signal %d — forwarding to uvicorn child", signum)
    if _child and _child.poll() is None:
        _child.terminate()


def _promote_staged(releases_dir: Path, app_root: Path | None = None) -> bool:
    staged = releases_dir / "staged"
    current = releases_dir / "current"
    prev = releases_dir / "prev"

    if not (staged / "app" / "__init__.py").is_file():
        return False

    log.info("Promoting staged update into %s", current)
    if prev.exists():
        _safe_rmtree(prev)
    if current.exists():
        current.rename(prev)
    elif app_root and (app_root / "app" / "__init__.py").is_file():
        # Preserve baked-in container version as prev so 1-click rollback works after the very first update
        shutil.copytree(
            app_root / "app",
            prev / "app",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        _make_tree_writable(prev)
    staged.rename(current)
    return True


def _auto_rollback(releases_dir: Path) -> None:
    current = releases_dir / "current"
    prev = releases_dir / "prev"
    log.error("Fast crash detected (<%.0fs) after update — triggering AUTO-ROLLBACK!", FAST_CRASH_SECONDS)
    if current.exists():
        _safe_rmtree(current)
    if (prev / "app" / "__init__.py").is_file():
        prev.rename(current)
        log.warning("Rolled back to previous bundle at %s", current)
    else:
        log.warning("No previous bundle found; falling back to container image default /app")


def main() -> int:
    global _child
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    data_dir = Path(os.environ.get("DATA_DIR", "/data")).resolve()
    releases_dir = data_dir / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    host = _resolve_host(os.environ.get("HOST", "0.0.0.0"))
    port = _resolve_port(os.environ.get("PORT", "8090"))
    app_root = Path(__file__).resolve().parent

    just_promoted = False

    while not _shutdown:
        if _promote_staged(releases_dir, app_root=app_root):
            just_promoted = True

        current = releases_dir / "current"
        env = os.environ.copy()
        env["FMP_SUPERVISED"] = "1"
        env["DATA_DIR"] = str(data_dir)
        if (current / "app" / "__init__.py").is_file():
            child_cwd = current
            env["PYTHONPATH"] = f"{current}{os.pathsep}{app_root}"
            log.info("Starting uvicorn from updated bundle: %s", current)
        else:
            child_cwd = app_root
            env["PYTHONPATH"] = str(app_root)
            log.info("Starting uvicorn from container image: %s", app_root)

        cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            host,
            "--port",
            port,
            "--ws-max-size",
            "131072",
        ]
        started = time.monotonic()
        _child = subprocess.Popen(cmd, env=env, cwd=str(child_cwd))
        rc = _child.wait()
        uptime = time.monotonic() - started
        _child = None

        if _shutdown:
            return 0

        if rc == RESTART_EXIT_CODE:
            log.info("Child requested supervised restart (exit %d)", rc)
            just_promoted = False
            continue

        if rc != 0 and just_promoted and uptime < FAST_CRASH_SECONDS:
            _auto_rollback(releases_dir)
            just_promoted = False
            time.sleep(1.0)
            continue

        just_promoted = False
        log.warning("Child exited with code %d after %.1fs — restarting in 2s", rc, uptime)
        time.sleep(2.0)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
