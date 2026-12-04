"""Resource-guarded Lean 4 execution helpers (RAM OOM guard + process-group timeouts).

Separates infrastructure failures (`is_infra_failure=True`, e.g., low RAM, timeout,
missing binary) from genuine Lean kernel rejections (`is_valid=False, is_infra_failure=False`).
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .axioms import parse_print_axioms_output

_BUILD_SEMAPHORE = threading.BoundedSemaphore(value=1)


@dataclass
class RunResult:
    is_valid: bool
    is_infra_failure: bool
    returncode: int
    duration_sec: float
    stdout: str = ""
    stderr: str = ""
    axioms: Dict[str, List[str]] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def read_mem_available_gib(meminfo_path: Path = Path("/proc/meminfo")) -> Optional[float]:
    """Return Linux MemAvailable in GiB, or None on non-Linux systems."""
    try:
        for line in meminfo_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                kb = int(line.split()[1])
                return round(kb / (1024 * 1024), 3)
    except Exception:
        return None
    return None


def run_process_group(
    cmd: List[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    timeout_sec: int = 120,
    min_free_ram_gib: float = 0.0,
) -> RunResult:
    """Execute a subprocess inside its own POSIX session so timeouts kill all descendants cleanly."""
    t0 = time.monotonic()
    if min_free_ram_gib > 0.0:
        avail = read_mem_available_gib()
        if avail is not None and avail < min_free_ram_gib:
            return RunResult(
                is_valid=False,
                is_infra_failure=True,
                returncode=-2,
                duration_sec=round(time.monotonic() - t0, 3),
                reason=f"OOM guard tripped: MemAvailable={avail:.2f} GiB < required {min_free_ram_gib:.2f} GiB",
            )

    with _BUILD_SEMAPHORE:
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            return RunResult(
                is_valid=False,
                is_infra_failure=True,
                returncode=127,
                duration_sec=round(time.monotonic() - t0, 3),
                reason=f"Executable not found: {exc}",
            )

        try:
            out, err = proc.communicate(timeout=timeout_sec)
            combined = (out or "") + "\n" + (err or "")
            return RunResult(
                is_valid=(proc.returncode == 0),
                is_infra_failure=False,
                returncode=proc.returncode,
                duration_sec=round(time.monotonic() - t0, 3),
                stdout=out or "",
                stderr=err or "",
                axioms=parse_print_axioms_output(combined),
            )
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = proc.communicate()
            return RunResult(
                is_valid=False,
                is_infra_failure=True,
                returncode=-9,
                duration_sec=round(time.monotonic() - t0, 3),
                stdout=out or "",
                stderr=err or "",
                reason=f"Process group killed after timeout ({timeout_sec}s)",
            )
