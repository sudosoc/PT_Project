"""Safe subprocess runner: no shell, logged, supports dry-run."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable, List, Optional

from .models import utcnow


@dataclass
class Result:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False
    timed_out: bool = False


def is_root() -> bool:
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def tool(name: str) -> Optional[str]:
    return shutil.which(name)


class Runner:
    def __init__(self, session=None, dry_run: bool = False, console=None, verbose: bool = False):
        self.session = session
        self.dry_run = dry_run
        self.console = console
        self.verbose = verbose

    def _say(self, text: str):
        if self.console:
            self.console.print(text, highlight=False, markup=False)
        else:
            print(text)

    def run(self, argv: List[str], label: str, timeout: Optional[int] = None,
            input_text: Optional[str] = None,
            on_line: Optional[Callable[[str], None]] = None) -> Result:
        cmd = shlex.join(argv) if sys.platform != "win32" else subprocess.list2cmdline(argv)
        if self.dry_run:
            self._say(f"[dry-run] {cmd}")
            self._log(label, cmd, 0.0, 0, dry=True)
            return Result(0, dry_run=True)
        if self.verbose:
            self._say(f"$ {cmd}")
        started = time.time()
        if on_line is not None:
            return self._stream(argv, label, cmd, started, on_line)
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                  errors="replace", input=input_text)
            res = Result(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as exc:
            res = Result(124, (exc.stdout or "") if isinstance(exc.stdout, str) else "",
                         "timed out", timed_out=True)
        except OSError as exc:
            res = Result(127, "", str(exc))
        self._log(label, cmd, time.time() - started, res.returncode)
        return res

    def _stream(self, argv, label, cmd, started, on_line) -> Result:
        """Run a command and hand every output line to `on_line` while it runs."""
        lines: List[str] = []
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", bufsize=1)
        except OSError as exc:
            res = Result(127, "", str(exc))
            self._log(label, cmd, time.time() - started, res.returncode)
            return res
        try:
            for line in proc.stdout:
                lines.append(line)
                on_line(line.rstrip())
            proc.wait()
        except KeyboardInterrupt:
            proc.kill()
            raise
        res = Result(proc.returncode, "".join(lines), "")
        self._log(label, cmd, time.time() - started, res.returncode)
        return res

    def _log(self, label, cmd, duration, rc, dry=False):
        if self.session is not None:
            self.session.data.setdefault("commands", []).append({
                "label": label, "command": cmd, "time": utcnow(),
                "duration_s": round(duration, 2), "returncode": rc, "dry_run": dry})
