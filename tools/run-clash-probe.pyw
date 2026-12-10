from __future__ import annotations

import os
import subprocess


def main() -> int:
    tools_dir = os.path.dirname(os.path.abspath(__file__))
    runner = os.path.join(tools_dir, "run-clash-probe.ps1")
    if not os.path.isfile(runner):
        return 1

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            runner,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
        check=False,
    )
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
