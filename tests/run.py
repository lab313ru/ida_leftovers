"""Run with a standalone Python interpreter, passing the IDA GUI executable."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    executable = Path(sys.argv[1]).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="leftovers-") as directory:
        work = Path(directory)
        plugins = work / "profile" / "plugins"
        plugins.mkdir(parents=True)
        shutil.copy(root / "leftovers.py", plugins)
        shutil.copy(root / "tests" / "gui_check.py", work)
        fixture = work / "fixture.bin"
        fixture.write_bytes(bytes.fromhex("00 C9 00 C9 C9 00 01 02 03 04 05 06"))
        env = dict(os.environ, IDAUSR=str(plugins.parent), LEFTOVERS_FIXTURE=str(fixture))
        result = subprocess.run(
            [str(executable), "-A", "-Ltest.log", "-Sgui_check.py", "-pz80", "-TBinary",
             "-otest.i64", fixture.name], cwd=work, env=env, timeout=60)
        log = (work / "test.log").read_text(encoding="utf-8", errors="replace")
        print("\n".join(log.splitlines()[-20:]))
        if result.returncode or "LEFTOVERS GUI PASS" not in log:
            raise SystemExit("GUI check failed")


if __name__ == "__main__":
    main()
