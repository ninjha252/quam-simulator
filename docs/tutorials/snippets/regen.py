"""Run tutorial snippets and write each one's stdout to a matching .out file.

Usage (from the repository root)::

    python docs/tutorials/snippets/regen.py            # every chNN_stepM.py
    python docs/tutorials/snippets/regen.py ch03_step2 ch04_step1.py
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _requires  # noqa: E402


def child_env():
    env = dict(os.environ)
    env.pop("QUAM_QKD_HARDWARE", None)
    env["PYTHONPATH"] = str(_requires.PACKAGE_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "quam_tutorial_mpl"))
    return env


def select(names):
    if not names:
        return sorted(HERE.glob("ch[0-9][0-9]_step*.py"))
    return [HERE / (n if n.endswith(".py") else n + ".py") for n in names]


def main(argv):
    status = 0
    for path in select(argv):
        absent = _requires.missing(path)
        if absent:
            print(f"skip  {path.name} (missing: {', '.join(absent)})")
            continue
        run = subprocess.run([sys.executable, str(path)], cwd=_requires.PACKAGE_ROOT,
                             env=child_env(), capture_output=True, text=True)
        if run.returncode != 0:
            print(f"FAIL  {path.name}\n{run.stderr}")
            status = 1
            continue
        path.with_suffix(".out").write_text(run.stdout)
        print(f"wrote {path.with_suffix('.out').name}")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
