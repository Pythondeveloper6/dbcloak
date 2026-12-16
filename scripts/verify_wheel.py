"""Smoke-test a built dbcloak wheel in an isolated clean virtualenv with zero third-party deps."""

from __future__ import annotations

import argparse
import subprocess
import tempfile
from pathlib import Path

SMOKE_SCRIPT = """
import dbcloak
from dbcloak import Masker, Policy, transforms as t

policy = Policy({"users": {"id": t.token("user"), "email": t.token("email"), "secret": t.drop()}})
masker = Masker(policy)
with masker.session() as s:
    batch = s.mask([{"id": 1, "email": "a@example.com", "secret": "top-secret"}], source="users")
    rows = batch.to_dicts()
    assert "secret" not in rows[0]
    assert rows[0]["email"] != "a@example.com"
    restored = s.unmask(f"Contact {rows[0]['email']}")
    assert restored == "Contact a@example.com"
print(f"dbcloak {dbcloak.__version__} wheel smoke test passed")
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--python", default="3.13")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        venv_dir = Path(tmp) / "venv"
        subprocess.run(["uv", "venv", "--python", args.python, str(venv_dir)], check=True)
        py = venv_dir / "bin" / "python"
        subprocess.run(
            ["uv", "pip", "install", "--python", str(py), str(args.wheel)],
            check=True,
        )
        subprocess.run([str(py), "-c", SMOKE_SCRIPT], check=True)


if __name__ == "__main__":
    main()
