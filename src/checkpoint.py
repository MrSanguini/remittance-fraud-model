# checkpoint.py — one-call git add + commit + push, safe to call from anywhere
import subprocess
from pathlib import Path

def checkpoint(message: str, repo_dir: str | Path = ".", push: bool = True) -> None:
    """Stage all changes, commit with `message`, and (optionally) push.

    Designed to be called at the end of any code block. Never raises on an
    empty commit — if there's nothing to commit, it says so and moves on,
    so a re-run of a cell won't crash your flow.
    """
    repo = Path(repo_dir).resolve()

    def run(args, check=True):
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True
        )
        if check and result.returncode != 0:
            # surface git's own message rather than a bare exception
            raise RuntimeError(f"git {' '.join(args)} failed:\n{result.stderr.strip()}")
        return result

    # stage everything (respects .gitignore — data/secrets stay out)
    run(["add", "-A"])

    # commit; tolerate "nothing to commit" without blowing up
    commit = run(["commit", "-m", message], check=False)
    if commit.returncode != 0:
        if "nothing to commit" in (commit.stdout + commit.stderr).lower():
            print("checkpoint: nothing to commit — skipping.")
            return
        raise RuntimeError(f"git commit failed:\n{commit.stderr.strip() or commit.stdout.strip()}")

    print(f"checkpoint: committed — {message!r}")

    if push:
        pushed = run(["push"], check=False)
        if pushed.returncode != 0:
            # push failing shouldn't lose your commit — warn, don't crash
            print(f"checkpoint: commit saved locally but push failed:\n"
                  f"{pushed.stderr.strip()}")
        else:
            print("checkpoint: pushed.")