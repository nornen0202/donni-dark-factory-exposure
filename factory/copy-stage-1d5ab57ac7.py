"""Copy a builder's last committed folder to a new, untracked stage.

Run inside the assigned workspace using an exact, preconfigured command. The
builder checks the printed source commit against the handoff before editing.
No shell, archive filters, hooks, index updates, history edits or deletions.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys


SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def git(repo, *args):
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP") if k in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    return subprocess.run(
        ["/usr/bin/git" if sys.platform.startswith("linux") else "git",
         "-C", str(repo), "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=True,
    ).stdout


def ensure_directory(path):
    if not path.is_dir() or path.is_symlink() or path.resolve() != path:
        raise ValueError("Expected an ordinary workspace directory.")


def entries(raw):
    files = []
    seen = set()
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, path = item.decode("utf-8").split("\t", 1)
        mode, kind, oid = meta.split()
        parts = path.split("/")
        if (mode not in {"100644", "100755"} or kind != "blob" or not SHA.fullmatch(oid)
                or path.casefold() in seen or any(c in path for c in "\\:\r\n")
                or any(p.casefold() in {"", ".", "..", ".git"} or p.endswith((".", " ")) for p in parts)):
            raise ValueError("Unsafe or unsupported tracked entry.")
        seen.add(path.casefold())
        files.append((Path(*parts), oid, mode == "100755"))
    if not files:
        raise ValueError("No tracked files to copy.")
    return files


def copy_stage(workspace, stage):
    if type(stage) is not int or stage not in (2, 3, 4):
        raise ValueError("Expected a next stage from 2 to 4.")
    if not workspace.is_absolute() or workspace != Path.cwd():
        raise ValueError("Run from the assigned workspace.")
    repo = workspace / "result"
    for path in (workspace, repo, repo / ".git"):
        ensure_directory(path)
    source = f"stage-{stage - 1}"
    target = repo / f"stage-{stage}"
    if target.is_symlink() or target.exists():
        raise ValueError("Destination already exists. No overwrite.")
    expected = {f"stage-{i}" for i in range(1, stage)}
    if {p.name for p in repo.iterdir() if p.name.startswith("stage-")} != expected:
        raise ValueError("Expected exactly the earlier stage folders.")
    for earlier in expected:
        ensure_directory(repo / earlier)
    if git(repo, "rev-parse", "--show-prefix").strip() or git(
            repo, "status", "--porcelain", "--ignored", "-uall", "-z"):
        raise ValueError("The source checkout must be clean.")
    head = git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    if not SHA.fullmatch(head):
        raise ValueError("Invalid source commit.")
    files = entries(git(repo, "ls-tree", "-r", "-z", f"{head}:{source}"))
    target.mkdir()  # Exclusive. Never replace, merge into or clean a destination.
    for name, oid, executable in files:
        body = git(repo, "cat-file", "blob", oid)
        blob = b"blob " + str(len(body)).encode("ascii") + b"\0" + body
        if hashlib.new("sha1" if len(oid) == 40 else "sha256", blob).hexdigest() != oid:
            raise ValueError("Source blob verification failed.")
        path = target / name
        ensure_directory(target)
        parent = target
        for part in name.parts[:-1]:
            parent = parent / part
            parent.mkdir(exist_ok=True)
            ensure_directory(parent)
        with path.open("xb") as out:
            out.write(body)
        if os.name == "posix":
            path.chmod(0o755 if executable else 0o644)
        if path.read_bytes() != body:
            raise ValueError("Copy verification failed.")
    if git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip() != head:
        raise ValueError("Source commit changed during copy.")
    return head, len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("stage", choices=("2", "3", "4"))
    args = parser.parse_args()
    try:
        head, count = copy_stage(args.workspace, int(args.stage))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Copy stopped ({type(error).__name__}). Inspect the working tree before continuing.",
              file=sys.stderr)
        return 1
    print(f"Copied {count} committed files from {head} into stage-{args.stage}/. Nothing staged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
