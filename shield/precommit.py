"""Opt-in Git pre-commit check (R116): scan exactly the staged content and fail closed.

Only the index (what the commit will contain) is scanned, never the working tree. Results
carry paths of the user's own repository and fixed codes, never matched values. Anything
that cannot be checked completely (binary, oversize, git failure) blocks the commit;
`git commit --no-verify` bypasses the hook and is therefore outside protection.
"""

import argparse
import subprocess
import sys
from pathlib import Path

from shield.privacy import MAX_LINES, MAX_LOG_BYTES, redact

MARKER = "# ai-privacy-shield pre-commit v1"
MAX_FILES = 500
MAX_FILE_BYTES = 1024 * 1024
MAX_LINE_BYTES = 4096
OVERLAP_LINES = 2
CHUNK_LINES = MAX_LINES - 100
TIMEOUT = 30
# redact() refusals that themselves mean "secret material present".
SENSITIVE_REFUSALS = {"PRIVATE_KEY_BLOCK", "MULTILINE_CREDENTIAL_UNSUPPORTED"}


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=True,
        timeout=TIMEOUT,
    ).stdout


def _chunks(lines):
    chunk, size = [], 0
    for line in lines:
        if chunk and (size + len(line) > MAX_LOG_BYTES or len(chunk) >= CHUNK_LINES):
            yield b"".join(chunk)
            chunk = chunk[-OVERLAP_LINES:]
            size = sum(map(len, chunk))
        chunk.append(line)
        size += len(line)
    if chunk:
        yield b"".join(chunk)


def _check_blob(data, scanner):
    if len(data) > MAX_FILE_BYTES:
        return "FILE_TOO_LARGE"
    if b"\x00" in data:
        return "NOT_UTF8_TEXT"
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "NOT_UTF8_TEXT"
    if not data.strip():
        return None
    lines = data.splitlines(keepends=True)
    if any(len(line) > MAX_LINE_BYTES for line in lines):
        return "LINE_TOO_LONG"
    for chunk in _chunks(lines):
        text = chunk.decode("utf-8")
        result = redact(text)
        if result.get("blocked"):
            if result["blocked"] in SENSITIVE_REFUSALS:
                return "SENSITIVE_CONTENT"
            return "CONTENT_NOT_CHECKABLE"
        if result.get("findings"):
            return "SENSITIVE_CONTENT"
        if scanner is not None and not scanner.scan(text)["allowed"]:
            return "SCANNER_BLOCKED"
    return None


def check(repo, scanner=None):
    try:
        names = [
            name.decode("utf-8", errors="surrogateescape")
            for name in _git(
                repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"
            ).split(b"\0")
            if name
        ]
    except (OSError, subprocess.SubprocessError):
        return {"allowed": False, "files": 0, "blocked": [{"path": None, "code": "CHECK_FAILED"}]}
    if len(names) > MAX_FILES:
        return {
            "allowed": False,
            "files": len(names),
            "blocked": [{"path": None, "code": "TOO_MANY_FILES"}],
        }
    blocked = []
    for name in names:
        try:
            size = int(_git(repo, "cat-file", "-s", ":" + name).strip())
            code = (
                "FILE_TOO_LARGE"
                if size > MAX_FILE_BYTES
                else _check_blob(_git(repo, "cat-file", "blob", ":" + name), scanner)
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            code = "CHECK_FAILED"
        except Exception:
            code = "CHECK_FAILED"
        if code:
            blocked.append({"path": name, "code": code})
    return {"allowed": not blocked, "files": len(names), "blocked": blocked}


def hook_text(python=None):
    root = str(Path(__file__).resolve().parents[1])
    python = str(python or sys.executable).replace("\\", "/")
    # -I: the repository being committed must not be able to shadow this checker.
    # ascii(): non-ASCII path characters travel as \\u escapes through Git's sh.
    program = (
        "import sys; sys.path.insert(0, " + ascii(root) + "); "
        "from shield.precommit import main; "
        "raise SystemExit(main(['check', '--repo', sys.argv[1]]))"
    )
    return (
        "#!/bin/sh\n"
        + MARKER
        + "\n"
        + 'exec "'
        + python
        + '" -I -c "'
        + program.replace("\\", "\\\\").replace('"', '\\"')
        + '" "$(git rev-parse --show-toplevel)"\n'
    )


def install(repo, python=None):
    hooks = Path(
        _git(repo, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
        .decode("utf-8")
        .strip()
    )
    hook = hooks / "pre-commit"
    if hook.exists():
        return (
            "already_installed"
            if MARKER in hook.read_text(errors="replace")
            else "foreign_hook_present"
        )
    hooks.mkdir(parents=True, exist_ok=True)
    hook.write_text(hook_text(python), encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    return "installed"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m shield.precommit")
    parser.add_argument("command", choices=["check", "install"])
    parser.add_argument("--repo", required=True)
    args = parser.parse_args(argv)
    if args.command == "install":
        print(install(args.repo))
        return 0
    result = check(args.repo)
    if result["allowed"]:
        return 0
    print("AI 隐私盾：提交被暂停，以下暂存文件需要处理（不显示内容）：")
    for item in result["blocked"]:
        print(f"  {item['code']}: {item['path'] or '(全部)'}")
    print("处理后重新 git add；用 --no-verify 跳过即不受保护。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
