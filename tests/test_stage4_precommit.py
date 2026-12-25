"""R116: opt-in Git pre-commit check that scans exactly the staged content and fails closed."""

import os
import shutil
import subprocess
import sys

import pytest

from shield import precommit

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

SECRET = "DB_PASSWORD=Synthetic-Db-Pass-1"
EMAIL = "alice@example.test"


def git(repo, *args, check=True):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=check,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo.parent)},
    )


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "work"
    path.mkdir()
    git(path, "init", "-q")
    git(path, "config", "user.email", "dev@example.test")
    git(path, "config", "user.name", "Synthetic Dev")
    git(path, "config", "commit.gpgsign", "false")
    return path


def stage(repo, name, data):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    git(repo, "add", "--", name)


def test_clean_staged_files_pass(repo):
    stage(repo, "app.py", "print('hello')\n")
    result = precommit.check(repo)
    assert result == {"allowed": True, "files": 1, "blocked": []}


def test_secret_and_personal_data_block_with_codes_only(repo):
    stage(repo, "config.env", SECRET + "\n")
    stage(repo, "notes.md", "contact " + EMAIL + "\n")
    result = precommit.check(repo)
    assert not result["allowed"]
    assert {(item["path"], item["code"]) for item in result["blocked"]} == {
        ("config.env", "SENSITIVE_CONTENT"),
        ("notes.md", "SENSITIVE_CONTENT"),
    }
    text = repr(result)
    assert "Synthetic-Db-Pass-1" not in text and EMAIL not in text


def test_scans_staged_blob_not_worktree(repo):
    stage(repo, "a.txt", "clean\n")
    (repo / "a.txt").write_text(SECRET + "\n")
    assert precommit.check(repo)["allowed"]
    stage(repo, "b.txt", SECRET + "\n")
    (repo / "b.txt").write_text("clean\n")
    assert not precommit.check(repo)["allowed"]


def test_deleted_files_are_not_scanned(repo):
    stage(repo, "old.txt", "clean\n")
    git(repo, "commit", "-q", "-m", "init", "--no-verify")
    git(repo, "rm", "-q", "old.txt")
    assert precommit.check(repo) == {"allowed": True, "files": 0, "blocked": []}


def test_large_file_is_scanned_in_chunks(repo):
    body = "".join(f"line {i} ok\n" for i in range(9000))
    stage(repo, "big.txt", body + SECRET + "\n")
    result = precommit.check(repo)
    assert [item["code"] for item in result["blocked"]] == ["SENSITIVE_CONTENT"]
    stage(repo, "big.txt", body)
    assert precommit.check(repo)["allowed"]


@pytest.mark.parametrize(
    ("name", "data", "code"),
    [
        ("blob.bin", b"\x00\x01\x02\xff", "NOT_UTF8_TEXT"),
        ("huge.txt", b"a\n" * (precommit.MAX_FILE_BYTES // 2 + 1), "FILE_TOO_LARGE"),
        ("long.txt", b"a" * (precommit.MAX_LINE_BYTES + 1), "LINE_TOO_LONG"),
    ],
    ids=["binary", "oversize", "long-line"],
)
def test_unscannable_content_fails_closed(repo, name, data, code):
    stage(repo, name, data)
    result = precommit.check(repo)
    assert not result["allowed"]
    assert [item["code"] for item in result["blocked"]] == [code]


def test_private_key_block_counts_as_sensitive(repo):
    stage(repo, "id.pem", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
    assert [item["code"] for item in precommit.check(repo)["blocked"]] == ["SENSITIVE_CONTENT"]


def test_empty_file_is_allowed(repo):
    stage(repo, "empty.txt", "")
    assert precommit.check(repo)["allowed"]


def test_too_many_files_fails_closed(repo, monkeypatch):
    monkeypatch.setattr(precommit, "MAX_FILES", 2)
    for i in range(3):
        stage(repo, f"f{i}.txt", "clean\n")
    assert precommit.check(repo) == {
        "allowed": False,
        "files": 3,
        "blocked": [{"path": None, "code": "TOO_MANY_FILES"}],
    }


def test_git_failure_fails_closed(tmp_path):
    result = precommit.check(tmp_path / "not-a-repo")
    assert result == {
        "allowed": False,
        "files": 0,
        "blocked": [{"path": None, "code": "CHECK_FAILED"}],
    }


def test_external_scanner_can_only_add_blocks(repo):
    class Scanner:
        def scan(self, text):
            return {"allowed": "forbidden-marker" not in text}

    stage(repo, "x.txt", "forbidden-marker\n")
    result = precommit.check(repo, scanner=Scanner())
    assert [item["code"] for item in result["blocked"]] == ["SCANNER_BLOCKED"]


def test_main_prints_codes_and_exit_status(repo, capsys):
    stage(repo, "config.env", SECRET + "\n")
    assert precommit.main(["check", "--repo", str(repo)]) == 1
    out = capsys.readouterr().out
    assert "config.env" in out and "SENSITIVE_CONTENT" in out
    assert "Synthetic-Db-Pass-1" not in out
    git(repo, "reset", "-q")
    stage(repo, "ok.txt", "clean\n")
    assert precommit.main(["check", "--repo", str(repo)]) == 0


def test_install_is_opt_in_and_never_overwrites_foreign_hook(repo):
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert precommit.install(repo) == "installed"
    assert precommit.MARKER in hook.read_text(encoding="utf-8")
    assert precommit.install(repo) == "already_installed"
    hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    assert precommit.install(repo) == "foreign_hook_present"
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho custom\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook execution")
def test_installed_hook_blocks_real_commit(repo):
    precommit.install(repo, python=sys.executable)
    stage(repo, "config.env", SECRET + "\n")
    result = git(repo, "commit", "-q", "-m", "x", check=False)
    assert result.returncode != 0
    assert b"Synthetic-Db-Pass-1" not in result.stdout + result.stderr
    git(repo, "reset", "-q")
    stage(repo, "ok.txt", "clean\n")
    assert git(repo, "commit", "-q", "-m", "ok", check=False).returncode == 0
