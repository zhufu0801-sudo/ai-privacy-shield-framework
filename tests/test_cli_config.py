from argparse import Namespace

import pytest

from shield.cli import initialize
from shield.config import Policy


def test_init_does_not_change_unrelated_directory_permissions(tmp_path):
    sentinel = tmp_path / "existing-user-file.txt"
    sentinel.write_text("must be preserved")
    args = Namespace(state_dir=tmp_path, gateway_port=8765, mock_port=18765)
    with pytest.raises(ValueError, match="dedicated empty"):
        initialize(args)
    assert sentinel.read_text() == "must be preserved"
    assert not (tmp_path / "credentials.json").exists()


@pytest.mark.parametrize(
    "source",
    [
        'version="v1"\nsensitive_terms=[]\nscript="run this"',
        'version="v1"\nsensitive_terms=["ab"]',
        'version="v1"\nsensitive_terms=["bad\\nterm"]',
    ],
)
def test_invalid_policy_is_not_loaded(tmp_path, source):
    path = tmp_path / "policy.toml"
    path.write_text(source)
    with pytest.raises(ValueError):
        Policy.read(path)
