"""Files and settings from before the rename to RuleCheck (2026-12-22) keep working."""
import json
from pathlib import Path

from rulecheck.cli import main
from rulecheck.config import load_requirements
from rulecheck.importers import load_any, load_interfaces

ROOT = Path(__file__).resolve().parent.parent


def _old(src: Path, dst: Path) -> Path:
    dst.write_text(src.read_text().replace('"rulecheck-', '"netsim-'))
    assert '"netsim-' in dst.read_text()
    return dst


def test_old_format_strings_still_load(tmp_path):
    cur = _old(ROOT / "fixtures/office/current.json", tmp_path / "cur.json")
    req = _old(ROOT / "fixtures/office/requirements.json", tmp_path / "req.json")
    ifc = _old(ROOT / "fixtures/datacenter/interfaces.json", tmp_path / "ifc.json")
    assert load_any(str(cur)).error is None and load_any(str(cur), "netsim").error is None
    assert len(load_requirements(str(req))) == 7
    assert load_interfaces(str(ifc))


def test_old_input_format_name_accepted(tmp_path, capsys):
    cur, new = ROOT / "fixtures/office/current.json", ROOT / "fixtures/office/proposed.json"
    assert main(["diff", "--current", str(cur), "--proposed", str(new), "--input-format", "netsim", "--json"]) in (0, 1)
    assert json.loads(capsys.readouterr().out)["groups"]


def test_old_wsl_env_names_still_read():
    from rulecheck import wsl
    src = Path(wsl.__file__).read_text()
    assert 'os.environ.get("NETSIM_NO_WSL")' in src and 'os.environ.get("NETSIM_WSL_DISTRO")' in src
