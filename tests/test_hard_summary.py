import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "hard"))
from run_hard import summary_line  # noqa: E402


def test_flat_result():
    assert summary_line("batfish", {"cases": 5, "pass": 5, "fail": 0, "not_run": 0, "run_wall_s": 1}) == \
        "suite batfish: cases=5 pass=5 fail=0 not_run=0 (1s)"


def test_kernel_totals_and_ipv6():
    r = {"totals": {"rulesets": 2800, "pass": 2600, "fail": 0, "not_run": 200}, "ipv6_in_kernel": True,
         "run_wall_s": 9}
    assert summary_line("kernel", r) == \
        "suite kernel: cases=2800 pass=2600 fail=0 not_run=200 (9s) ipv6_in_kernel=True"


def test_fuzz_totals():
    r = {"totals": {"cases": 16000, "pass": 15982, "fail": 18, "not_run": 0}, "run_wall_s": 3}
    assert "cases=16000 pass=15982 fail=18" in summary_line("fuzz", r)
