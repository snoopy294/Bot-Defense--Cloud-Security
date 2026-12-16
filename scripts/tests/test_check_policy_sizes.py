import io
import json

from scripts.check_policy_sizes import check_plan, main, policy_size


def _change(size: int | None, role: str | None = None, name: str = "example",
            action: str = "create") -> dict:
    kind = "aws_iam_role_policy" if role else "aws_iam_policy"
    return {
        "address": f"{kind}.{name}", "type": kind,
        "change": {
            "actions": [action],
            "after": {"policy": "x" * size if size is not None else None, "role": role},
            "after_unknown": {"policy": size is None},
        },
    }


def test_policy_size_ignores_whitespace():
    assert policy_size('{ "a" : 1 }') == 7


def test_managed_policy_over_limit_is_error():
    errors, _ = check_plan({"resource_changes": [_change(6145)]})
    assert len(errors) == 1 and "aws_iam_policy.example" in errors[0] and "6145" in errors[0]


def test_managed_policy_near_limit_warns():
    errors, warnings = check_plan({"resource_changes": [_change(5900)]})
    assert not errors and len(warnings) == 1


def test_unknown_policy_is_an_error():
    errors, _ = check_plan({"resource_changes": [_change(None)]})
    assert len(errors) == 1 and "cannot verify" in errors[0]


def test_role_inline_policies_summed_per_role():
    errors, _ = check_plan({"resource_changes": [
        _change(6000, "r"), _change(6000, "r", "second", "no-op"), _change(5000, "other"),
    ]})
    assert len(errors) == 1 and "role r" in errors[0] and "12000" in errors[0]


def test_deleted_resources_ignored():
    assert check_plan({"resource_changes": [_change(None, action="delete")]}) == ([], [])


def test_main_reads_stdin(monkeypatch, capsys):
    plan = {"resource_changes": [_change(1234)]}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(plan)))
    assert main(["-"]) == 0
    assert "1234" in capsys.readouterr().out
