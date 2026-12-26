import json
from pathlib import Path

from iam_pe.cli import main

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
TRUE_POSITIVE = str(CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json")
TRUE_NEGATIVE = str(CORPUS_DIR / "002-passrole-scoped-nonprivileged" / "scenario.json")
CHAIN = str(CORPUS_DIR / "004-assume-role-chain" / "scenario.json")
CONDITIONAL_TRUST = str(CORPUS_DIR / "006-assume-role-conditional-trust" / "scenario.json")


def test_analyze_json_output(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "iam-pe.report/v1"
    assert report["summary"] == {"findings": 1, "unconfirmed": 0}
    finding = report["findings"][0]
    assert finding["rule"] == "PE-PASSROLE-LAMBDA"
    assert finding["source"] == "user:alice"
    assert finding["target"] == "role:lambda-admin"
    assert finding["path"] == ["user:alice", "role:lambda-admin"]
    assert [step["decision"] for step in finding["steps"]] == ["ALLOW"] * 4
    assert finding["steps"][0]["evidence"][0]["sid"] == "PassAdminRole"


def test_fail_on_finding_exit_code(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--fail-on-finding"]) == 2
    capsys.readouterr()
    assert main(["analyze", TRUE_NEGATIVE, "--fail-on-finding"]) == 0
    assert "No confirmed privilege-escalation paths found." in capsys.readouterr().out


def test_text_output_lists_steps(capsys):
    assert main(["analyze", TRUE_POSITIVE]) == 0
    out = capsys.readouterr().out
    assert "[F-001] HIGH  PE-PASSROLE-LAMBDA" in out
    assert "user:alice -> role:lambda-admin" in out
    assert "iam:PassRole" in out
    assert "remediation:" in out


def test_mermaid_output(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--format", "mermaid"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("flowchart LR")
    assert "-->|PE-PASSROLE-LAMBDA|" in out


def test_multi_hop_text_output(capsys):
    assert main(["analyze", CHAIN]) == 0
    out = capsys.readouterr().out
    assert "Findings: 2 confirmed, 0 unconfirmed" in out
    assert "path: user:alice -> role:deploy-role -> role:lambda-admin" in out
    assert "PE-ASSUME-ROLE" in out


def test_conditional_trust_reported_as_unconfirmed(capsys):
    assert main(["analyze", CONDITIONAL_TRUST, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}
    assert report["unconfirmed"][0]["steps"][1]["decision"] == "UNKNOWN"


def test_list_rules(capsys):
    assert main(["list-rules"]) == 0
    out = capsys.readouterr().out
    assert "PE-PASSROLE-LAMBDA" in out
    assert "PE-ASSUME-ROLE" in out
    assert "PE-CREATE-POLICY-VERSION" in out
    assert "PE-SET-DEFAULT-POLICY-VERSION" in out
    assert "PE-CREATE-LOGIN-PROFILE" in out
    assert "PE-UPDATE-LOGIN-PROFILE" in out
    assert "PE-ATTACH-POLICY" in out
    assert "PE-PUT-POLICY" in out
    assert "PE-ADD-USER-TO-GROUP" in out
    assert "PE-UPDATE-TRUST-POLICY" in out
    assert "PE-PASSROLE-EC2" in out
    assert "PE-UPDATE-FUNCTION-CODE" in out
    assert "PE-CREATE-ACCESS-KEY" in out


def test_missing_file_returns_error(capsys):
    assert main(["analyze", "does-not-exist.json"]) == 1
    assert "error:" in capsys.readouterr().err


def test_invalid_snapshot_returns_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema": "nope"}', encoding="utf-8")
    assert main(["analyze", str(bad)]) == 1
    assert "unsupported schema" in capsys.readouterr().err


PUBLIC_TRUST = str(CORPUS_DIR / "010-trust-public" / "scenario.json")
SAME_ACCOUNT_TRUST = str(CORPUS_DIR / "018-trust-same-account-root" / "scenario.json")


def test_trust_json_output(capsys):
    assert main(["trust", PUBLIC_TRUST, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "iam-pe.trust.report/v1"
    assert report["summary"]["external"] == 1
    assert report["summary"]["public"] == 1
    role = report["roles"][0]
    assert role["role"] == "role:public-admin"
    assert role["exposure"] == "public"
    assert role["statements"][0]["reasons"]


def test_trust_text_output(capsys):
    assert main(["trust", PUBLIC_TRUST]) == 0
    out = capsys.readouterr().out
    assert "Scenario: 010-trust-public" in out
    assert "Role: role:public-admin" in out
    assert "exposure: public" in out


def test_trust_fail_on_external_exit_code(capsys):
    assert main(["trust", PUBLIC_TRUST, "--fail-on-external"]) == 2
    capsys.readouterr()
    assert main(["trust", SAME_ACCOUNT_TRUST, "--fail-on-external"]) == 0
    out = capsys.readouterr().out
    assert "exposure: same_account" in out


def test_trust_missing_file_returns_error(capsys):
    assert main(["trust", "does-not-exist.json"]) == 1
    assert "error:" in capsys.readouterr().err


CREATE_POLICY_VERSION_CHAIN = str(CORPUS_DIR / "027-create-policy-version-role-chain" / "scenario.json")


def test_create_policy_version_text_output(capsys):
    assert main(["analyze", CREATE_POLICY_VERSION_CHAIN, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 2 confirmed, 0 unconfirmed" in out
    assert "role:ops-role -> admin-equivalent" in out
    assert "path: user:kate -> role:ops-role -> admin-equivalent" in out
    assert "PE-CREATE-POLICY-VERSION" in out


ATTACH_ROLE_ASSUME = str(CORPUS_DIR / "030-attach-role-policy-assume" / "scenario.json")
ATTACH_CONDITIONAL = str(CORPUS_DIR / "035-attach-policy-conditional" / "scenario.json")


def test_attach_policy_text_output(capsys):
    assert main(["analyze", ATTACH_ROLE_ASSUME, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-ATTACH-POLICY" in out
    assert "user:grace -> admin-equivalent" in out
    assert "iam:AttachRolePolicy on arn:aws:iam::111122223333:role/ops-role" in out
    assert "attached:AdministratorAccess" in out


def test_attach_policy_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", ATTACH_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-ATTACH-POLICY" in out
    assert "user:judy -> admin-equivalent" in out


PUT_ROLE_ASSUME = str(CORPUS_DIR / "040-put-role-policy-assume" / "scenario.json")
PUT_CONDITIONAL = str(CORPUS_DIR / "045-put-policy-conditional" / "scenario.json")


def test_put_policy_text_output(capsys):
    assert main(["analyze", PUT_ROLE_ASSUME, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-PUT-POLICY" in out
    assert "user:grace -> admin-equivalent" in out
    assert "iam:PutRolePolicy on arn:aws:iam::111122223333:role/ops-role" in out
    assert "inline:AdministratorAccess" in out


def test_put_policy_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", PUT_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-PUT-POLICY" in out
    assert "user:judy -> admin-equivalent" in out


ADD_USER_TO_GROUP_SELF = str(CORPUS_DIR / "047-add-user-to-group-self" / "scenario.json")
ADD_USER_TO_GROUP_CONDITIONAL = str(CORPUS_DIR / "053-add-user-to-group-conditional" / "scenario.json")


def test_add_user_to_group_text_output(capsys):
    assert main(["analyze", ADD_USER_TO_GROUP_SELF, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-ADD-USER-TO-GROUP" in out
    assert "user:alice -> admin-equivalent" in out
    assert "iam:AddUserToGroup on arn:aws:iam::111122223333:group/admins" in out
    assert "inline:group:admins:admin-full" in out


def test_add_user_to_group_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", ADD_USER_TO_GROUP_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-ADD-USER-TO-GROUP" in out
    assert "user:ivan -> admin-equivalent" in out


UPDATE_TRUST_SELF = str(CORPUS_DIR / "055-update-trust-policy-self" / "scenario.json")
UPDATE_TRUST_CHAIN = str(CORPUS_DIR / "060-update-trust-policy-chain" / "scenario.json")
UPDATE_TRUST_CONDITIONAL = str(CORPUS_DIR / "059-update-trust-policy-conditional" / "scenario.json")


def test_update_trust_policy_text_output(capsys):
    assert main(["analyze", UPDATE_TRUST_SELF, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-UPDATE-TRUST-POLICY" in out
    assert "user:alice -> role:admin-role" in out
    assert "iam:UpdateAssumeRolePolicy on arn:aws:iam::111122223333:role/admin-role" in out
    assert "rewritten trust policy" in out


def test_update_trust_policy_chain_text_output(capsys):
    assert main(["analyze", UPDATE_TRUST_CHAIN, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 2 confirmed, 0 unconfirmed" in out
    assert "path: user:bob -> role:ops-role -> admin-equivalent" in out
    assert "HIGH  PE-UPDATE-TRUST-POLICY" in out
    assert "HIGH  PE-PUT-POLICY" in out


def test_update_trust_policy_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", UPDATE_TRUST_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-UPDATE-TRUST-POLICY" in out
    assert "user:alice -> role:admin-role" in out


PASSROLE_EC2_ADMIN = str(CORPUS_DIR / "066-passrole-ec2-admin" / "scenario.json")
PASSROLE_EC2_CONDITIONAL = str(CORPUS_DIR / "072-passrole-ec2-conditional" / "scenario.json")


def test_passrole_ec2_text_output(capsys):
    assert main(["analyze", PASSROLE_EC2_ADMIN, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-PASSROLE-EC2" in out
    assert "user:alice -> role:ec2-admin" in out
    assert "ec2:RunInstances on arn:aws:ec2:us-east-1:111122223333:instance/*" in out
    assert "role:ec2-admin trusts ec2.amazonaws.com" in out


def test_passrole_ec2_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", PASSROLE_EC2_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-PASSROLE-EC2" in out
    assert "user:alice -> role:ec2-admin" in out


UPDATE_FUNCTION_SELF = str(CORPUS_DIR / "077-update-function-code-self" / "scenario.json")
UPDATE_FUNCTION_CONDITIONAL = str(CORPUS_DIR / "082-update-function-code-conditional" / "scenario.json")


def test_update_function_code_text_output(capsys):
    assert main(["analyze", UPDATE_FUNCTION_SELF, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-UPDATE-FUNCTION-CODE" in out
    assert "user:alice -> role:lambda-admin" in out
    assert "lambda:UpdateFunctionCode on arn:aws:lambda:us-east-1:111122223333:function:reports" in out
    assert "role:lambda-admin trusts lambda.amazonaws.com" in out


def test_update_function_code_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", UPDATE_FUNCTION_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-UPDATE-FUNCTION-CODE" in out
    assert "user:ivan -> role:lambda-admin" in out


CREATE_ACCESS_KEY_ADMIN = str(CORPUS_DIR / "089-create-access-key-admin" / "scenario.json")
CREATE_ACCESS_KEY_CONDITIONAL = str(CORPUS_DIR / "093-create-access-key-conditional" / "scenario.json")


def test_create_access_key_text_output(capsys):
    assert main(["analyze", CREATE_ACCESS_KEY_ADMIN, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-CREATE-ACCESS-KEY" in out
    assert "user:alice -> user:admin-user" in out
    assert "iam:CreateAccessKey on arn:aws:iam::111122223333:user/admin-user" in out
    assert "Use the created access key to act as user:admin-user, which is admin-equivalent" in out


def test_create_access_key_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", CREATE_ACCESS_KEY_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-CREATE-ACCESS-KEY" in out
    assert "user:erin -> user:admin-user" in out


SET_DEFAULT_SELF = str(CORPUS_DIR / "105-set-default-version-self" / "scenario.json")
SET_DEFAULT_CONDITIONAL = str(CORPUS_DIR / "112-set-default-version-conditional" / "scenario.json")


def test_set_default_version_text_output(capsys):
    assert main(["analyze", SET_DEFAULT_SELF, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-SET-DEFAULT-POLICY-VERSION" in out
    assert "user:alice -> admin-equivalent" in out
    assert "iam:SetDefaultPolicyVersion on arn:aws:iam::111122223333:policy/dev-policy" in out


def test_set_default_version_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", SET_DEFAULT_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-SET-DEFAULT-POLICY-VERSION" in out
    assert "user:judy -> admin-equivalent" in out


CREATE_LOGIN_PROFILE = str(CORPUS_DIR / "115-create-login-profile" / "scenario.json")
CREATE_LOGIN_PROFILE_CONDITIONAL = str(
    CORPUS_DIR / "121-create-login-profile-conditional" / "scenario.json"
)
UPDATE_LOGIN_PROFILE = str(CORPUS_DIR / "118-update-login-profile" / "scenario.json")


def test_create_login_profile_text_output(capsys):
    assert main(["analyze", CREATE_LOGIN_PROFILE, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-CREATE-LOGIN-PROFILE" in out
    assert "user:alice -> user:admin-user" in out
    assert "iam:CreateLoginProfile on arn:aws:iam::111122223333:user/admin-user" in out


def test_update_login_profile_text_output(capsys):
    assert main(["analyze", UPDATE_LOGIN_PROFILE, "--fail-on-finding"]) == 2
    out = capsys.readouterr().out
    assert "Findings: 1 confirmed, 0 unconfirmed" in out
    assert "HIGH  PE-UPDATE-LOGIN-PROFILE" in out
    assert "user:alice -> user:admin-user" in out
    assert "iam:UpdateLoginProfile on arn:aws:iam::111122223333:user/admin-user" in out


def test_create_login_profile_conditional_output_is_unconfirmed(capsys):
    assert main(["analyze", CREATE_LOGIN_PROFILE_CONDITIONAL, "--fail-on-finding"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0 confirmed, 1 unconfirmed" in out
    assert "UNCONFIRMED  PE-CREATE-LOGIN-PROFILE" in out
    assert "user:alice -> user:admin-user" in out


NEW_RULES = (
    "PE-CREATE-SERVICE-CREDENTIAL",
    "PE-MODIFY-PERMISSIONS-BOUNDARY",
    "PE-PASSROLE-CLOUDFORMATION",
    "PE-PASSROLE-GLUE",
    "PE-PASSROLE-ECS",
    "PE-PASSROLE-SAGEMAKER",
    "PE-PASSROLE-DATA-PIPELINE",
)


def test_list_rules_includes_new_rules(capsys):
    assert main(["list-rules"]) == 0
    out = capsys.readouterr().out
    for rule_id in NEW_RULES:
        assert rule_id in out


def test_analyze_context_flag_confirms_conditional_scenario(capsys):
    assert main(["analyze", CREATE_LOGIN_PROFILE_CONDITIONAL, "--format", "json"]) == 0
    without = json.loads(capsys.readouterr().out)
    assert without["summary"] == {"findings": 0, "unconfirmed": 1}
    assert "context" not in without

    assert (
        main(
            [
                "analyze",
                CREATE_LOGIN_PROFILE_CONDITIONAL,
                "--format",
                "json",
                "--context",
                "aws:PrincipalTag/team=platform",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["summary"] == {"findings": 1, "unconfirmed": 0}
    assert report["context"] == {"aws:PrincipalTag/team": "platform"}
    assert report["findings"][0]["rule"] == "PE-CREATE-LOGIN-PROFILE"


def test_analyze_context_file_confirms_conditional_scenario(tmp_path, capsys):
    context_file = tmp_path / "context.json"
    context_file.write_text(
        json.dumps({"aws:PrincipalTag/team": "platform"}), encoding="utf-8"
    )
    assert (
        main(
            [
                "analyze",
                CREATE_LOGIN_PROFILE_CONDITIONAL,
                "--format",
                "json",
                "--context-file",
                str(context_file),
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["summary"] == {"findings": 1, "unconfirmed": 0}
    assert report["context"] == {"aws:PrincipalTag/team": "platform"}


def test_analyze_cli_context_overrides_context_file(tmp_path, capsys):
    context_file = tmp_path / "context.json"
    context_file.write_text(
        json.dumps({"aws:PrincipalTag/team": "wrong-team", "aws:PrincipalOrgID": "o-1"}),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "analyze",
                CREATE_LOGIN_PROFILE_CONDITIONAL,
                "--format",
                "json",
                "--context-file",
                str(context_file),
                "--context",
                "aws:PrincipalTag/team=platform",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["summary"] == {"findings": 1, "unconfirmed": 0}
    assert report["context"] == {
        "aws:PrincipalTag/team": "platform",
        "aws:PrincipalOrgID": "o-1",
    }


def test_analyze_invalid_context_arguments_return_error(tmp_path, capsys):
    assert main(["analyze", TRUE_POSITIVE, "--context", "missing-equals"]) == 1
    assert "error:" in capsys.readouterr().err
    assert main(["analyze", TRUE_POSITIVE, "--context", "=value"]) == 1
    assert "error:" in capsys.readouterr().err
    assert main(["analyze", TRUE_POSITIVE, "--context-file", "nope.json"]) == 1
    assert "error:" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    assert main(["analyze", TRUE_POSITIVE, "--context-file", str(bad)]) == 1
    assert "error:" in capsys.readouterr().err
