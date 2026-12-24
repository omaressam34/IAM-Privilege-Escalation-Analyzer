from iam_pe.conditions import Truth, evaluate_condition

FULL_CONTEXT = {
    "aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-deploy",
    "aws:PrincipalAccount": "999988887777",
    "aws:SecureTransport": "true",
    "aws:MultiFactorAuthPresent": "false",
}


def test_no_condition_is_true():
    assert evaluate_condition(None, {}).truth is Truth.TRUE
    assert evaluate_condition({}, {}).truth is Truth.TRUE


def test_string_equals_match_and_mismatch():
    condition = {"StringEquals": {"aws:PrincipalAccount": "999988887777"}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE
    assert evaluate_condition(condition, {"aws:PrincipalAccount": "111122223333"}).truth is Truth.FALSE


def test_string_equals_negative_values():
    condition = {"StringEquals": {"aws:PrincipalAccount": ["111122223333", "999988887777"]}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE


def test_string_equals_is_case_sensitive():
    condition = {"StringEquals": {"aws:PrincipalAccount": "ABC"}}
    assert evaluate_condition(condition, {"aws:PrincipalAccount": "abc"}).truth is Truth.FALSE


def test_missing_key_is_unknown_by_default_and_false_in_complete_context():
    condition = {"StringEquals": {"aws:PrincipalAccount": "999988887777"}}
    outcome = evaluate_condition(condition, {})
    assert outcome.truth is Truth.UNKNOWN
    assert "StringEquals" in outcome.summary
    assert evaluate_condition(condition, {}, missing_is_false=True).truth is Truth.FALSE


def test_condition_keys_are_case_insensitive():
    condition = {"StringEquals": {"AWS:principalaccount": "999988887777"}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE


def test_string_not_equals():
    condition = {"StringNotEquals": {"aws:PrincipalAccount": ["111122223333", "444455556666"]}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE
    assert evaluate_condition(condition, {"aws:PrincipalAccount": "111122223333"}).truth is Truth.FALSE


def test_string_like_and_not_like():
    like = {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-*"}}
    assert evaluate_condition(like, FULL_CONTEXT).truth is Truth.TRUE
    assert evaluate_condition(like, {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/app"}).truth is Truth.FALSE

    not_like = {"StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-*"}}
    assert evaluate_condition(not_like, FULL_CONTEXT).truth is Truth.FALSE
    assert evaluate_condition(not_like, {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/app"}).truth is Truth.TRUE


def test_string_like_question_mark_and_case_sensitivity():
    condition = {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-?eploy"}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE
    upper = {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/CI-*"}}
    assert evaluate_condition(upper, FULL_CONTEXT).truth is Truth.FALSE


def test_arn_like_and_arn_equals():
    pattern = {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/ci-*"}}
    assert evaluate_condition(pattern, FULL_CONTEXT).truth is Truth.TRUE
    exact = {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-deploy"}}
    assert evaluate_condition(exact, FULL_CONTEXT).truth is Truth.TRUE
    assert evaluate_condition(exact, {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-other"}).truth is Truth.FALSE


def test_bool_operator():
    condition = {"Bool": {"aws:SecureTransport": "true"}}
    assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.TRUE
    assert evaluate_condition({"Bool": {"aws:SecureTransport": False}}, FULL_CONTEXT).truth is Truth.FALSE
    assert evaluate_condition({"Bool": {"aws:MultiFactorAuthPresent": True}}, FULL_CONTEXT).truth is Truth.FALSE


def test_null_operator_checks_presence():
    absent = {"Null": {"sts:ExternalId": "true"}}
    assert evaluate_condition(absent, {"sts:ExternalId": "x"}, missing_is_false=True).truth is Truth.FALSE
    assert evaluate_condition(absent, {}, missing_is_false=True).truth is Truth.TRUE
    present = {"Null": {"sts:ExternalId": "false"}}
    assert evaluate_condition(present, {"sts:ExternalId": "x"}, missing_is_false=True).truth is Truth.TRUE
    assert evaluate_condition(present, {}, missing_is_false=True).truth is Truth.FALSE
    # Without a complete request context, presence cannot be decided.
    assert evaluate_condition(present, {}).truth is Truth.UNKNOWN


def test_unsupported_operators_are_unknown():
    for operator in ("StringEqualsIfExists", "ForAnyValue:StringEquals", "ForAllValues:StringLike", "IpAddress"):
        condition = {operator: {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-deploy"}}
        assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.UNKNOWN
        assert evaluate_condition(condition, {}) is not None


def test_unknown_operator_is_reported_in_summary():
    outcome = evaluate_condition({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {})
    assert outcome.truth is Truth.UNKNOWN
    assert "IpAddress" in outcome.summary
    assert "unsupported" in outcome.summary


def test_blocks_are_and_combined_and_false_dominates_unknown():
    mixed = {
        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
        "StringEquals": {"aws:PrincipalAccount": "111122223333"},
    }
    # Unsupported operator AND a false comparison: the whole block is definitely false.
    assert evaluate_condition(mixed, FULL_CONTEXT).truth is Truth.FALSE
    # Unsupported operator AND a true comparison: unknown.
    matching = {
        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
        "StringEquals": {"aws:PrincipalAccount": "999988887777"},
    }
    assert evaluate_condition(matching, FULL_CONTEXT).truth is Truth.UNKNOWN


def test_unknown_value_in_context_still_unknown_with_complete_context():
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-example123"}}
    assert evaluate_condition(condition, FULL_CONTEXT, missing_is_false=True).truth is Truth.FALSE
    assert evaluate_condition(condition, {**FULL_CONTEXT, "aws:PrincipalOrgID": "o-example123"}).truth is Truth.TRUE
