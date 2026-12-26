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
    for operator in ("BinaryEquals", "StringEqualsIgnoreCase", "ForAnyValue:BinaryEquals"):
        condition = {operator: {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci-deploy"}}
        assert evaluate_condition(condition, FULL_CONTEXT).truth is Truth.UNKNOWN


def test_unknown_operator_is_reported_in_summary():
    outcome = evaluate_condition({"BinaryEquals": {"aws:SourceIp": "10.0.0.0/8"}}, {})
    assert outcome.truth is Truth.UNKNOWN
    assert "BinaryEquals" in outcome.summary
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


def test_principal_org_id_and_mfa_context_values():
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    org = {"StringEquals": {"aws:PrincipalOrgID": "o-example123"}}
    ctx = {"aws:MultiFactorAuthPresent": True, "aws:PrincipalOrgID": "o-example123"}
    assert evaluate_condition(mfa, ctx).truth is Truth.TRUE
    assert evaluate_condition(mfa, {"aws:MultiFactorAuthPresent": "false"}).truth is Truth.FALSE
    assert evaluate_condition(org, ctx).truth is Truth.TRUE
    assert evaluate_condition(org, {}).truth is Truth.UNKNOWN


def test_if_exists_missing_key():
    condition = {"StringEqualsIfExists": {"aws:PrincipalTag/team": "platform"}}
    # Partial context: cannot know whether the request carries the key.
    assert evaluate_condition(condition, {}).truth is Truth.UNKNOWN
    # Complete context: the key is absent, so IfExists makes the condition true.
    assert evaluate_condition(condition, {}, missing_is_false=True).truth is Truth.TRUE
    # Present and matching / not matching.
    assert evaluate_condition(condition, {"aws:PrincipalTag/team": "platform"}).truth is Truth.TRUE
    assert evaluate_condition(condition, {"aws:PrincipalTag/team": "payments"}).truth is Truth.FALSE


def test_for_any_value_and_for_all_values():
    any_allowed = {"ForAnyValue:StringEquals": {"aws:TagKeys": ["env", "team"]}}
    all_allowed = {"ForAllValues:StringEquals": {"aws:TagKeys": ["env", "team"]}}
    assert evaluate_condition(any_allowed, {"aws:TagKeys": ["owner", "team"]}).truth is Truth.TRUE
    assert evaluate_condition(any_allowed, {"aws:TagKeys": ["owner", "cost"]}).truth is Truth.FALSE
    assert evaluate_condition(all_allowed, {"aws:TagKeys": ["env", "team"]}).truth is Truth.TRUE
    assert evaluate_condition(all_allowed, {"aws:TagKeys": ["env", "owner"]}).truth is Truth.FALSE
    # Missing key in a partial context is unknown; in a complete context
    # ForAllValues is vacuously true and ForAnyValue is false.
    assert evaluate_condition(any_allowed, {}).truth is Truth.UNKNOWN
    assert evaluate_condition(all_allowed, {}).truth is Truth.UNKNOWN
    assert evaluate_condition(any_allowed, {}, missing_is_false=True).truth is Truth.FALSE
    assert evaluate_condition(all_allowed, {}, missing_is_false=True).truth is Truth.TRUE


def test_for_all_values_with_negated_operator():
    condition = {"ForAllValues:StringNotEquals": {"aws:TagKeys": ["admin", "root"]}}
    assert evaluate_condition(condition, {"aws:TagKeys": ["env", "team"]}).truth is Truth.TRUE
    assert evaluate_condition(condition, {"aws:TagKeys": ["env", "root"]}).truth is Truth.FALSE


def test_if_exists_combined_with_set_operator():
    condition = {"ForAnyValue:StringLikeIfExists": {"aws:PrincipalArn": ["arn:aws:iam::999988887777:role/ci-*"]}}
    assert evaluate_condition(condition, {}).truth is Truth.UNKNOWN
    assert evaluate_condition(condition, {}, missing_is_false=True).truth is Truth.TRUE
    assert evaluate_condition(condition, {"aws:PrincipalArn": ["arn:aws:iam::999988887777:user/x"]}).truth is Truth.FALSE


def test_numeric_operators():
    assert evaluate_condition({"NumericEquals": {"s3:max-keys": "10"}}, {"s3:max-keys": 10}).truth is Truth.TRUE
    assert evaluate_condition({"NumericEquals": {"s3:max-keys": 10}}, {"s3:max-keys": "10"}).truth is Truth.TRUE
    assert evaluate_condition({"NumericNotEquals": {"s3:max-keys": "10"}}, {"s3:max-keys": "11"}).truth is Truth.TRUE
    assert evaluate_condition({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}}, {"aws:MultiFactorAuthAge": "1200"}).truth is Truth.TRUE
    assert evaluate_condition({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}}, {"aws:MultiFactorAuthAge": "7200"}).truth is Truth.FALSE
    assert evaluate_condition({"NumericGreaterThanEquals": {"k": "2.5"}}, {"k": "2.5"}).truth is Truth.TRUE
    assert evaluate_condition({"NumericLessThanEquals": {"k": "2.5"}}, {"k": "2.6"}).truth is Truth.FALSE
    # Unparseable numbers cannot be decided.
    assert evaluate_condition({"NumericEquals": {"k": "ten"}}, {"k": "10"}).truth is Truth.UNKNOWN
    assert evaluate_condition({"NumericEquals": {"k": "10"}}, {"k": "n/a"}).truth is Truth.UNKNOWN


def test_date_operators():
    iso = {"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T00:00:00Z"}}
    assert evaluate_condition(iso, {"aws:CurrentTime": "2026-06-01T12:00:00Z"}).truth is Truth.TRUE
    assert evaluate_condition(iso, {"aws:CurrentTime": "2025-12-31T23:59:59Z"}).truth is Truth.FALSE
    epoch = {"DateLessThanEquals": {"aws:CurrentTime": "1767225600"}}
    assert evaluate_condition(epoch, {"aws:CurrentTime": "2026-01-01T00:00:00Z"}).truth is Truth.TRUE
    assert evaluate_condition({"DateEquals": {"aws:CurrentTime": "2026-01-01"}}, {"aws:CurrentTime": "2026-01-01T00:00:00Z"}).truth is Truth.TRUE
    assert evaluate_condition({"DateNotEquals": {"aws:CurrentTime": "2026-01-01"}}, {"aws:CurrentTime": "2026-01-02"}).truth is Truth.TRUE
    assert evaluate_condition(iso, {"aws:CurrentTime": "not-a-date"}).truth is Truth.UNKNOWN


def test_ip_address_operators():
    ipv4 = {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8", "192.168.0.0/16"]}}
    assert evaluate_condition(ipv4, {"aws:SourceIp": "10.2.3.4"}).truth is Truth.TRUE
    assert evaluate_condition(ipv4, {"aws:SourceIp": "203.0.113.9"}).truth is Truth.FALSE
    negated = {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
    assert evaluate_condition(negated, {"aws:SourceIp": "203.0.113.9"}).truth is Truth.TRUE
    assert evaluate_condition(negated, {"aws:SourceIp": "10.1.2.3"}).truth is Truth.FALSE
    ipv6 = {"IpAddress": {"aws:SourceIp": "2001:db8::/32"}}
    assert evaluate_condition(ipv6, {"aws:SourceIp": "2001:db8::1"}).truth is Truth.TRUE
    assert evaluate_condition(ipv4, {"aws:SourceIp": "not-an-ip"}).truth is Truth.UNKNOWN
    assert evaluate_condition({"IpAddress": {"aws:SourceIp": "not-a-cidr"}}, {"aws:SourceIp": "10.0.0.1"}).truth is Truth.UNKNOWN
