from iam_pe.matching import action_matches, iam_glob


def test_star_matches_anything_including_empty():
    assert iam_glob("*", "")
    assert iam_glob("*", "arn:aws:iam::111122223333:role/lambda-admin")
    assert iam_glob("arn:aws:iam::111122223333:role/*", "arn:aws:iam::111122223333:role/lambda-admin")


def test_pattern_is_anchored():
    assert not iam_glob("arn:aws:s3:::bucket/*", "arn:aws:s3:::other/key")
    assert not iam_glob("iam:PassRole", "iam:PassRoleExtra")


def test_question_mark_matches_exactly_one_character():
    assert iam_glob("iam:PassRol?", "iam:PassRole")
    assert not iam_glob("iam:PassRol?", "iam:PassRoleX")
    assert not iam_glob("iam:PassRol?", "iam:PassRol")


def test_regex_metacharacters_are_literal():
    assert iam_glob("arn:aws:s3:::bucket/a+b(1)[x]", "arn:aws:s3:::bucket/a+b(1)[x]")
    assert not iam_glob("arn:aws:s3:::bucket/a+b", "arn:aws:s3:::bucket/aaab")
    assert not iam_glob("a.b", "axb")


def test_actions_are_case_insensitive():
    assert action_matches("IAM:passrole", "iam:PassRole")
    assert action_matches("lambda:*", "LAMBDA:InvokeFunction")
