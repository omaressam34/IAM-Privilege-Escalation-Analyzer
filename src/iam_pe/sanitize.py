"""Deterministic pseudonymization for snapshots and AWS authorization exports.

The sanitizer is intentionally structure-preserving and deterministic:

- account IDs (12 digits) are replaced with another 12-digit ID;
- IAM entity names (users, roles, groups, policies, functions, instance
  profiles) are replaced with same-length pseudonyms using a fixed per-character
  substitution for letters and digits;
- ARNs keep their partition, service, region, account field position, resource
  type, and path separators while account IDs and entity names are replaced.

A per-character substitution (rather than independent hashes) preserves IAM
wildcard semantics. For example, a policy resource ``role/ci-*`` and a role
named ``ci-deploy`` remain a matching prefix after both are pseudonymized, and
policy variables such as ``${aws:username}`` are left untouched. The same input
name maps to the same pseudonym everywhere, including inside policy documents
and trust policies.

This is pseudonymization, not anonymization: the output preserves structural
relationships and name lengths, and the optional mapping file can restore the
original identifiers. Keep the mapping file local and never commit it.
"""

from __future__ import annotations

import hashlib
import re
import string
from typing import Any

from .loader import SNAPSHOT_SCHEMA

SANITIZE_MAP_SCHEMA = "iam-pe.sanitize-map/v1"
_ACCOUNT_RE = re.compile(r"^\d{12}$")
_VARIABLE_RE = re.compile(r"(\$\{[^}]*\})")
_ARN_RE = re.compile(r"arn:[^\s\"']+")


class SanitizeError(ValueError):
    """Raised when an input document cannot be sanitized."""


def _cycle_map(chars: str, seed: str) -> dict[str, str]:
    ordered = sorted(
        chars,
        key=lambda char: hashlib.sha256(f"{seed}:{char}".encode("utf-8")).hexdigest(),
    )
    return {
        char: ordered[(index + 1) % len(ordered)]
        for index, char in enumerate(ordered)
    }


_CHAR_MAP: dict[str, str] = {}
_CHAR_MAP.update(_cycle_map(string.ascii_uppercase, "iam-pe-sanitize-upper-v1"))
_CHAR_MAP.update(_cycle_map(string.ascii_lowercase, "iam-pe-sanitize-lower-v1"))
_CHAR_MAP.update(_cycle_map(string.digits, "iam-pe-sanitize-digit-v1"))


class Pseudonymizer:
    """Stateful, deterministic mapping of account IDs and names."""

    def __init__(self) -> None:
        self.accounts: dict[str, str] = {}
        self.names: dict[str, str] = {}

    @staticmethod
    def _map_text(text: str) -> str:
        parts = _VARIABLE_RE.split(text)
        out: list[str] = []
        for part in parts:
            if part.startswith("${") and part.endswith("}"):
                out.append(part)
            else:
                out.append("".join(_CHAR_MAP.get(char, char) for char in part))
        return "".join(out)

    def map_account(self, account: str) -> str:
        if not isinstance(account, str) or not _ACCOUNT_RE.fullmatch(account):
            return account
        mapped = "".join(_CHAR_MAP[char] for char in account)
        self.accounts.setdefault(account, mapped)
        return mapped

    def map_name(self, name: str) -> str:
        if not isinstance(name, str) or not name or name == "*":
            return name
        if name.startswith("arn:"):
            return self.map_arn(name)
        mapped = "/".join(self._map_text(part) for part in name.split("/"))
        self.names.setdefault(name, mapped)
        return mapped

    def map_arn(self, value: str) -> str:
        if not isinstance(value, str) or not value.startswith("arn:"):
            return value
        parts = value.split(":", 5)
        if len(parts) != 6:
            return value
        arn, partition, service, region, account, resource = parts
        mapped_account = self.map_account(account)
        mapped_resource = self._map_resource(service, resource)
        return f"{arn}:{partition}:{service}:{region}:{mapped_account}:{mapped_resource}"

    def _map_resource(self, service: str, resource: str) -> str:
        if not resource or resource == "*":
            return resource
        if service == "iam":
            if resource == "root" or resource.startswith("root/") or resource.startswith("root:"):
                return resource
            if "/" in resource:
                resource_type, rest = resource.split("/", 1)
                return f"{resource_type}/{self.map_name(rest)}"
            if ":" in resource:
                resource_type, rest = resource.split(":", 1)
                return f"{resource_type}:{self.map_name(rest)}"
            return self.map_name(resource)
        if service == "lambda" and ":" in resource:
            resource_type, rest = resource.split(":", 1)
            if resource_type in {
                "function",
                "layer",
                "event-source-mapping",
                "code-signing-config",
            }:
                return f"{resource_type}:{self.map_name(rest)}"
        if service in {"s3", "sqs", "sns"}:
            return self.map_name(resource)
        for separator in ("/", ":"):
            if separator in resource:
                resource_type, rest = resource.split(separator, 1)
                if resource_type and resource_type != "*":
                    return f"{resource_type}{separator}{self.map_name(rest)}"
                break
        return self.map_name(resource)

    def sanitize_string(self, value: str) -> str:
        if not isinstance(value, str) or not value:
            return value
        if value.startswith("arn:"):
            return self.map_arn(value)
        if _ACCOUNT_RE.fullmatch(value):
            return self.map_account(value)
        if "arn:" in value:
            value = _ARN_RE.sub(lambda match: self.map_arn(match.group(0)), value)
        value = re.sub(r"(?<!\d)(\d{12})(?!\d)", lambda match: self.map_account(match.group(1)), value)
        return value

    def sanitize_policy(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self.sanitize_policy(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.sanitize_policy(item) for item in value]
        if isinstance(value, str):
            return self.sanitize_string(value)
        return value

    def sanitize_generic(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: self.sanitize_generic(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.sanitize_generic(item) for item in value]
        if isinstance(value, str):
            return self.sanitize_string(value)
        return value

    def mapping(self) -> dict[str, Any]:
        return {
            "schema": SANITIZE_MAP_SCHEMA,
            "accounts": dict(sorted(self.accounts.items())),
            "names": dict(sorted(self.names.items())),
        }


def _sanitize_policy_document(pseudo: Pseudonymizer, value: Any) -> Any:
    return pseudo.sanitize_policy(value)


def _sanitize_managed_policy_entry(pseudo: Pseudonymizer, entry: Any) -> Any:
    if isinstance(entry, dict) and ("versions" in entry or "default_version" in entry):
        out: dict[str, Any] = {}
        for key, value in entry.items():
            if key == "arn" and isinstance(value, str):
                out[key] = pseudo.map_arn(value)
            elif key == "versions" and isinstance(value, dict):
                out[key] = {
                    version_id: _sanitize_policy_document(pseudo, document)
                    for version_id, document in value.items()
                }
            elif key == "default_version":
                out[key] = value
            else:
                out[key] = pseudo.sanitize_generic(value)
        return out
    return _sanitize_policy_document(pseudo, entry)


def _sanitize_inline_policies(pseudo: Pseudonymizer, value: Any) -> Any:
    if not isinstance(value, dict):
        return pseudo.sanitize_generic(value)
    return {
        pseudo.map_name(name) if isinstance(name, str) else name: _sanitize_policy_document(
            pseudo, document
        )
        for name, document in value.items()
    }


def _sanitize_name_list(pseudo: Pseudonymizer, value: Any) -> Any:
    if not isinstance(value, list):
        return pseudo.sanitize_generic(value)
    return [pseudo.map_name(item) if isinstance(item, str) else pseudo.sanitize_generic(item) for item in value]


def _sanitize_principal_definition(pseudo: Pseudonymizer, definition: Any, *, is_user: bool) -> Any:
    if not isinstance(definition, dict):
        return pseudo.sanitize_generic(definition)
    out: dict[str, Any] = {}
    for key, value in definition.items():
        if key == "inline_policies":
            out[key] = _sanitize_inline_policies(pseudo, value)
        elif key == "managed_policies":
            out[key] = _sanitize_name_list(pseudo, value)
        elif key == "groups" and is_user:
            out[key] = _sanitize_name_list(pseudo, value)
        elif key == "boundary":
            out[key] = None if value is None else _sanitize_policy_document(pseudo, value)
        elif key == "trust_policy" and not is_user:
            out[key] = None if value is None else _sanitize_policy_document(pseudo, value)
        elif key == "login_profile" and is_user:
            out[key] = value
        else:
            out[key] = pseudo.sanitize_generic(value)
    return out


def _sanitize_snapshot(data: dict[str, Any], pseudo: Pseudonymizer) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in data.items():
        if key == "schema":
            out[key] = value
        elif key == "name":
            out[key] = pseudo.map_name(value) if isinstance(value, str) else value
        elif key == "account_id":
            out[key] = pseudo.map_account(value) if isinstance(value, str) else value
        elif key == "users" and isinstance(value, dict):
            out[key] = {
                (pseudo.map_name(name) if isinstance(name, str) else name): _sanitize_principal_definition(
                    pseudo, definition, is_user=True
                )
                for name, definition in value.items()
            }
        elif key == "groups" and isinstance(value, dict):
            out[key] = {
                (pseudo.map_name(name) if isinstance(name, str) else name): {
                    inner_key: (
                        _sanitize_inline_policies(pseudo, inner_value)
                        if inner_key == "inline_policies"
                        else _sanitize_name_list(pseudo, inner_value)
                        if inner_key == "managed_policies"
                        else pseudo.sanitize_generic(inner_value)
                    )
                    for inner_key, inner_value in definition.items()
                }
                if isinstance(definition, dict)
                else pseudo.sanitize_generic(definition)
                for name, definition in value.items()
            }
        elif key == "roles" and isinstance(value, dict):
            out[key] = {
                (pseudo.map_name(name) if isinstance(name, str) else name): _sanitize_principal_definition(
                    pseudo, definition, is_user=False
                )
                for name, definition in value.items()
            }
        elif key == "managed_policies" and isinstance(value, dict):
            out[key] = {
                (pseudo.map_name(name) if isinstance(name, str) else name): _sanitize_managed_policy_entry(
                    pseudo, entry
                )
                for name, entry in value.items()
            }
        elif key == "functions" and isinstance(value, dict):
            sanitized_functions: dict[Any, Any] = {}
            for name, definition in value.items():
                mapped_name = pseudo.map_name(name) if isinstance(name, str) else name
                if isinstance(definition, dict):
                    function_out: dict[str, Any] = {}
                    for inner_key, inner_value in definition.items():
                        if inner_key == "role" and isinstance(inner_value, str):
                            function_out[inner_key] = pseudo.map_name(inner_value)
                        elif inner_key == "triggers" and isinstance(inner_value, list):
                            function_out[inner_key] = [
                                pseudo.sanitize_string(item)
                                if isinstance(item, str)
                                else pseudo.sanitize_generic(item)
                                for item in inner_value
                            ]
                        else:
                            function_out[inner_key] = pseudo.sanitize_generic(inner_value)
                    sanitized_functions[mapped_name] = function_out
                else:
                    sanitized_functions[mapped_name] = pseudo.sanitize_generic(definition)
            out[key] = sanitized_functions
        elif key == "instance_profiles" and isinstance(value, dict):
            sanitized_profiles: dict[Any, Any] = {}
            for name, definition in value.items():
                mapped_name = pseudo.map_name(name) if isinstance(name, str) else name
                if isinstance(definition, str):
                    sanitized_profiles[mapped_name] = pseudo.map_name(definition)
                elif isinstance(definition, dict):
                    sanitized_profiles[mapped_name] = {
                        inner_key: pseudo.map_name(inner_value)
                        if inner_key == "role" and isinstance(inner_value, str)
                        else pseudo.sanitize_generic(inner_value)
                        for inner_key, inner_value in definition.items()
                    }
                else:
                    sanitized_profiles[mapped_name] = pseudo.sanitize_generic(definition)
            out[key] = sanitized_profiles
        else:
            out[key] = pseudo.sanitize_generic(value)
    return out


def _sanitize_export_value(pseudo: Pseudonymizer, key: str, value: Any) -> Any:
    if isinstance(value, dict):
        return {
            inner_key: _sanitize_export_value(pseudo, inner_key, inner_value)
            for inner_key, inner_value in value.items()
        }
    if isinstance(value, list):
        if key == "GroupList":
            return [
                pseudo.map_name(item) if isinstance(item, str) else pseudo.sanitize_generic(item)
                for item in value
            ]
        return [
            _sanitize_export_value(pseudo, key, item) if isinstance(item, dict) else pseudo.sanitize_generic(item)
            for item in value
        ]
    if not isinstance(value, str):
        return value
    if key in {"PolicyDocument", "AssumeRolePolicyDocument", "Document"}:
        return pseudo.sanitize_policy(value)
    if key in {
        "UserName",
        "RoleName",
        "GroupName",
        "PolicyName",
        "InstanceProfileName",
    }:
        return pseudo.map_name(value)
    if key in {"Arn", "PolicyArn", "PermissionsBoundaryArn"}:
        return pseudo.map_arn(value)
    if key == "Path":
        return pseudo.map_name(value)
    return pseudo.sanitize_string(value)


def _sanitize_export(data: dict[str, Any], pseudo: Pseudonymizer) -> dict[str, Any]:
    return {
        key: _sanitize_export_value(pseudo, key, value)
        for key, value in data.items()
    }


def sanitize_document(data: Any) -> tuple[Any, dict[str, Any]]:
    """Return a pseudonymized copy of a snapshot or AWS authorization export.

    The input may be an ``iam-pe.snapshot/v1`` object, an AWS
    ``get-account-authorization-details`` object, or a list of export pages.
    The second return value is the local mapping document.
    """
    pseudo = Pseudonymizer()
    if isinstance(data, dict) and data.get("schema") == SNAPSHOT_SCHEMA:
        sanitized: Any = _sanitize_snapshot(data, pseudo)
    elif isinstance(data, dict):
        sanitized = _sanitize_export(data, pseudo)
    elif isinstance(data, list):
        if not data or not all(isinstance(item, dict) for item in data):
            raise SanitizeError(
                "input must be a snapshot object, an AWS export object, or a non-empty list of export page objects"
            )
        sanitized = [_sanitize_export(item, pseudo) for item in data]
    else:
        raise SanitizeError(
            "input must be a snapshot object, an AWS export object, or a non-empty list of export page objects"
        )
    return sanitized, pseudo.mapping()
