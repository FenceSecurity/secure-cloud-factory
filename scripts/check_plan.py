#!/usr/bin/env python3
"""Evaluate a small, explicit security baseline against terraform show -json.

This is a scoped guardrail, not a complete IAM evaluator or a compliance verdict.
It evaluates final planned values (including unchanged managed resources), walks
child modules, and treats missing/unknown safety settings as failures.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

SUPPORTED_TYPES = frozenset({
    "aws_s3_bucket", "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_ownership_controls", "aws_s3_bucket_versioning",
    "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_policy",
    "aws_s3_bucket_lifecycle_configuration", "aws_vpc", "aws_subnet",
    "aws_route_table", "aws_route_table_association", "aws_default_security_group",
    "aws_cloudtrail", "aws_iam_role", "aws_iam_role_policy",
    "aws_iam_openid_connect_provider",
})
PUBLIC_FLAGS = (
    "block_public_acls", "block_public_policy", "ignore_public_acls",
    "restrict_public_buckets",
)
S3_COMPANIONS = frozenset(kind for kind in SUPPORTED_TYPES if kind.startswith("aws_s3_") and kind != "aws_s3_bucket")
NETWORK_READ = frozenset(action.lower() for action in (
    "ec2:DescribeVpcs", "ec2:DescribeVpcAttribute", "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeAvailabilityZones",
    "ec2:DescribeTags", "ec2:DescribeNetworkAcls",
))
BUCKET_READ = frozenset(action.lower() for action in (
    "s3:GetBucketLocation", "s3:GetBucketTagging", "s3:GetBucketAcl", "s3:GetBucketPolicy",
    "s3:GetBucketPolicyStatus", "s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning",
    "s3:GetEncryptionConfiguration", "s3:GetBucketOwnershipControls", "s3:GetLifecycleConfiguration",
    "s3:GetBucketLogging", "s3:GetBucketWebsite", "s3:GetBucketCORS", "s3:GetReplicationConfiguration",
    "s3:GetAccelerateConfiguration", "s3:GetBucketRequestPayment", "s3:GetBucketObjectLockConfiguration",
))
TRAIL_READ = frozenset(action.lower() for action in (
    "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
    "cloudtrail:ListTags", "cloudtrail:GetInsightSelectors",
))
REGION = r"[a-z]{2}-[a-z]+-[0-9]+"
PROJECT = r"[a-z][a-z0-9-]{2,19}"
PARTITION = r"aws(?:-us-gov|-cn)?"
LAB_BUCKET = re.compile(rf"^arn:{PARTITION}:s3:::{PROJECT}-(?:artifacts|audit)-[0-9]{{12}}-{REGION}$")
STATE_BUCKET = re.compile(rf"^arn:{PARTITION}:s3:::{PROJECT}-tfstate-[0-9]{{12}}-{REGION}$")
TRAIL = re.compile(rf"^arn:{PARTITION}:cloudtrail:{REGION}:[0-9]{{12}}:trail/{PROJECT}-management$")
STATE_KEY = "secure-cloud-factory/lab.tfstate"


def _plan_statement(statement: dict[str, Any]) -> bool:
    """Recognize only this project's read-role statement shapes, fail closed.

    This deliberately supports a subset of IAM. It does not resolve inherited
    policies or infer that a syntactically valid ARN belongs to the operator.
    """
    if statement.get("Effect") == "Deny":
        return True
    if statement.get("Effect") != "Allow" or set(statement) - {"Sid", "Effect", "Action", "Resource", "Condition"}:
        return False
    action_values = _list(statement.get("Action"))
    resource_values = _list(statement.get("Resource"))
    if not action_values or not resource_values or not all(isinstance(item, str) for item in action_values + resource_values):
        return False
    actions = {item.lower() for item in action_values}
    if any("*" in item or "?" in item for item in actions):
        return False
    resources = set(resource_values)
    if actions <= NETWORK_READ:
        region = statement.get("Condition", {}).get("StringEquals", {}).get("aws:RequestedRegion")
        return resources == {"*"} and isinstance(region, str) and re.fullmatch(REGION, region) is not None
    if any("*" in item or "?" in item for item in resources):
        return False
    if actions <= BUCKET_READ:
        return all(LAB_BUCKET.fullmatch(item) for item in resources)
    if actions <= TRAIL_READ:
        return all(TRAIL.fullmatch(item) for item in resources)
    if actions == {"s3:listbucket"}:
        prefixes = _list(statement.get("Condition", {}).get("StringLike", {}).get("s3:prefix"))
        return (all(STATE_BUCKET.fullmatch(item) for item in resources)
                and bool(prefixes) and all(item in {STATE_KEY, STATE_KEY + ".tflock"} for item in prefixes))
    if actions == {"s3:getobject"} and all(item.endswith("/" + STATE_KEY) for item in resources):
        return all(STATE_BUCKET.fullmatch(item.removesuffix("/" + STATE_KEY)) for item in resources)
    if actions <= {"s3:getobject", "s3:putobject", "s3:deleteobject"}:
        suffix = "/" + STATE_KEY + ".tflock"
        return all(item.endswith(suffix) and STATE_BUCKET.fullmatch(item.removesuffix(suffix)) for item in resources)
    return False


def _resources(module: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(module, dict):
        raise ValueError("Each planned module must be an object")
    result: list[dict[str, Any]] = []
    items = module.get("resources", [])
    children = module.get("child_modules", [])
    if not isinstance(items, list) or not isinstance(children, list):
        raise ValueError("Module resources and child_modules must be arrays")
    for resource in items:
        if not isinstance(resource, dict):
            raise ValueError("Each planned resource must be an object")
        if resource.get("mode") == "data":
            continue
        if (resource.get("mode") != "managed"
                or not isinstance(resource.get("values"), dict)
                or not isinstance(resource.get("type"), str)
                or not isinstance(resource.get("address"), str)):
            raise ValueError("Managed resources need mode, type, address and values")
        result.append(resource)
    for child in children:
        result.extend(_resources(child))
    return result


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _policy(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict) or not isinstance(value.get("Statement"), (list, dict)):
        raise ValueError("Policy has no known Statement collection")
    return value


def _statements(value: Any) -> list[dict[str, Any]]:
    statements = _list(_policy(value)["Statement"])
    if not all(isinstance(statement, dict) for statement in statements):
        raise ValueError("Policy statements must be objects")
    return statements


def _https_deny(value: Any, bucket: str) -> bool:
    for statement in _statements(value):
        condition = statement.get("Condition", {})
        if not isinstance(condition, dict) or set(condition) != {"Bool"}:
            continue
        boolean = condition["Bool"]
        if not isinstance(boolean, dict):
            continue
        if set(boolean) not in ({"aws:SecureTransport"}, {"aws:SecureTransport", "aws:PrincipalIsAWSService"}):
            continue
        if any(value not in (False, "false") for value in boolean.values()):
            continue
        principals = statement.get("Principal")
        all_principals = principals == "*" or principals == {"AWS": "*"}
        resources = set(_list(statement.get("Resource")))
        covers_bucket = any(
            {f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"}.issubset(resources)
            for partition in ("aws", "aws-us-gov", "aws-cn")
        )
        if (statement.get("Effect") == "Deny" and all_principals
                and "s3:*" in _list(statement.get("Action")) and covers_bucket):
            return True
    return False


def evaluate(plan: dict[str, Any]) -> dict[str, Any]:
    """Return failures without including sensitive plan values in the report."""
    if not isinstance(plan, dict) or str(plan.get("format_version", "")).split(".")[0] != "1":
        raise ValueError("Expected a Terraform JSON plan with supported format_version 1.x")
    if "planned_values" not in plan or not isinstance(plan["planned_values"], dict):
        raise ValueError("Input must contain planned_values; state JSON is not a plan")
    if "root_module" not in plan["planned_values"]:
        raise ValueError("Plan has no root_module")
    resources = _resources(plan["planned_values"]["root_module"])
    if not resources:
        raise ValueError("No managed resources to assess; teardown needs a separate reviewed workflow")
    failures: list[dict[str, str]] = []
    checks = 0
    known_buckets = {r["values"].get("bucket") for r in resources if r["type"] == "aws_s3_bucket" and isinstance(r["values"].get("bucket"), str)}

    def require(condition: bool, code: str, address: str, reason: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            failures.append({"control": code, "resource": address, "message": reason})

    def companion(kind: str, bucket: str) -> dict[str, Any]:
        found = [r["values"] for r in resources if r["type"] == kind and r["values"].get("bucket") == bucket]
        return found[0] if len(found) == 1 else {}

    for resource in resources:
        kind, values, address = resource["type"], resource["values"], resource["address"]
        require(kind in SUPPORTED_TYPES, "SCF-001", address,
                "Resource type is outside the reviewed low-cost baseline; extend policy and tests before adding it")
        if kind in S3_COMPANIONS:
            require(values.get("bucket") in known_buckets, "SCF-017", address,
                    "S3 companion must attach to a reviewed bucket present in final planned values; orphan/external bucket changes are not supported")
        if kind == "aws_s3_bucket":
            bucket = values.get("bucket")
            require(isinstance(bucket, str) and bool(bucket), "SCF-010", address, "Bucket name must be known in the plan")
            require(values.get("force_destroy") is False, "SCF-011", address, "Automatic object destruction must be disabled")
            if not isinstance(bucket, str) or not bucket:
                continue
            pab = companion("aws_s3_bucket_public_access_block", bucket)
            require(all(pab.get(flag) is True for flag in PUBLIC_FLAGS), "SCF-012", address,
                    "All four bucket Public Access Block settings must be explicitly true")
            ownership = companion("aws_s3_bucket_ownership_controls", bucket).get("rule", [])
            require(isinstance(ownership, list) and len(ownership) == 1 and ownership[0].get("object_ownership") == "BucketOwnerEnforced",
                    "SCF-013", address, "BucketOwnerEnforced ownership must disable ACLs")
            versioning = companion("aws_s3_bucket_versioning", bucket).get("versioning_configuration", [])
            require(isinstance(versioning, list) and len(versioning) == 1 and versioning[0].get("status") == "Enabled",
                    "SCF-014", address, "Versioning must be enabled")
            encryption = companion("aws_s3_bucket_server_side_encryption_configuration", bucket).get("rule", [])
            algorithms = [entry.get("sse_algorithm") for rule in encryption if isinstance(rule, dict)
                          for entry in rule.get("apply_server_side_encryption_by_default", []) if isinstance(entry, dict)] if isinstance(encryption, list) else []
            require(len(algorithms) == 1 and algorithms[0] in {"AES256", "aws:kms", "aws:kms:dsse"},
                    "SCF-015", address, "A known supported default encryption algorithm must be configured")
            try:
                transport = _https_deny(companion("aws_s3_bucket_policy", bucket).get("policy"), bucket)
            except (ValueError, TypeError):
                transport = False
            require(transport, "SCF-016", address, "Bucket policy must deny non-TLS requests across the bucket and all objects")
        elif kind == "aws_subnet":
            require(values.get("map_public_ip_on_launch") is False, "SCF-020", address, "Subnet public IPv4 assignment must be explicitly false")
        elif kind == "aws_default_security_group":
            require(values.get("ingress") == [] and values.get("egress") == [], "SCF-021", address,
                    "Default security group must explicitly have no ingress or egress rules")
        elif kind == "aws_route_table":
            require(values.get("route") == [], "SCF-022", address, "The lab route table may contain only its implicit VPC-local route")
        elif kind == "aws_cloudtrail":
            require(all(values.get(field) is True for field in ("enable_logging", "is_multi_region_trail", "enable_log_file_validation", "include_global_service_events")),
                    "SCF-030", address, "A configured trail must log, cover all regions/global events, and enable integrity digests")
        elif kind == "aws_iam_role":
            try:
                statements = _statements(values.get("assume_role_policy"))
                valid = bool(statements)
                for statement in statements:
                    claim = statement.get("Condition", {}).get("StringEquals", {})
                    subject = claim.get("token.actions.githubusercontent.com:sub", "")
                    principal = statement.get("Principal", {}).get("Federated", "")
                    valid = valid and (
                        statement.get("Effect") == "Allow"
                        and _list(statement.get("Action")) == ["sts:AssumeRoleWithWebIdentity"]
                        and isinstance(principal, str)
                        and principal.endswith(":oidc-provider/token.actions.githubusercontent.com")
                        and claim.get("token.actions.githubusercontent.com:aud") == "sts.amazonaws.com"
                        and isinstance(subject, str) and subject.startswith("repo:")
                        and subject.endswith(":environment:aws-plan") and "*" not in subject and "?" not in subject
                    )
            except (ValueError, TypeError, AttributeError):
                valid = False
            require(valid, "SCF-040", address, "OIDC trust must require exact repo/environment subject and STS audience")
        elif kind == "aws_iam_role_policy":
            try:
                statements = _statements(values.get("policy"))
                valid = bool(statements) and all(_plan_statement(statement) for statement in statements)
            except (ValueError, TypeError, AttributeError):
                valid = False
            require(valid, "SCF-041", address, "Plan-role policy must use reviewed metadata-read actions and exact lab/state scopes; only the known lock object may be written")

    return {
        "schema_version": "1.0",
        "tool": "secure-cloud-factory/plan-policy",
        "source_kind": "synthetic-fixture" if plan.get("fixture") is True else "operator-supplied-terraform-plan",
        "resource_count": len(resources),
        "checks_evaluated": checks,
        "passed": not failures,
        "failures": failures,
        "scope": "Reviewed lab resource types and explicit safety properties; not a comprehensive cloud/IAM assessment",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, help="terraform show -json output; never commit real plan JSON")
    parser.add_argument("--output", type=Path, help="Write a compact report containing addresses and results, not plan values")
    args = parser.parse_args()
    try:
        result = evaluate(json.loads(args.plan.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Cannot evaluate plan: {exc}", file=sys.stderr)
        return 2
    serialized = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")
    print(serialized, end="")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

