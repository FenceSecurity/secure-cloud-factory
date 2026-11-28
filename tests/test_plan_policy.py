from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from scripts.check_plan import evaluate


class PlanPolicyTests(unittest.TestCase):
    def setUp(self):
        fixture = Path(__file__).parent / "fixtures" / "secure-plan.json"
        self.plan = json.loads(fixture.read_text())
        self.resources = self.plan["planned_values"]["root_module"]["resources"]

    def values(self, kind):
        return next(r["values"] for r in self.resources if r["type"] == kind)

    def codes(self):
        return {failure["control"] for failure in evaluate(self.plan)["failures"]}

    def test_secure_baseline_passes_and_stays_synthetic(self):
        report = evaluate(self.plan)
        self.assertTrue(report["passed"])
        self.assertEqual("synthetic-fixture", report["source_kind"])
        self.assertGreater(report["checks_evaluated"], len(self.resources))

    def test_public_access_block_false_is_denied(self):
        self.values("aws_s3_bucket_public_access_block")["block_public_policy"] = False
        self.assertIn("SCF-012", self.codes())

    def test_unknown_public_access_block_is_denied(self):
        del self.values("aws_s3_bucket_public_access_block")["block_public_acls"]
        self.assertIn("SCF-012", self.codes())

    def test_unknown_bucket_name_is_denied(self):
        self.values("aws_s3_bucket")["bucket"] = None
        self.assertIn("SCF-010", self.codes())

    def test_missing_encryption_resource_is_denied(self):
        self.resources[:] = [r for r in self.resources if r["type"] != "aws_s3_bucket_server_side_encryption_configuration"]
        self.assertIn("SCF-015", self.codes())

    def test_encryption_wrong_bucket_cannot_satisfy_policy(self):
        self.values("aws_s3_bucket_server_side_encryption_configuration")["bucket"] = "different-bucket"
        self.assertIn("SCF-015", self.codes())

    def test_duplicate_companion_resource_is_denied(self):
        self.resources.append(copy.deepcopy(next(r for r in self.resources if r["type"] == "aws_s3_bucket_public_access_block")))
        self.assertIn("SCF-012", self.codes())

    def test_suspended_versioning_is_denied(self):
        self.values("aws_s3_bucket_versioning")["versioning_configuration"][0]["status"] = "Suspended"
        self.assertIn("SCF-014", self.codes())

    def test_enabled_acl_ownership_is_denied(self):
        self.values("aws_s3_bucket_ownership_controls")["rule"][0]["object_ownership"] = "ObjectWriter"
        self.assertIn("SCF-013", self.codes())

    def test_force_destroy_is_denied(self):
        self.values("aws_s3_bucket")["force_destroy"] = True
        self.assertIn("SCF-011", self.codes())

    def test_transport_allow_statement_cannot_satisfy_deny(self):
        self.change_bucket_policy("Effect", "Allow")
        self.assertIn("SCF-016", self.codes())

    def change_bucket_policy(self, key, value):
        resource = self.values("aws_s3_bucket_policy")
        policy = json.loads(resource["policy"])
        policy["Statement"][0][key] = value
        resource["policy"] = json.dumps(policy)

    def test_transport_deny_must_cover_objects(self):
        self.change_bucket_policy("Resource", ["arn:aws:s3:::example-synthetic-bucket"])
        self.assertIn("SCF-016", self.codes())

    def test_transport_deny_cannot_be_narrowed_to_one_ip(self):
        self.change_bucket_policy("Condition", {
            "Bool": {"aws:SecureTransport": "false"},
            "IpAddress": {"aws:SourceIp": "192.0.2.1/32"},
        })
        self.assertIn("SCF-016", self.codes())

    def test_transport_deny_must_cover_all_principals(self):
        self.change_bucket_policy("Principal", {"AWS": "arn:aws:iam::000000000000:root"})
        self.assertIn("SCF-016", self.codes())

    def test_malformed_bucket_policy_fails(self):
        self.values("aws_s3_bucket_policy")["policy"] = "broken-json"
        self.assertIn("SCF-016", self.codes())

    def test_public_subnet_is_denied(self):
        self.values("aws_subnet")["map_public_ip_on_launch"] = True
        self.assertIn("SCF-020", self.codes())

    def test_default_egress_is_denied(self):
        self.values("aws_default_security_group")["egress"] = [{"cidr_blocks": ["0.0.0.0/0"]}]
        self.assertIn("SCF-021", self.codes())

    def test_nonlocal_route_is_denied(self):
        self.values("aws_route_table")["route"] = [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-example"}]
        self.assertIn("SCF-022", self.codes())

    def test_unreviewed_costly_resources_and_static_keys_are_denied(self):
        for kind in ["aws_nat_gateway", "aws_instance", "aws_eks_cluster", "aws_iam_access_key"]:
            with self.subTest(kind=kind):
                self.resources.append({"type": kind, "mode": "managed", "address": kind + ".test", "values": {}})
                self.assertIn("SCF-001", self.codes())
                self.resources.pop()

    def test_child_modules_are_evaluated(self):
        self.values("aws_subnet")["map_public_ip_on_launch"] = True
        self.plan["planned_values"]["root_module"] = {"child_modules": [{"resources": self.resources}]}
        self.assertIn("SCF-020", self.codes())

    def test_unchanged_insecure_resources_are_evaluated(self):
        self.plan["resource_changes"] = []
        self.values("aws_subnet")["map_public_ip_on_launch"] = True
        self.assertFalse(evaluate(self.plan)["passed"])

    def test_data_sources_are_not_evaluated_as_managed_resources(self):
        self.resources.append({"type": "aws_iam_policy_document", "mode": "data"})
        self.assertTrue(evaluate(self.plan)["passed"])

    def test_disabled_trail_is_denied(self):
        self.resources.append({"type": "aws_cloudtrail", "mode": "managed", "address": "aws_cloudtrail.test", "values": {
            "enable_logging": False, "is_multi_region_trail": True,
            "enable_log_file_validation": True, "include_global_service_events": True,
        }})
        self.assertIn("SCF-030", self.codes())

    def test_exact_oidc_subject_passes_and_wildcard_fails(self):
        trust = {"Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"},
            "Condition": {"StringEquals": {
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                "token.actions.githubusercontent.com:sub": "repo:example@123/lab@456:environment:aws-plan",
            }},
        }]}
        role = {"type": "aws_iam_role", "mode": "managed", "address": "aws_iam_role.plan", "values": {"assume_role_policy": json.dumps(trust)}}
        self.resources.append(role)
        self.assertTrue(evaluate(self.plan)["passed"])
        trust["Statement"][0]["Condition"]["StringEquals"]["token.actions.githubusercontent.com:sub"] = "repo:*:environment:aws-plan"
        role["values"]["assume_role_policy"] = json.dumps(trust)
        self.assertIn("SCF-040", self.codes())

    def test_wildcard_administrator_policy_is_denied(self):
        self.resources.append({"type": "aws_iam_role_policy", "mode": "managed", "address": "aws_iam_role_policy.bad", "values": {
            "policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        }})
        self.assertIn("SCF-041", self.codes())

    def test_independent_review_reproductions_are_now_blocked(self):
        path = Path(__file__).parents[1] / "examples" / "policy-review-evidence.json"
        for case in json.loads(path.read_text())["cases"]:
            with self.subTest(case=case["name"]):
                self.assertTrue(case["before"]["passed"])
                current = evaluate(case["input"])
                self.assertFalse(current["passed"])
                self.assertIn(case["expected_control"], {f["control"] for f in current["failures"]})

    def add_role_policy(self, statements):
        self.resources.append({"type": "aws_iam_role_policy", "mode": "managed", "address": "aws_iam_role_policy.plan", "values": {
            "policy": json.dumps({"Statement": statements})
        }})

    def test_reviewed_read_actions_and_exact_lock_access_pass(self):
        state = "arn:aws:s3:::fence-security-tfstate-000000000000-us-east-1"
        key = "secure-cloud-factory/lab.tfstate"
        self.add_role_policy([
            {"Effect": "Allow", "Action": ["ec2:DescribeVpcs", "ec2:DescribeSubnets"], "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
            {"Effect": "Allow", "Action": "s3:GetBucketVersioning", "Resource": "arn:aws:s3:::fence-security-artifacts-000000000000-us-east-1"},
            {"Effect": "Allow", "Action": "cloudtrail:GetTrail", "Resource": "arn:aws:cloudtrail:us-east-1:000000000000:trail/fence-security-management"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": state, "Condition": {"StringLike": {"s3:prefix": [key, key + ".tflock"]}}},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": state + "/" + key},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": state + "/" + key + ".tflock"},
        ])
        self.assertTrue(evaluate(self.plan)["passed"])

    def test_lock_write_cannot_target_state_object(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::fence-security-tfstate-000000000000-us-east-1/secure-cloud-factory/lab.tfstate"}])
        self.assertIn("SCF-041", self.codes())

    def test_lock_write_cannot_use_wildcard_resource(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::fence-security-tfstate-000000000000-us-east-1/*"}])
        self.assertIn("SCF-041", self.codes())

    def test_plan_role_cannot_read_application_objects(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::fence-security-artifacts-000000000000-us-east-1/example.txt"}])
        self.assertIn("SCF-041", self.codes())

    def test_state_listing_requires_exact_prefix(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::fence-security-tfstate-000000000000-us-east-1", "Condition": {"StringLike": {"s3:prefix": "*"}}}])
        self.assertIn("SCF-041", self.codes())

    def test_not_resource_cannot_expand_allow(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::unimportant-bucket/*"}])
        self.assertIn("SCF-041", self.codes())

    def test_unbounded_network_metadata_region_is_denied(self):
        self.add_role_policy([{"Effect": "Allow", "Action": "ec2:DescribeVpcs", "Resource": "*"}])
        self.assertIn("SCF-041", self.codes())

    def test_orphan_companion_is_rejected_even_when_flags_look_safe(self):
        self.resources[:] = [r for r in self.resources if r["type"] == "aws_s3_bucket_public_access_block"]
        self.assertIn("SCF-017", self.codes())

    def test_empty_and_malformed_inputs_never_pass(self):
        for invalid in [{}, {"format_version": "2.0"}, {"format_version": "1.2", "planned_values": {"root_module": {}}}]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                evaluate(invalid)


if __name__ == "__main__":
    unittest.main()

