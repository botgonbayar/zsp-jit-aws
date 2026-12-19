import importlib.util
import json
import os
import pathlib
import sys
import types
import unittest
from unittest.mock import MagicMock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_handler(subdir: str, env: dict, clients: dict):
    """Load a Lambda handler module with mocked boto3 clients and env vars."""
    for key, val in env.items():
        os.environ[key] = val

    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda service_name, **kwargs: clients[service_name]

    class FakeClientError(Exception):
        def __init__(self, code: str):
            super().__init__(code)
            self.response = {"Error": {"Code": code}}

    fake_botocore = types.ModuleType("botocore")
    fake_botocore_exc = types.ModuleType("botocore.exceptions")
    fake_botocore_exc.ClientError = FakeClientError
    fake_botocore.exceptions = fake_botocore_exc

    sys.modules["boto3"] = fake_boto3
    sys.modules["botocore"] = fake_botocore
    sys.modules["botocore.exceptions"] = fake_botocore_exc

    module_path = ROOT / "src" / subdir / "handler.py"
    spec = importlib.util.spec_from_file_location(f"{subdir}_handler", module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, FakeClientError


class TestJitElevate(unittest.TestCase):
    def setUp(self):
        self.iam = MagicMock()
        self.ddb = MagicMock()
        self.scheduler = MagicMock()
        self.env = {
            "TARGET_ROLE_ARN": "arn:aws:iam::111122223333:role/zsp-jit-elevated-role",
            "DDB_TABLE_NAME": "zsp_jit_audit_ledger",
            "REVOKE_LAMBDA_ARN": "arn:aws:lambda:us-east-2:111122223333:function:zsp-jit-revoke",
            "SCHEDULER_ROLE_ARN": "arn:aws:iam::111122223333:role/zsp-scheduler-revoke-invoker-role",
            "SCHEDULE_GROUP_NAME": "zsp-jit-revocations",
            "MAX_DURATION_MINUTES": "60",
        }
        self.mod, _ = load_handler(
            "jit_elevate",
            self.env,
            {"iam": self.iam, "dynamodb": self.ddb, "scheduler": self.scheduler},
        )

    def test_sod_blocks_self_approval(self):
        resp = self.mod.lambda_handler(
            {
                "requester_github_actor": "cloud-sec-eng",
                "approver_github_actor": "cloud-sec-eng",
                "requester_arn": "arn:aws:iam::111122223333:user/cloud-sec-eng",
                "duration_minutes": 15,
                "ticket_id": "SEC-TEST-01",
                "justification": "SoD Bypass Verification",
            },
            None,
        )
        self.assertEqual(resp["statusCode"], 403)
        self.assertIn("DENIED_SOD", resp["body"])
        self.iam.update_assume_role_policy.assert_not_called()

    def test_duration_cap_enforced(self):
        resp = self.mod.lambda_handler(
            {
                "requester_github_actor": "alice",
                "approver_github_actor": "bob",
                "requester_arn": "arn:aws:iam::111122223333:user/alice",
                "duration_minutes": 120,
                "ticket_id": "INC-100",
                "justification": "Over cap test",
            },
            None,
        )
        self.assertEqual(resp["statusCode"], 400)
        self.iam.update_assume_role_policy.assert_not_called()

    def test_sts_assumed_role_arn_normalized_and_elevated(self):
        raw_arn = "arn:aws:sts::111122223333:assumed-role/AccountFullAccessRole/session-123"
        resp = self.mod.lambda_handler(
            {
                "requester_github_actor": "alice",
                "approver_github_actor": "bob",
                "requester_arn": raw_arn,
                "duration_minutes": 15,
                "ticket_id": "INC-200",
                "justification": "Emergency read-only triage",
            },
            None,
        )
        self.assertEqual(resp["statusCode"], 200)
        self.iam.update_assume_role_policy.assert_called_once()
        policy_doc = json.loads(
            self.iam.update_assume_role_policy.call_args.kwargs["PolicyDocument"]
        )
        stmt = policy_doc["Statement"][0]
        self.assertEqual(
            stmt["Principal"]["AWS"],
            "arn:aws:iam::111122223333:root",
        )
        self.assertEqual(
            stmt["Condition"]["ArnLike"]["aws:PrincipalArn"],
            [
                "arn:aws:iam::111122223333:role/AccountFullAccessRole",
                "arn:aws:iam::111122223333:role/*/AccountFullAccessRole",
            ],
        )
        self.ddb.put_item.assert_called_once()
        self.scheduler.create_schedule.assert_called_once()


class TestJitRevoke(unittest.TestCase):
    def test_revoke_locks_trust_and_invalidates_active_sessions(self):
        iam = MagicMock()
        ddb = MagicMock()
        ddb.get_item.return_value = {
            "Item": {
                "requester_arn": {"S": "arn:aws:iam::111122223333:user/alice"},
                "approver_id": {"S": "bob"},
                "ticket_id": {"S": "INC-200"},
                "schedule_name": {"S": "revoke-jit-abc123"},
            }
        }
        scheduler = MagicMock()
        mod, _ = load_handler(
            "jit_revoke",
            {
                "TARGET_ROLE_ARN": "arn:aws:iam::111122223333:role/zsp-jit-elevated-role",
                "DDB_TABLE_NAME": "zsp_jit_audit_ledger",
                "SCHEDULE_GROUP_NAME": "zsp-jit-revocations",
            },
            {"iam": iam, "dynamodb": ddb, "scheduler": scheduler},
        )
        resp = mod.lambda_handler({"request_id": "jit-abc123"}, None)
        self.assertEqual(resp["statusCode"], 200)

        trust = json.loads(iam.update_assume_role_policy.call_args.kwargs["PolicyDocument"])
        self.assertEqual(trust["Statement"][0]["Effect"], "Deny")

        revoke_pol = json.loads(iam.put_role_policy.call_args.kwargs["PolicyDocument"])
        self.assertEqual(revoke_pol["Statement"][0]["Sid"], "AWSRevokeOlderSessions")
        self.assertIn("aws:TokenIssueTime", revoke_pol["Statement"][0]["Condition"]["DateLessThan"])

        ddb.update_item.assert_called_once()
        scheduler.delete_schedule.assert_called_once()


class TestJitSweeper(unittest.TestCase):
    def test_sweeper_invokes_revoke_for_expired_items(self):
        ddb = MagicMock()
        ddb.query.return_value = {
            "Items": [
                {
                    "request_id": {"S": "test-sweeper-expired-001"},
                    "schedule_name": {"S": "revoke-test-001"},
                    "requester_arn": {"S": "arn:aws:iam::111122223333:user/alice"},
                    "ticket_id": {"S": "INC-999"},
                }
            ]
        }
        lam = MagicMock()
        mod, _ = load_handler(
            "jit_sweeper",
            {
                "DDB_TABLE_NAME": "zsp_jit_audit_ledger",
                "REVOKE_LAMBDA_ARN": "arn:aws:lambda:us-east-2:111122223333:function:zsp-jit-revoke",
            },
            {"dynamodb": ddb, "lambda": lam},
        )
        resp = mod.lambda_handler({}, None)
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["swept_count"], 1)
        self.assertEqual(body["revoked_request_ids"], ["test-sweeper-expired-001"])
        lam.invoke.assert_called_once()


if __name__ == "__main__":
    unittest.main()
