import contextlib
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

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
    # Lambda loads sibling modules from the root of its deployment archive.
    with patch.object(sys, "path", [str(module_path.parent), *sys.path]):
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
            "GITHUB_REPOSITORY": "botgonbayar/zsp-jit-aws",
        }
        self.mod, self.client_error = load_handler(
            "jit_elevate",
            self.env,
            {"iam": self.iam, "dynamodb": self.ddb, "scheduler": self.scheduler},
        )
        self.request = {
            "requester_github_actor": "alice",
            "approver_github_actor": "bob",
            "github_run_id": "12345",
            "requester_arn": "arn:aws:sts::111122223333:assumed-role/AccountFullAccessRole/session-123",
            "duration_minutes": 15,
            "ticket_id": "INC-200",
            "justification": "Emergency read-only triage",
        }
        self.approval = self.mod.approval
        self.rule = {
            "type": "required_reviewers", "prevent_self_review": True,
            "reviewers": [{"type": "User", "reviewer": {"id": 20}}],
        }
        self.environment = {"id": 7, "name": "jit-approvals", "protection_rules": [self.rule]}
        self.run = {
            "id": 12345, "status": "in_progress", "head_branch": "main",
            "run_attempt": 1, "path": ".github/workflows/jit-request.yml",
            "event": "workflow_dispatch", "actor": {"login": "alice", "id": 10, "type": "User"},
        }
        self.review = {
            "state": "approved", "environments": [{"id": 7, "name": "jit-approvals"}],
            "user": {"login": "bob", "id": 20, "type": "User"},
        }
        self.job = {"name": f"JIT {self.approval.request_digest(self.request)}", "status": "in_progress"}
        self.responses = {
            "environments/jit-approvals": self.environment,
            "actions/runs/12345": self.run,
            "actions/runs/12345/approvals": [self.review],
            "actions/runs/12345/jobs": {"jobs": [self.job]},
        }
        # No test can send a request to GitHub.
        self.connection = self.enterContext(
            patch.object(self.approval.http.client, "HTTPSConnection")
        ).return_value
        self.connection.getresponse.side_effect = self.github_response

    def github_response(self):
        method, path = self.connection.request.call_args.args
        self.assertEqual(method, "GET")
        prefix = "/repos/botgonbayar/zsp-jit-aws/"
        self.assertTrue(path.startswith(prefix))
        body = self.responses[path.removeprefix(prefix)]
        return MagicMock(status=200, read=lambda: json.dumps(body).encode())

    def assert_denied(self, event):
        result = self.mod.lambda_handler(event, None)
        self.assertEqual(result["statusCode"], 403)
        self.assertFalse(self.iam.mock_calls)
        self.assertFalse(self.ddb.mock_calls)
        self.assertFalse(self.scheduler.mock_calls)

    def test_missing_identity_cannot_authorize_a_grant(self):
        for key in ("requester_github_actor", "approver_github_actor"):
            for value in (None, "", "  ", False, [], {}):
                with self.subTest(key=key, value=value):
                    self.assert_denied({**self.request, key: value})
            event = self.request.copy()
            del event[key]
            self.assert_denied(event)

    def test_self_approval_ignores_whitespace_and_case(self):
        self.assert_denied({**self.request, "approver_github_actor": "  ALIce "})

    def test_two_names_without_a_valid_run_cannot_authorize_a_grant(self):
        for value in ("", None, "direct-invocation", "12345/other"):
            with self.subTest(value=value):
                self.assert_denied({**self.request, "github_run_id": value})
        self.connection.request.assert_not_called()

    def test_no_environment_or_unavailable_api_fails_closed(self):
        for status in (403, 404, 429, 500):
            with self.subTest(status=status):
                self.connection.getresponse.side_effect = [MagicMock(status=status)]
                self.assert_denied(self.request)
        self.connection.getresponse.side_effect = TimeoutError()
        self.assert_denied(self.request)
        self.connection.getresponse.side_effect = [MagicMock(status=200, read=lambda: b"not JSON")]
        self.assert_denied(self.request)

    def test_reviewer_configuration_is_required(self):
        for rules in ([], [dict(self.rule, reviewers=[])],
                      [dict(self.rule, prevent_self_review=False)],
                      [dict(self.rule, reviewers=[{"type": "Team", "reviewer": {"id": 20}}])]):
            with self.subTest(rules=rules):
                self.environment["protection_rules"] = rules
                self.assert_denied(self.request)

    def test_wrong_missing_or_ambiguous_review_is_denied(self):
        for reviews in (
            [], [self.review, self.review], [dict(self.review, state="rejected")],
            [dict(self.review, environments=[{"name": "other", "id": 7}])],
            [dict(self.review, environments=[{"name": "jit-approvals", "id": 6}])],
            [dict(self.review, user={"login": "bob", "id": 21, "type": "User"})],
            [dict(self.review, user={"login": "bob", "id": 20, "type": "Bot"})],
            [{}],
        ):
            with self.subTest(reviews=reviews):
                self.responses["actions/runs/12345/approvals"] = reviews
                self.assert_denied(self.request)

    def test_matching_user_ids_denied_even_when_names_differ(self):
        self.run["actor"]["id"] = 20
        self.assert_denied(self.request)

    def test_approval_must_be_for_the_original_active_dispatch(self):
        for change in ({"head_branch": "dev"}, {"id": 77}, {"run_attempt": 2},
                       {"event": "push"}, {"path": ".github/workflows/other.yml"},
                       {"status": "completed"}):
            with self.subTest(change=change), patch.dict(self.run, change):
                self.assert_denied(self.request)
        self.job["status"] = "completed"
        self.assert_denied(self.request)

    def test_forged_identities_or_changed_request_are_denied(self):
        for key, value in (
            ("approver_github_actor", "mallory"), ("approver_github_actor", "github-environment-approved"),
            ("requester_github_actor", "mallory"), ("duration_minutes", 60),
            ("requester_arn", "arn:aws:iam::111122223333:user/mallory"),
            ("target_role_arn", "arn:aws:iam::111122223333:role/another-role"),
            ("justification", "Different operation"), ("ticket_id", "INC-201"),
        ):
            with self.subTest(key=key, value=value):
                self.assert_denied({**self.request, key: value})

    def test_replay_is_stopped_before_iam_or_scheduler(self):
        self.ddb.put_item.side_effect = self.client_error("ConditionalCheckFailedException")
        result = self.mod.lambda_handler(self.request, None)
        self.assertEqual(result["statusCode"], 403)
        write = self.ddb.put_item.call_args.kwargs
        self.assertEqual(write["ConditionExpression"], "attribute_not_exists(request_id)")
        self.assertEqual(write["Item"]["request_id"], {"S": "jit-gh-12345"})
        self.assertFalse(self.iam.mock_calls)
        self.assertFalse(self.scheduler.mock_calls)
        self.ddb.update_item.assert_not_called()

    def test_failed_schedule_does_not_open_trust(self):
        self.scheduler.create_schedule.side_effect = self.client_error("AccessDenied")
        with self.assertRaises(self.client_error):
            self.mod.lambda_handler(self.request, None)
        self.assertFalse(self.iam.mock_calls)
        self.ddb.update_item.assert_not_called()

    def test_failed_ledger_write_does_not_open_trust(self):
        for write in (self.ddb.put_item, self.ddb.update_item):
            with self.subTest(write=write), patch.object(
                write, "side_effect", self.client_error("ProvisionedThroughputExceededException")
            ):
                with self.assertRaises(self.client_error):
                    self.mod.lambda_handler(self.request, None)
                self.assertFalse(self.iam.mock_calls)

    def workflow_environment(self):
        directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        event_path = directory / "event.json"
        inputs = {key: str(self.request[key]) for key in (
            "requester_arn", "duration_minutes", "ticket_id", "justification"
        )}
        # Even an extra input must never supply the reviewer's identity.
        inputs["approver_github_actor"] = "mallory"
        event_path.write_text(json.dumps({"inputs": inputs}))
        self.enterContext(patch.dict(os.environ, {
            "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_PATH": str(event_path), "GITHUB_OUTPUT": str(directory / "output"),
            "GITHUB_ACTOR": "alice", "GITHUB_RUN_ID": "12345",
        }))
        return directory

    def test_workflow_and_lambda_agree_on_approved_request(self):
        directory = self.workflow_environment()
        with patch.dict(os.environ, {"GH_TOKEN": "workflow-only"}):
            self.approval.workflow_step("prepare")
            output = (directory / "output").read_text().strip()
            self.assertRegex(output, "^digest=[0-9a-f]{64}$")
            self.job["name"] = "JIT " + output.removeprefix("digest=")
            with contextlib.redirect_stdout(io.StringIO()) as payload:
                self.approval.workflow_step("verify")
        event = json.loads(payload.getvalue())
        self.assertEqual(event, self.request)
        # Lambda makes its own checks, independently of the runner's token.
        with patch.dict(os.environ, {"GH_TOKEN": ""}):
            self.assertEqual(self.mod.lambda_handler(event, None)["statusCode"], 200)
        self.assertNotIn("Authorization", self.connection.request.call_args.kwargs["headers"])
        self.assertEqual(self.connection.request.call_count, 9)

    def test_lambda_rechecks_reviewer_after_workflow_releases_job(self):
        self.workflow_environment()
        with contextlib.redirect_stdout(io.StringIO()) as payload:
            self.approval.workflow_step("verify")
        self.rule["reviewers"] = []
        self.assert_denied(json.loads(payload.getvalue()))

    def test_repository_must_come_from_deployment_configuration(self):
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": ""}):
            self.assert_denied({**self.request, "github_repository": "botgonbayar/zsp-jit-aws"})
        self.connection.request.assert_not_called()

    def test_prepare_blocks_unprotected_environment_before_creating_output(self):
        directory = self.workflow_environment()
        self.environment["protection_rules"] = []
        with self.assertRaises(self.approval.ApprovalError):
            self.approval.workflow_step("prepare")
        self.assertFalse((directory / "output").exists())

    def test_workflow_rejects_unreviewed_or_modified_request(self):
        directory = self.workflow_environment()
        self.approval.workflow_step("prepare")
        with patch.dict(self.responses, {"actions/runs/12345/approvals": []}):
            with self.assertRaises(self.approval.ApprovalError):
                self.approval.workflow_step("verify")
        path = directory / "event.json"
        event = json.loads(path.read_text())
        for duration in ('15"; exit 0; #', "61", "30"):
            with self.subTest(duration=duration):
                event["inputs"]["duration_minutes"] = duration
                path.write_text(json.dumps(event))
                with self.assertRaises(self.approval.ApprovalError):
                    self.approval.workflow_step("verify")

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
        resp = self.mod.lambda_handler(self.request, None)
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
        item = self.ddb.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["requester_github_id"], {"N": "10"})
        self.assertEqual(item["approver_github_id"], {"N": "20"})
        self.assertEqual(item["approver_id"], {"S": "bob"})
        self.assertEqual(item["github_run_id"], {"S": "12345"})
        self.assertEqual(item["status"], {"S": "PENDING"})
        self.ddb.update_item.assert_called_once()
        self.assertEqual(self.ddb.update_item.call_args.kwargs["ExpressionAttributeValues"][":active"],
                         {"S": "ACTIVE"})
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
