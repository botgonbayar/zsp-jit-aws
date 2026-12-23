"""GitHub approval checks shared by the dispatch workflow and the elevation Lambda."""

import hashlib
import http.client
import json
import os
import re
import sys

ENVIRONMENT = "jit-approvals"
WORKFLOW = ".github/workflows/jit-request.yml"
REQUEST_FIELDS = (
    "github_run_id", "requester_github_actor", "requester_arn",
    "duration_minutes", "ticket_id", "justification",
)


class ApprovalError(Exception):
    """No reliable evidence of an independent approval."""


def request_digest(request):
    # Only the reviewer is learned after the job is submitted for approval.
    fields = {key: request[key] for key in REQUEST_FIELDS}
    encoded = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def valid_id(value):
    return type(value) is int and value > 0


def github_get(path):
    # The repository comes from Terraform or the runner, never the request.
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo, re.ASCII):
        raise ApprovalError("GitHub repository is not configured.")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "zsp-jit-aws"}
    # Only the Actions step has this token. Lambda reads public metadata.
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    conn = http.client.HTTPSConnection("api.github.com", timeout=3)
    try:
        conn.request("GET", f"/repos/{repo}/{path}", headers=headers)
        response = conn.getresponse()
        if response.status == 404 and path == f"environments/{ENVIRONMENT}":
            raise ApprovalError("Cannot read jit-approvals. Configure the environment and its reviewers.")
        if response.status != 200:
            raise ApprovalError(f"GitHub verification returned HTTP {response.status}.")
        return json.load(response)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise ApprovalError("GitHub verification is unavailable.") from exc
    finally:
        conn.close()


def required_reviewers():
    environment = github_get(f"environments/{ENVIRONMENT}")
    rules = [
        rule for rule in environment["protection_rules"]
        if rule["type"] == "required_reviewers"
    ]
    if len(rules) != 1 or rules[0].get("prevent_self_review") is not True:
        raise ApprovalError("Require reviewers and prevent self-review on jit-approvals.")
    # Individual reviewer IDs can be checked without access to private team membership.
    ids = {
        entry["reviewer"]["id"] for entry in rules[0]["reviewers"]
        if entry["type"] == "User" and valid_id(entry["reviewer"]["id"])
    }
    if not ids or environment["name"] != ENVIRONMENT or not valid_id(environment["id"]):
        raise ApprovalError("Configure an individual reviewer on jit-approvals.")
    return environment["id"], ids


def verified_peer(request):
    """Check the live run, its exact request and the current environment rules."""
    run_id = request["github_run_id"]
    if not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id):
        raise ApprovalError("A GitHub run ID is required.")

    env_id, reviewers = required_reviewers()
    path = f"actions/runs/{run_id}"
    run = github_get(path)
    actor = run["actor"]
    if not (
        run["id"] == int(run_id)
        and run["event"] == "workflow_dispatch"
        and run["path"] == WORKFLOW
        and run["head_branch"] == "main"
        and run["run_attempt"] == 1
        and run["status"] == "in_progress"
        and actor["type"] == "User"
        and valid_id(actor["id"])
        and actor["login"] == request["requester_github_actor"]
    ):
        raise ApprovalError("Expected an active first dispatch of the JIT workflow on main.")

    reviews = [
        review for review in github_get(f"{path}/approvals")
        if any(env["name"] == ENVIRONMENT and env["id"] == env_id
               for env in review["environments"])
    ]
    if len(reviews) != 1 or reviews[0]["state"] != "approved":
        raise ApprovalError("Expected one approval for this run and environment.")
    peer = reviews[0]["user"]
    if not (
        peer["type"] == "User"
        and valid_id(peer["id"])
        and peer["id"] in reviewers
        and peer["id"] != actor["id"]
        and peer["login"].strip()
        and peer["login"].casefold() != actor["login"].casefold()
    ):
        raise ApprovalError("A distinct, configured reviewer must approve this run.")

    # GitHub's run API does not return dispatch inputs. Bind them to the job
    # name before approval, without publishing ARNs or justification text.
    name = f"JIT {request_digest(request)}"
    jobs = github_get(f"{path}/jobs")["jobs"]
    if not any(job["name"] == name and job["status"] == "in_progress" for job in jobs):
        raise ApprovalError("The request does not match the active job.")
    return actor, peer


def workflow_step(step):
    if os.environ["GITHUB_REF"] != "refs/heads/main" or os.environ["GITHUB_RUN_ATTEMPT"] != "1":
        raise ApprovalError("Start a fresh JIT request on main.")
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as event:
        inputs = json.load(event)["inputs"]
    if not re.fullmatch(r"[1-9]|[1-5][0-9]|60", inputs["duration_minutes"]):
        raise ApprovalError("Duration must be a whole number of minutes from 1 to 60.")
    request = {
        "github_run_id": os.environ["GITHUB_RUN_ID"],
        "requester_github_actor": os.environ["GITHUB_ACTOR"],
        "requester_arn": inputs["requester_arn"].strip(),
        "duration_minutes": int(inputs["duration_minutes"]),
        "ticket_id": inputs["ticket_id"].strip(),
        "justification": inputs["justification"].strip(),
    }
    if not all(request.values()):
        raise ApprovalError("All request fields are required.")
    if step == "prepare":
        required_reviewers()
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"digest={request_digest(request)}", file=output)
    elif step == "verify":
        _, peer = verified_peer(request)
        request["approver_github_actor"] = peer["login"]
        print(json.dumps(request))
    else:
        raise ApprovalError("Unknown workflow step.")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["digest"]:
            # A reviewer can compare a private ticket with the public job name offline.
            print(f"JIT {request_digest(json.load(sys.stdin))}")
        else:
            workflow_step(sys.argv[1])
    except ApprovalError as exc:
        sys.exit(str(exc))
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        sys.exit("Incomplete request or GitHub approval data.")
