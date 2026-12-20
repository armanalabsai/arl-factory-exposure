"""The reset body (spec section 4) and the export document (section 13)."""
import hashlib
import json

from . import rules
from .errors import invalid

FORMAT = "exposure-service/4"
NO_HISTORY = ("exposure-service/1", "exposure-service/2")   # exports that keep no days to read
OLDER = (*NO_HISTORY, "exposure-service/3")                  # exports of earlier stages are taken over


def canonical(value) -> str:
    """A JSON value as text that equal values share."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def check_reset(body) -> dict:
    """The body of `POST /_test/reset`, or `422 validation_failed`."""
    rules.require_fields(body, ("teams", "deployments", "feed_token", "scanner_token",
                               "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise invalid("teams and deployments are lists")
    tokens = []
    for name in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(body[name])
    team_ids = set()
    for team in body["teams"]:
        rules.require_fields(team, ("team_id", "token"), what="team")
        team_ids.add(rules.require_ident(team["team_id"], "team_id"))
        tokens.append(team["token"])
    if len(team_ids) != len(body["teams"]):
        raise invalid("team ids are unique")
    if not all(isinstance(token, str) and token for token in tokens) or \
            len(set(tokens)) != len(tokens):
        raise invalid("tokens are unique non-empty strings")
    deployment_ids = set()
    for one in body["deployments"]:
        rules.require_fields(one, ("deployment_id", "team_id", "criticality", "windows"),
                             what="deployment")
        deployment_ids.add(rules.require_ident(one["deployment_id"], "deployment_id"))
        if rules.require_ident(one["team_id"], "team_id") not in team_ids:
            raise invalid("a deployment's team_id is not a listed team")
        rules.require_criticality(one["criticality"])
        rules.require_windows(one["windows"])
    if len(deployment_ids) != len(body["deployments"]):
        raise invalid("deployment ids are unique")
    return body


def digest(records: list) -> str:
    """The checksum that tells an export from any other document."""
    return hashlib.sha256(canonical(records).encode()).hexdigest()


def export_document(records: list) -> dict:
    """The document `GET /_test/export` returns."""
    return {"format": FORMAT, "records": records, "checksum": digest(records)}


def check_document(document) -> tuple:
    """The records of an export document and the format of an earlier stage's service that
    exported it (None for this stage's), or `422 validation_failed`."""
    rules.require_fields(document, ("format", "records", "checksum"), what="document")
    if document["format"] not in (*OLDER, FORMAT) or not isinstance(document["records"], list) \
            or document["checksum"] != digest(document["records"]):
        raise invalid("not a document this service exported")
    return document["records"], document["format"] if document["format"] in OLDER else None
