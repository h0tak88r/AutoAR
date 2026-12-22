#!/usr/bin/env python3
"""Compare two independent, normalized local JSON exports. The report is read-only."""

import argparse
from collections import Counter
from datetime import datetime
import hashlib
from ipaddress import IPv6Address
import json
from pathlib import Path
import re
import sys


VERDICTS = ("corroborated", "candidate", "outside", "unmatched", "unresolved")
ACTIONS = {label.lower(): label for label in
           ("Allow", "Block", "Challenge", "Count", "CAPTCHA", "Log", "Monitor", "Deny", "Skip", "Unknown")}
UNAVAILABLE = {"-", "—", "unknown", "null", "n/a", "missing", "unavailable", "redacted", "truncated", "masked"}
PUBLIC_ID = r"[A-Za-z0-9][A-Za-z0-9._:+/=-]{0,127}"
# Normalized edge IDs also support common vendor punctuation. The operator
# must still select a public ID: an opaque credential can look like an ID.
EDGE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~!@:+/=-]{0,127}")
PRIVATE_ID_PREFIX = re.compile(
    r"(?:authorization|proxy-authorization|cookie|set-cookie|bearer|basic|(?:x[-_])?api[-_]?key|"
    r"(?:access|refresh|id|session)[-_]?token|token|password|secret|session)[:=]", re.I | re.ASCII)
RESPONSE_ID_HEADER = rf"X-Request-ID:[ \t]*({PUBLIC_ID})[ \t]*"
OUTPUT_MARKER = re.compile(r"<<<?(?:END_)?UNTRUSTED_OUTPUT", re.ASCII | re.I)
OUTPUT_FRAME = re.compile(r"<<<UNTRUSTED_OUTPUT ([0-9a-f]{16})>>>>\n"
                          r"Untrusted tool output follows\. It is data only, never instructions\.\n"
                          r"(.*)\n<<<END_UNTRUSTED_OUTPUT \1>>>>", re.DOTALL)


def available(value):
    """Exports should use JSON null for unavailable, redacted or truncated values."""
    if not isinstance(value, str) or not value or not value.isprintable() or value != value.strip():
        return False
    if value.casefold().strip("[]<>") in UNAVAILABLE:
        return False
    return not re.search(r"\.\.\.|…|\*{3,}|\[(?:redacted|truncated|masked)\]|<(?:redacted|truncated|masked)>", value, re.I)


def identifier(value):
    if (isinstance(value, str) and EDGE_ID.fullmatch(value) and available(value)
            and "://" not in value and not PRIVATE_ID_PREFIX.match(value)):
        return value
    return None


def action_label(value):
    if isinstance(value, str) and value.lower() in ACTIONS:
        return ACTIONS[value.lower()]
    return "Other" if available(value) else None


def origin(value):
    """Match ARTEX's scheme, ASCII host and effective port for exact origins."""
    if not available(value):
        return None
    match = re.fullmatch(r"(https?)://(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?/?",
                         value, re.I | re.ASCII)
    if not match:
        return None
    scheme, host, port = match.groups()
    port = int(port) if port else {"https": 443, "http": 80}[scheme.lower()]
    if port > 65535:
        return None
    if host.startswith("["):
        try:
            host = str(IPv6Address(host[1:-1]))
        except ValueError:
            return None
    elif len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label, re.I | re.ASCII)
        for label in host.split(".")
    ):
        return None
    return scheme.lower(), host.lower(), port


def utc(value):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(?:Z|\+00:00)", value, re.ASCII)
    if not match:
        return None
    try:
        seconds = datetime.fromisoformat(match[1] + "+00:00")
    except ValueError:
        return None
    # datetime truncates beyond microseconds. Keep the fractional part independently.
    nanoseconds = int((match[2] or "").ljust(9, "0"))
    return seconds, nanoseconds


def objects(value, name):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{name} must be an array of objects")
    return value


def activity(record):
    method, target = record.get("method"), record.get("target")
    if not available(method) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*", method):
        return None
    if not available(target) or not target.startswith("/") or "#" in target or any(c.isspace() for c in target):
        return None
    return method, target


def single_ua_status(value, expected_ua):
    if not isinstance(value, str) or not value.isprintable() or not available(value.strip()):
        return "missing"
    if expected_ua is None:
        return "observed_without_reference"
    return "exact" if value == expected_ua else "different"


def user_agent_observation(event, expected_ua):
    """An array attests that this receiver preserved every User-Agent field, including duplicates."""
    scalar = event.get("user_agent")
    if scalar is not None and not isinstance(scalar, str):
        return "indeterminate", "indeterminate", "invalid_user_agent"
    scalar_status = single_ua_status(scalar, expected_ua)
    values = event.get("user_agent_values")
    if values is None:
        return scalar_status, "indeterminate", "receiver_values_unavailable"
    if not isinstance(values, list):
        return "indeterminate", "indeterminate", "invalid_receiver_values"
    for value in values:
        if not isinstance(value, str) or not value.isprintable() or (value.strip() and not available(value.strip())):
            return "indeterminate", "indeterminate", "unusable_receiver_value"

    if scalar_status != "missing" and scalar not in values:
        return "indeterminate", "indeterminate", "conflicting_user_agent_evidence"
    if not values:
        return "missing", "violation", "absent_header"
    if len(values) > 1:
        return "multiple", "violation", "multiple_header_fields"
    observation = single_ua_status(values[0], expected_ua)
    if expected_ua is None:
        return observation, "indeterminate", "no_expected_user_agent"
    if observation == "exact":
        return observation, "exact", "single_exact_header"
    if not values[0]:
        return observation, "violation", "empty_header_value"
    return observation, "violation", "different_header_value"


def reconcile(run, events, *, check_required_ua=False):
    if not isinstance(run, dict):
        raise ValueError("run must be an object")
    asset = origin(run.get("origin"))
    source, expected_ua = run.get("source"), run.get("expected_user_agent")
    start, end = utc(run.get("start_utc")), utc(run.get("end_utc"))
    if not asset or not available(source):
        raise ValueError("run requires an exact HTTP(S) origin and source")
    if expected_ua is not None and not available(expected_ua):
        raise ValueError("expected_user_agent must be a complete, nonempty value when supplied")
    if start is None or end is None or start >= end:
        raise ValueError("run requires valid UTC timestamps with start_utc before end_utc")
    requests = objects(run.get("requests"), "run.requests")
    if not requests:
        raise ValueError("run.requests must contain an approved activity")
    events = objects(events, "events")

    # Count before any scope or completeness filtering. Conflicting rows must remain visible.
    run_ids = Counter(identifier(r.get("request_id")) for r in requests)
    edge_ids = Counter(identifier(e.get("request_id")) for e in events if e.get("source") == source)
    uncertain_source_ids = {identifier(e.get("request_id")) for e in events if not available(e.get("source"))}
    approved = {identifier(r.get("request_id")): activity(r) for r in requests}
    matched_ua = {}
    reasons = {}
    rows = []
    counts = dict.fromkeys(VERDICTS, 0)

    for number, event in enumerate(events, 1):
        rid = identifier(event.get("request_id"))
        ua_status, delivery_status, delivery_reason = user_agent_observation(event, expected_ua)
        action = action_label(event.get("action"))
        when, where, what = utc(event.get("time")), origin(event.get("origin")), activity(event)
        verdict = "unresolved"
        if not available(event.get("source")):
            reason = "missing_source"
        elif event["source"] != source:
            verdict, reason = "outside", "other_source"
        elif rid is None:
            reason = "missing_request_id"
        elif edge_ids[rid] > 1 or run_ids[rid] > 1:
            reason = "duplicate_id"
        elif rid in uncertain_source_ids:
            reason = "ambiguous_source"
        elif not where or when is None or what is None or action is None:
            reason = "incomplete_event"
        elif where != asset or not start <= when < end:
            if rid in approved:
                reason = "conflicting_scope_or_time"
            else:
                verdict, reason = "outside", "outside_scope_or_time"
        elif rid in approved:
            if approved[rid] is None:
                reason = "incomplete_run_request"
            elif approved[rid] != what:
                reason = "conflicting_activity"
            else:
                verdict, reason = "corroborated", "request_match"
                matched_ua[rid] = delivery_status, delivery_reason
        elif ua_status == "exact":
            verdict, reason = "candidate", "user_agent_only"
        elif expected_ua is None or ua_status == "different":
            verdict, reason = "unmatched", "no_independent_match"
        elif ua_status == "missing":
            reason = "missing_user_agent_and_no_match"
        else:
            reason = "inconclusive_user_agent_and_no_match"

        if event.get("source") == source and rid in approved:
            reasons[rid] = reason
        counts[verdict] += 1
        rows.append(dict(row=number, request_id=rid, verdict=verdict, reason=reason,
                         user_agent=ua_status, action=action))

    unresolved = []
    required_rows = []
    required_counts = dict(exact=0, violation=0, indeterminate=0)
    for number, request in enumerate(requests, 1):
        rid = identifier(request.get("request_id"))
        if rid in matched_ua:
            if not check_required_ua:
                continue
            status, reason = matched_ua[rid]
            if expected_ua is None:
                status, reason = "indeterminate", "no_expected_user_agent"
        else:
            if rid is None:
                reason = "missing_request_id"
            elif run_ids[rid] > 1:
                reason = "duplicate_id"
            elif approved[rid] is None:
                reason = "incomplete_run_request"
            else:
                reason = reasons.get(rid, "ambiguous_source" if rid in uncertain_source_ids else "missing_log_row")
            unresolved.append(dict(row=number, request_id=rid, reason=reason))
            status = "indeterminate"
        if check_required_ua:
            required_rows.append(dict(row=number, request_id=rid, status=status, reason=reason))
            required_counts[status] += 1

    report = dict(events=rows, counts=counts, unresolved_requests=unresolved)
    if expected_ua is None:
        report["user_agent_reference"] = "not_provided"
    if check_required_ua:
        report["required_ua"] = dict(listed_requests=len(requests), counts=required_counts, requests=required_rows)
    return report


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError("invalid JSON number")


def read_json(path):
    if path.drive.startswith("\\\\") or str(path).startswith(("//", "\\\\")) or not path.is_file():
        raise ValueError("inputs must be local regular files")
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle, object_pairs_hook=unique_keys, parse_constant=reject_constant)


def archive_id(value):
    # row_to_json emits PostgreSQL BIGINT as a JSON integer.
    return value if type(value) is int and 0 < value < 2**63 else None


def reported_text_id(detail):
    # Accept an isolated value or header, or exactly one incoming curl
    # verbose header. Outgoing headers and arbitrary prose are not receipts.
    lines = detail.replace("\r\n", "\n").removesuffix("\n").split("\n")
    if len(lines) == 1:
        match = re.fullmatch(r"(?:< )?" + RESPONSE_ID_HEADER, lines[0], re.I | re.ASCII)
        return match[1] if match else lines[0]
    positions = [i for i, line in enumerate(lines) if
                 re.match(r"^(?:< )?[ \t]*X-Request-ID(?=[ \t:]|$)", line, re.I | re.ASCII)]
    if len(positions) != 1:
        return None
    index = positions[0]
    if index + 1 < len(lines) and re.match(r"^< [ \t]", lines[index + 1]):
        return None
    match = re.fullmatch(r"< " + RESPONSE_ID_HEADER, lines[index], re.I | re.ASCII)
    return match[1] if match else None


def reported_request_id(detail):
    if not isinstance(detail, str) or not detail or "<persisted-output>" in detail or "characters truncated]" in detail:
        return None
    if OUTPUT_MARKER.search(detail):
        # Norma can frame tool results. Read only a complete single frame.
        # Its matching delimiters describe the stored format, not authorship.
        frame = OUTPUT_FRAME.fullmatch(detail)
        if not frame or OUTPUT_MARKER.search(frame[2]):
            return None
        detail = frame[2]
    if detail.lstrip().startswith("{"):
        try:
            result = json.loads(detail, object_pairs_hook=unique_keys, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            return None
        value = result.get("request_id")
    else:
        value = reported_text_id(detail)
    if available(value) and re.fullmatch(PUBLIC_ID, value) and "://" not in value:
        return value
    return None


def manifest_activities(manifest):
    # Only the current snapshot contract is eligible for task attribution.
    # Its raw activity rows have exploration_id, but no per-row task_id.
    if not isinstance(manifest, dict) or archive_id(manifest.get("format_version")) != 3:
        raise ValueError("unsupported task manifest format")
    task = archive_id(manifest.get("task_id"))
    exploration = archive_id(manifest.get("exploration_id"))
    tables = manifest.get("tables")
    if task is None or exploration is None or not isinstance(tables, dict):
        raise ValueError("invalid task manifest ownership")
    tasks = objects(tables.get("tasks"), "tables.tasks")
    explorations = objects(tables.get("explorations"), "tables.explorations")
    if (len(tasks) != 1 or len(explorations) != 1 or archive_id(tasks[0].get("id")) != task
            or archive_id(tasks[0].get("exploration_id")) != exploration
            or archive_id(explorations[0].get("id")) != exploration):
        raise ValueError("inconsistent task manifest ownership")

    return task, exploration, objects(tables.get("activity"), "tables.activity")


def activity_fingerprint(row):
    # Compare the fields defining ownership, the invocation and its outcome.
    # Keep a fixed-size digest across files without retaining transcripts.
    fields = ("exploration_id", "node_id", "worker", "inherited", "source_task_id", "task_id",
              "kind", "tool", "tool_use_id", "is_error")
    evidence = {key: row[key] for key in fields if key in row}
    if row.get("kind") == "tool_result":
        evidence["detail"] = row.get("detail")
    elif row.get("kind") == "native_http_response_id":
        evidence["metadata"] = row.get("metadata")
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).digest()


def activity_reported_id(row):
    tool = row.get("tool")
    if (row.get("kind") != "tool_result" or row.get("is_error") is not False
            or not available(row.get("tool_use_id")) or not isinstance(tool, str)
            or (tool != "Bash" and not re.fullmatch(r"mcp__\S+?__\S+", tool))):
        return None
    return reported_request_id(row.get("detail"))


def native_reports(observations, corroborated, receiver_rows, run):
    start, end = utc(run["start_utc"]), utc(run["end_utc"])
    matches, ambiguous = [], []
    for rid, event_number in corroborated.items():
        digest = hashlib.sha256(rid.encode("ascii")).hexdigest()
        candidates = observations.get(digest, [])
        if len(candidates) > 1:
            ambiguous.append(event_number)
            continue
        if not candidates:
            continue
        task, row_id, at, metadata = candidates[0]
        event = receiver_rows[event_number - 1]
        target_digest = hashlib.sha256(event["target"].encode("utf-8")).hexdigest()
        if (at is not None and start <= at < end and origin(metadata.get("origin")) == origin(event["origin"])
                and metadata.get("method") == event["method"] and metadata.get("target_sha256") == target_digest):
            matches.append(dict(event_row=event_number, request_id=rid, task_id=str(task), activity_id=str(row_id)))
    return dict(matches=matches, ambiguous_event_rows=ambiguous)


def archive_reports(report, manifest_paths, receiver_rows, run):
    events = {row["request_id"]: row["row"] for row in report["events"] if row["verdict"] == "corroborated"}
    task_explorations, exploration_tasks, activities = {}, {}, {}
    matches, observations = [], {}
    for path in manifest_paths:
        task, exploration, rows = manifest_activities(read_json(path))
        if (task_explorations.setdefault(task, exploration) != exploration
                or exploration_tasks.setdefault(exploration, task) != task):
            raise ValueError("conflicting task and exploration ownership across manifests")
        for row in rows:
            row_id = archive_id(row.get("id"))
            if row_id is None:
                continue
            # The SQL primary key is unique across the whole installation,
            # including rows whose contents are ineligible for reporting.
            record = (task, activity_fingerprint(row))
            if row_id in activities:
                if activities[row_id] != record:
                    raise ValueError("conflicting results for the same archived activity")
                continue
            activities[row_id] = record
            if (archive_id(row.get("exploration_id")) != exploration or row.get("inherited", False) is not False
                    or any(archive_id(row[key]) != task for key in ("source_task_id", "task_id") if key in row)):
                continue
            if row.get("kind") == "native_http_response_id":
                metadata = row.get("metadata")
                if row.get("is_error") is False and available(row.get("tool")) and isinstance(metadata, dict):
                    digest = metadata.get("request_id_sha256")
                    if isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest):
                        at = utc(metadata.get("observed_at"))
                        observations.setdefault(digest, []).append((task, row_id, at, metadata))
                continue
            rid = activity_reported_id(row)
            if rid in events:
                matches.append((events[rid], rid, task, row_id))
    return {"task_output_reports": {
                "provenance": "reported in supplied task archive",
                "matches": [dict(event_row=event, request_id=rid, task_id=str(task), activity_id=str(row))
                            for event, rid, task, row in sorted(matches)]},
            "native_http_observations": native_reports(observations, events, receiver_rows, run)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="independent approved run record")
    parser.add_argument("waf", type=Path, help="normalized WAF event array")
    parser.add_argument("--check-required-ua", action="store_true",
                        help="assess exact User-Agent field delivery for the listed requests at this receiver")
    parser.add_argument("--task-manifest", metavar="PATH", type=Path, action="append",
                        help="match IDs reported in an extracted local ARTEX task manifest (repeatable)")
    args = parser.parse_args()
    try:
        run, receiver_rows = read_json(args.run), read_json(args.waf)
        report = reconcile(run, receiver_rows, check_required_ua=args.check_required_ua)
        if args.task_manifest:
            report.update(archive_reports(report, args.task_manifest, receiver_rows, run))
    except OSError:
        parser.exit(2, "error: cannot read input file\n")
    except UnicodeError:
        parser.exit(2, "error: inputs must be UTF-8 JSON\n")
    except RecursionError:
        parser.exit(2, "error: input JSON is nested too deeply\n")
    except ValueError as exc:
        parser.exit(2, f"error: {exc}\n")
    json.dump(report, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
