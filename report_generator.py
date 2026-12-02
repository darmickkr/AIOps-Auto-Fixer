
import argparse
import html
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.cwd().resolve()

DEFAULT_STATE = ROOT / "ci-result.json"
DEFAULT_FAILURE_LOG = ROOT / "ci-failure.log"
DEFAULT_OUTPUT = ROOT / "reports"

MAX_LOG_CHARS = 30000
MAX_EVENTS = 500
MAX_SCAN_FILES = 100

SECRET_PATTERNS = [
    re.compile(
        r"""(?i)(password|passwd|token|api[_-]?key|secret|client[_-]?secret)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)"""
    ),
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
        r"[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
    ),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
]


def redact(value):
    value = str(value)

    for key, secret in os.environ.items():
        if (
            secret
            and len(secret) >= 6
            and any(term in key.upper() for term in (
                "KEY", "TOKEN", "PASSWORD", "SECRET",
                "CREDENTIAL", "USERNAME",
            ))
        ):
            value = value.replace(secret, "[REDACTED]")

    for pattern in SECRET_PATTERNS:
        value = pattern.sub("[REDACTED]", value)

    return value


def read_json(path):
    if not path.exists() or not path.is_file():
        return {}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        pass

    return {}


def read_text(path, limit=MAX_LOG_CHARS):
    if not path.exists() or not path.is_file():
        return ""

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace",
        )
        return redact(content[-limit:])

    except OSError:
        return ""


def collect_job_statuses():
    statuses = {}

    for key, value in os.environ.items():
        if key.startswith("JOB_STATUS_"):
            stage = key[len("JOB_STATUS_"):].lower()
            statuses[stage] = redact(value)

    return statuses


def collect_git_information():
    information = {
        "branch": "",
        "commit": "",
        "diff_stat": "",
    }

    commands = {
        "branch": ["git", "branch", "--show-current"],
        "commit": ["git", "rev-parse", "--short", "HEAD"],
        "diff_stat": ["git", "diff", "--stat"],
    }

    for key, command in commands.items():
        try:
            result = subprocess.run(
                command,
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=15,
            )

            if result.returncode == 0:
                information[key] = redact(result.stdout.strip())

        except (OSError, subprocess.TimeoutExpired):
            pass

    return information


def summarize_trivy(path):
    data = read_json(path)

    if not data:
        return {
            "file": str(path.relative_to(ROOT)),
            "status": "Missing or unreadable",
            "total": 0,
            "severity": {},
            "findings": [],
        }

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }

    findings = []

    for result in data.get("Results", []) or []:
        if not isinstance(result, dict):
            continue

        for vulnerability in result.get("Vulnerabilities", []) or []:
            if not isinstance(vulnerability, dict):
                continue

            severity = str(
                vulnerability.get("Severity", "UNKNOWN")
            ).upper()

            if severity not in counts:
                severity = "UNKNOWN"

            counts[severity] += 1

            if len(findings) < 100:
                findings.append({
                    "id": redact(
                        vulnerability.get("VulnerabilityID", "")
                    ),
                    "package": redact(
                        vulnerability.get("PkgName", "")
                    ),
                    "installed_version": redact(
                        vulnerability.get("InstalledVersion", "")
                    ),
                    "fixed_version": redact(
                        vulnerability.get("FixedVersion", "")
                    ),
                    "severity": severity,
                    "title": redact(
                        vulnerability.get("Title", "")
                    ),
                })

        for misconfiguration in result.get("Misconfigurations", []) or []:
            if not isinstance(misconfiguration, dict):
                continue

            severity = str(
                misconfiguration.get("Severity", "UNKNOWN")
            ).upper()

            if severity not in counts:
                severity = "UNKNOWN"

            counts[severity] += 1

            if len(findings) < 100:
                findings.append({
                    "id": redact(
                        misconfiguration.get("ID", "")
                    ),
                    "package": "",
                    "installed_version": "",
                    "fixed_version": "",
                    "severity": severity,
                    "title": redact(
                        misconfiguration.get("Title", "")
                    ),
                })

    return {
        "file": str(path.relative_to(ROOT)),
        "status": "Read successfully",
        "total": sum(counts.values()),
        "severity": counts,
        "findings": findings,
    }


def summarize_sonar(path):
    content = read_text(path, 10000)

    if not content:
        return {
            "file": str(path.relative_to(ROOT)),
            "status": "Missing or unreadable",
        }

    information = {
        "file": str(path.relative_to(ROOT)),
        "status": "Report metadata found",
    }

    for line in content.splitlines():
        if "=" not in line:
            continue

        key, value = line.split("=", 1)

        if key in {
            "projectKey",
            "serverUrl",
            "ceTaskId",
            "ceTaskUrl",
            "dashboardUrl",
        }:
            information[key] = redact(value)

    return information


def discover_scan_reports():
    trivy_reports = []
    sonar_reports = []

    excluded = {
        ".git", ".venv", "venv", "node_modules",
        "__pycache__", "target",
    }

    checked = 0

    for directory, dirs, files in os.walk(ROOT):
        dirs[:] = [
            name for name in dirs if name not in excluded
        ]

        for filename in files:
            path = Path(directory) / filename
            lower = filename.lower()

            if lower.endswith(".json") and (
                "trivy" in lower or "vulnerability" in lower
            ):
                trivy_reports.append(path)

            if lower == "report-task.txt":
                sonar_reports.append(path)

            checked += 1

            if checked >= MAX_SCAN_FILES * 100:
                return trivy_reports[:MAX_SCAN_FILES], sonar_reports[:MAX_SCAN_FILES]

    return trivy_reports[:MAX_SCAN_FILES], sonar_reports[:MAX_SCAN_FILES]


def determine_result(state, job_statuses):
    if state.get("success") is True:
        return "SUCCESS"

    if any(
        str(status).lower() in {"failure", "cancelled", "timed_out"}
        for status in job_statuses.values()
    ):
        return "FAILURE"

    if state.get("failed_stage"):
        return "FAILURE"

    if job_statuses and all(
        str(status).lower() == "success"
        for status in job_statuses.values()
    ):
        return "SUCCESS"

    return "INCOMPLETE"


def build_report(state, failure_log):
    job_statuses = collect_job_statuses()
    git_info = collect_git_information()

    trivy_paths, sonar_paths = discover_scan_reports()

    trivy_reports = [
        summarize_trivy(path) for path in trivy_paths
    ]

    sonar_reports = [
        summarize_sonar(path) for path in sonar_paths
    ]

    stages = state.get("stage_statuses", {})
    events = state.get("events", [])
    repair_history = state.get("repair_history", [])

    if not isinstance(stages, dict):
        stages = {}

    if not isinstance(events, list):
        events = []

    if not isinstance(repair_history, list):
        repair_history = []

    recovery_attempts = state.get("recovery_attempts", 0)

    if type(recovery_attempts) is not int:
        recovery_attempts = 0

    return {
        "report_generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "pipeline_result": determine_result(
            state,
            job_statuses,
        ),
        "pipeline": {
            "failed_stage": state.get("failed_stage"),
            "root_cause": redact(
                state.get("root_cause", "")
            ),
            "error_category": state.get(
                "error_category", "UNKNOWN"
            ),
            "recovery_attempts": recovery_attempts,
            "maximum_recovery_attempts": 3,
            "repair_applied": bool(
                state.get("repair_applied", False)
            ),
        },
        "stages": stages,
        "job_statuses": job_statuses,
        "repair_history": repair_history,
        "events": events[-MAX_EVENTS:],
        "git": git_info,
        "sonarqube_reports": sonar_reports,
        "trivy_reports": trivy_reports,
        "failure_log": redact(failure_log),
    }


def markdown_report(report):
    pipeline = report["pipeline"]

    lines = [
        "# AIOps CI/CD Pipeline Report",
        "",
        f"**Result:** {report['pipeline_result']}",
        "",
        f"**Generated:** {report['report_generated_at']}",
        "",
        "## Pipeline Summary",
        "",
        f"- Failed stage: {pipeline.get('failed_stage') or 'None'}",
        f"- Error category: {pipeline.get('error_category')}",
        f"- Root cause: {pipeline.get('root_cause') or 'Not reported'}",
        f"- Recovery attempts: {pipeline.get('recovery_attempts')} / 3",
        f"- Repair applied: {pipeline.get('repair_applied')}",
        "",
        "## Stage Results",
        "",
        "| Stage | Result |",
        "|---|---|",
    ]

    for stage, status in report["stages"].items():
        lines.append(f"| {stage} | {redact(status)} |")

    for stage, status in report["job_statuses"].items():
        lines.append(f"| Job: {stage} | {redact(status)} |")

    lines.extend([
        "",
        "## Recovery History",
        "",
    ])

    if not report["repair_history"]:
        lines.append("No configuration repairs were recorded.")
    else:
        for item in report["repair_history"]:
            lines.extend([
                f"- Stage: {item.get('stage')}",
                f"  - Attempt: {item.get('attempt')}",
                f"  - Files: {', '.join(item.get('files', []))}",
                f"  - Cause: {redact(item.get('root_cause', ''))}",
            ])

    lines.extend([
        "",
        "## SonarQube",
        "",
    ])

    if not report["sonarqube_reports"]:
        lines.append("No SonarQube task metadata was found.")
    else:
        for item in report["sonarqube_reports"]:
            lines.append(f"- {item}")

    lines.extend([
        "",
        "## Trivy Security Scan",
        "",
    ])

    if not report["trivy_reports"]:
        lines.append("No Trivy JSON report was found.")
    else:
        for item in report["trivy_reports"]:
            lines.extend([
                f"### {item['file']}",
                f"- Status: {item['status']}",
                f"- Total findings: {item['total']}",
            ])

            for severity, count in item["severity"].items():
                lines.append(f"- {severity}: {count}")

            lines.append("")

    lines.extend([
        "## Git Information",
        "",
        f"- Branch: {report['git']['branch'] or 'Unavailable'}",
        f"- Commit: {report['git']['commit'] or 'Unavailable'}",
        "",
        "## Failure Log",
        "",
        "```text",
        report["failure_log"][-12000:] or "No failure log available.",
        "```",
        "",
        "## Events",
        "",
    ])

    for event in report["events"]:
        lines.append(
            f"- [{event.get('time_utc', '')}] "
            f"{event.get('type', '')} / "
            f"{event.get('stage', '')}: "
            f"{redact(event.get('message', ''))}"
        )

    lines.extend([
        "",
        "---",
        "Generated automatically by the AIOps reporting engine.",
    ])

    return "\n".join(lines)


def html_report(report):
    markdown = markdown_report(report)

    escaped = html.escape(markdown)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AIOps CI/CD Pipeline Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    max-width: 1100px;
    margin: 35px auto;
    padding: 0 22px;
    color: #222;
    line-height: 1.6;
}}
h1, h2, h3 {{
    color: #183153;
}}
pre {{
    background: #f3f5f8;
    padding: 16px;
    overflow-x: auto;
    white-space: pre-wrap;
    border-radius: 6px;
}}
code {{
    font-family: Consolas, monospace;
}}
table {{
    border-collapse: collapse;
    width: 100%;
}}
td, th {{
    border: 1px solid #ddd;
    padding: 9px;
    text-align: left;
}}
th {{
    background: #edf1f6;
}}
</style>
</head>
<body>
<pre>{escaped}</pre>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(
        description="Generate AIOps CI/CD reports."
    )

    parser.add_argument(
        "--state",
        default=str(DEFAULT_STATE),
    )

    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
    )

    args = parser.parse_args()

    state_path = Path(args.state).resolve()
    output_dir = Path(args.output).resolve()

    state = read_json(state_path)

    failure_path = state_path.parent / "ci-failure.log"
    failure_log = read_text(failure_path)

    report = build_report(state, failure_log)

    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "ci-report.json"
    markdown_path = output_dir / "ci-report.md"
    text_path = output_dir / "ci-report.txt"
    html_path = output_dir / "ci-report.html"

    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    markdown = markdown_report(report)

    markdown_path.write_text(
        markdown,
        encoding="utf-8",
    )

    text_path.write_text(
        markdown,
        encoding="utf-8",
    )

    html_path.write_text(
        html_report(report),
        encoding="utf-8",
    )

    print("\n========== REPORT GENERATION ==========")
    print("Pipeline result:", report["pipeline_result"])
    print("JSON:", json_path)
    print("Markdown:", markdown_path)
    print("Text:", text_path)
    print("HTML:", html_path)
    print("Report generation completed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("REPORT GENERATION ERROR:", redact(exc))
        raise
