import argparse
import json
import os
import smtplib
import ssl
import sys

from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path


ROOT = Path.cwd().resolve()

STATE_FILE = ROOT / "ci-result.json"
HTML_REPORT = ROOT / "reports" / "ci-report.html"
TEXT_REPORT = ROOT / "reports" / "ci-report.txt"

DEFAULT_HOST = "sandbox.smtp.mailtrap.io"
DEFAULT_PORT = 2525


def load_state():
    if not STATE_FILE.exists():
        return {}

    try:
        data = json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )

        if isinstance(data, dict):
            return data

    except (OSError, json.JSONDecodeError):
        pass

    return {}


def determine_result(state):
    if state.get("success") is True:
        return "SUCCESS"

    if state.get("failed_stage"):
        return "FAILURE"

    statuses = state.get("stage_statuses", {})

    if isinstance(statuses, dict) and any(
        str(value).upper().startswith("FAILED")
        for value in statuses.values()
    ):
        return "FAILURE"

    return "INCOMPLETE"


def build_message(state, recipient, sender):
    result = determine_result(state)

    failed_stage = state.get("failed_stage") or "None"
    root_cause = state.get("root_cause") or "Not available"
    category = state.get("error_category") or "UNKNOWN"

    attempts = state.get("recovery_attempts", 0)
    repaired = state.get("repair_applied", False)

    message = EmailMessage()

    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = (
        f"[AIOps] Pipeline {result} - "
        f"{failed_stage}"
    )

    message["X-AIOps-Notification"] = "CI-CD-Pipeline"

    body = f"""
AIOps CI/CD Pipeline Notification

Pipeline Result: {result}

Generated: {datetime.now(timezone.utc).isoformat()}

Failed Stage: {failed_stage}

Error Category: {category}

Root Cause:
{root_cause}

Recovery Attempts: {attempts}/3

Configuration Repair Applied: {repaired}

This is an automated notification from the AIOps pipeline.

Please refer to the attached HTML report for detailed
stage results, recovery history and scan information.
"""

    message.set_content(body)

    if HTML_REPORT.exists():
        html_content = HTML_REPORT.read_text(
            encoding="utf-8",
            errors="replace",
        )

        message.add_attachment(
            html_content.encode("utf-8"),
            maintype="text",
            subtype="html",
            filename="ci-report.html",
        )

    if TEXT_REPORT.exists():
        text_content = TEXT_REPORT.read_text(
            encoding="utf-8",
            errors="replace",
        )

        message.add_attachment(
            text_content.encode("utf-8"),
            maintype="text",
            subtype="plain",
            filename="ci-report.txt",
        )

    return message, result


def send_notification(required=False):
    host = os.getenv("MAILTRAP_HOST", DEFAULT_HOST)
    port_text = os.getenv("MAILTRAP_PORT", str(DEFAULT_PORT))

    username = os.getenv("MAILTRAP_USERNAME")
    password = os.getenv("MAILTRAP_PASSWORD")
    recipient = os.getenv("NOTIFICATION_EMAIL")

    sender = os.getenv(
        "MAILTRAP_FROM_EMAIL",
        "aiops-pipeline@example.com",
    )

    if not username or not password or not recipient:
        raise RuntimeError(
            "Mailtrap configuration is incomplete. "
            "Check MAILTRAP_USERNAME, MAILTRAP_PASSWORD "
            "and NOTIFICATION_EMAIL."
        )

    try:
        port = int(port_text)
    except ValueError as exc:
        raise RuntimeError("MAILTRAP_PORT must be numeric.") from exc

    if not 1 <= port <= 65535:
        raise RuntimeError("MAILTRAP_PORT is outside the valid range.")

    if "@" not in recipient or "@" not in sender:
        raise RuntimeError("Notification sender or recipient is invalid.")

    state = load_state()

    message, result = build_message(
        state,
        recipient,
        sender,
    )

    print("Connecting to Mailtrap SMTP...")
    print("Host:", host)
    print("Port:", port)
    print("Pipeline result:", result)
    print("Recipient:", recipient)

    context = ssl.create_default_context()

    try:
        with smtplib.SMTP(
            host,
            port,
            timeout=30,
        ) as smtp:

            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()

            smtp.login(username, password)

            smtp.send_message(message)

        print("Mailtrap notification submitted successfully.")
        return 0

    except Exception as exc:
        # Never print credentials or SMTP authentication details.
        print(
            "MAILTRAP NOTIFICATION FAILED:",
            type(exc).__name__,
            str(exc)[:1000],
        )

        if required:
            return 1

        print(
            "Notification failure recorded. "
            "It does not change the pipeline's application result."
        )

        return 0


def main():
    parser = argparse.ArgumentParser(
        description="Send AIOps pipeline notification through Mailtrap."
    )

    parser.add_argument(
        "--required",
        action="store_true",
        help="Return a failing exit code if notification fails.",
    )

    args = parser.parse_args()

    return send_notification(required=args.required)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(
            "NOTIFICATION CONFIGURATION ERROR:",
            type(exc).__name__,
            str(exc)[:1000],
        )
        sys.exit(1)
