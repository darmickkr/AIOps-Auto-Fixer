import json
import os
import re
import shlex
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

MODEL = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen")

ROOT = Path.cwd().resolve()

STATE_FILE = ROOT / "ci-result.json"
LOG_FILE = ROOT / "ci-failure.log"
PATCH_FILE = ROOT / "aiops-changes.patch"

MAX_RECOVERY_ATTEMPTS = 3
MAX_GEMINI_REQUESTS = 2
MAX_LOG_CHARS = 30000
MAX_CONTEXT_CHARS = 45000
MAX_FILE_BYTES = 250000
MAX_CHANGED_FILES = 8
COMMAND_TIMEOUT = 1800

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache",
    "target", "build", "dist", ".terraform",
}

CONFIG_EXTENSIONS = {
    ".yaml", ".yml", ".json", ".toml", ".ini",
    ".properties", ".xml", ".tf", ".hcl",
    ".sh", ".ps1", ".conf", ".cfg", ".service",
}

DEVOPS_DIR_NAMES = {
    ".github", ".gitlab", "ci", "cd", "deploy",
    "deployment", "infra", "infrastructure",
    "terraform", "ansible", "helm", "k8s",
    "kubernetes", "scripts", "monitoring",
    "observability", "docker", "platform",
    "devops", "pipelines", "workflow",
}

PROTECTED_EXACT_FILES = {
    Path("stage_runner.py"),
    Path("ci-result.json"),
    Path("ci-failure.log"),
    Path("aiops-changes.patch"),
}

PROTECTED_DIR_PARTS = {
    ".git", ".venv", "venv", "node_modules",
    "__pycache__", "target", "dist", "build",
}

PROTECTED_SOURCE_DIRS = {
    "src", "source", "app", "application",
}

SECRET_FILE_NAMES = {
    ".env", ".env.local", ".env.production",
    "credentials", "secrets", "id_rsa",
    "id_ed25519", "known_hosts",
}

SECRET_EXTENSIONS = {
    ".pem", ".key", ".p12", ".pfx", ".keystore",
}

SECRET_NAME_PATTERN = re.compile(
    r"(?i)(secret|credential|password|private.?key|"
    r"access.?key|token|api.?key)"
)

SECRET_VALUE_PATTERNS = [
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

ERROR_CATEGORIES = {
    "BUILD_AND_DEPENDENCIES": [
        "compilation error", "cannot find symbol",
        "dependency resolution", "could not resolve",
        "failed to execute goal", "npm err",
        "package not found", "build failed",
    ],
    "TEST_INFRASTRUCTURE": [
        "surefire", "junit", "pytest",
        "test infrastructure", "connection refused",
        "failed to start test", "test execution failed",
    ],
    "CODE_QUALITY": [
        "sonarqube", "sonar-scanner", "quality gate",
        "analysis failed", "scanner failed",
    ],
    "CONTAINERIZATION": [
        "docker build", "failed to solve",
        "dockerfile", "image build failed",
        "container failed",
    ],
    "CONTAINER_SECURITY": [
        "trivy", "vulnerability", "misconfiguration",
        "security scan", "secret finding",
    ],
    "KUBERNETES_AND_ORCHESTRATION": [
        "kubectl", "helm", "pod crashloop",
        "imagepullbackoff", "errimagepull",
        "deployment unavailable",
    ],
    "CLOUD_AND_INFRASTRUCTURE": [
        "terraform", "cloudformation", "bicep",
        "infrastructure", "resource not found",
        "provisioning failed",
    ],
    "NETWORK_AND_EXTERNAL_SERVICES": [
        "temporary failure in name resolution",
        "connection timed out", "connection reset",
        "502 bad gateway", "503 service unavailable",
        "429 too many requests", "rate limit",
        "tls handshake", "certificate verify failed",
    ],
    "SECURITY_AND_PERMISSIONS": [
        "permission denied", "access denied",
        "unauthorized", "forbidden",
        "authentication failed", "access token",
        "iam", "rbac",
    ],
    "DEPLOYMENT": [
        "deployment failed", "rollout failed",
        "readiness probe", "liveness probe",
        "health check failed", "container exited",
    ],
    "RUNNER_AND_RESOURCES": [
        "no space left on device", "out of memory",
        "disk quota", "runner unavailable",
        "command not found", "resource exhausted",
    ],
    "ARTIFACTS_AND_REPOSITORIES": [
        "artifact not found", "upload-artifact",
        "download-artifact", "registry",
        "package repository", "image pull",
    ],
    "REPORTING_AND_AUTOMATION": [
        "smtp", "mailtrap", "notification",
        "report generation", "pull request",
        "git push", "api integration",
    ],
}


def default_state():
    return {
        "schema_version": 3,
        "success": False,
        "recovery_attempts": 0,
        "repair_applied": False,
        "failed_stage": None,
        "root_cause": "",
        "error_category": "UNKNOWN",
        "stage_statuses": {},
        "events": [],
        "stage_logs": {},
        "repair_history": [],
        "final_ai_report": "",
    }


def save_state(state):
    temporary = STATE_FILE.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(state, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    temporary.replace(STATE_FILE)


def load_state():
    state = default_state()

    if STATE_FILE.exists():
        saved = json.loads(STATE_FILE.read_text(encoding="utf-8"))

        if not isinstance(saved, dict):
            raise ValueError("Pipeline state must be a JSON object.")

        # Reject unexpected state versions instead of silently
        # resetting the global recovery counter.
        version = saved.get("schema_version", 3)
        if version != 3:
            raise ValueError(
                f"Unsupported pipeline state version: {version}"
            )

        state.update(saved)

    for field in ("stage_statuses", "stage_logs"):
        if not isinstance(state.get(field), dict):
            raise ValueError(f"Invalid state field: {field}")

    for field in ("events", "repair_history"):
        if not isinstance(state.get(field), list):
            raise ValueError(f"Invalid state field: {field}")

    attempts = state.get("recovery_attempts")

    if type(attempts) is not int or not 0 <= attempts <= 3:
        raise ValueError("Invalid global recovery counter.")

    return state


def redact(value):
    value = str(value)

    # Replace known secret environment variable values.
    for key, secret in os.environ.items():
        if (
            secret
            and len(secret) >= 6
            and any(word in key.upper() for word in (
                "KEY", "TOKEN", "PASSWORD", "SECRET",
                "CREDENTIAL", "USERNAME",
            ))
        ):
            value = value.replace(secret, "[REDACTED]")

    for pattern in SECRET_VALUE_PATTERNS:
        value = pattern.sub("[REDACTED]", value)

    return value


def add_event(state, event_type, stage, message, **details):
    state["events"].append({
        "time_utc": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
        ),
        "type": event_type,
        "stage": stage,
        "message": redact(message)[:6000],
        "details": details,
    })
    save_state(state)


def classify_error(stage, logs):
    combined = (stage + "\n" + logs).lower()

    for category, indicators in ERROR_CATEGORIES.items():
        if any(item in combined for item in indicators):
            return category

    return "UNKNOWN_OR_UNCLASSIFIED"


def run_command(command):
    print("\n========== EXECUTING STAGE ==========")
    print("Command:", shlex.join(command))

    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            env=os.environ.copy(),
        )

        output = redact(
            (result.stdout or "")
            + "\n"
            + (result.stderr or "")
        )

        print(output[-12000:])

        return result.returncode == 0, output, result.returncode

    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""

        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")

        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")

        output = redact(
            stdout + "\n" + stderr
            + f"\nCommand timed out after {COMMAND_TIMEOUT} seconds."
        )

        return False, output, 124

    except Exception as exc:
        return False, redact(str(exc)), 1


def is_inside_repository(path):
    try:
        path.resolve().relative_to(ROOT)
        return True
    except ValueError:
        return False


def is_secret_path(path):
    name = path.name.lower()

    if name in SECRET_FILE_NAMES:
        return True

    if path.suffix.lower() in SECRET_EXTENSIONS:
        return True

    if SECRET_NAME_PATTERN.search(name):
        return True

    return False


def is_application_or_test_source(path):
    parts = {part.lower() for part in path.parts}

    if parts.intersection(PROTECTED_SOURCE_DIRS):
        return True

    if any(part in {"test", "tests", "__tests__"} for part in parts):
        return True

    suffix = path.suffix.lower()

    # Do not edit application source or test code.
    if suffix in {
        ".java", ".class", ".kt", ".go", ".rs",
        ".c", ".cpp", ".h", ".cs", ".php",
        ".rb", ".swift", ".dart",
    }:
        return True

    # JavaScript/TypeScript source is protected unless the file
    # is clearly located in a DevOps automation directory.
    if suffix in {".js", ".jsx", ".ts", ".tsx"}:
        if not any(
            part.lower() in DEVOPS_DIR_NAMES
            for part in path.parts
        ):
            return True

    return False


def is_devops_configuration(path):
    if path in PROTECTED_EXACT_FILES:
        return False

    if not is_inside_repository(path):
        return False

    relative = path.relative_to(ROOT)

    if any(
        part.lower() in PROTECTED_DIR_PARTS
        for part in relative.parts
    ):
        return False

    if is_secret_path(relative):
        return False

    if is_application_or_test_source(relative):
        return False

    name = relative.name.lower()
    suffix = relative.suffix.lower()

    # Recognize common extensionless DevOps files.
    known_names = {
        "dockerfile", "makefile", "jenkinsfile",
        "containerfile", "procfile", "justfile",
        "gemfile", "rakefile",
    }

    if name in known_names:
        return True

    if suffix not in CONFIG_EXTENSIONS:
        return False

    # Python and shell scripts are eligible only in directories
    # clearly associated with DevOps automation.
    if suffix in {".sh", ".ps1", ".py"}:
        return any(
            part.lower() in DEVOPS_DIR_NAMES
            for part in relative.parts
        )

    return True


def discover_devops_files():
    discovered = []

    for directory, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(
            name for name in dirs
            if name not in SKIP_DIRS
        )

        base = Path(directory)

        for filename in files:
            path = base / filename

            if is_devops_configuration(path):
                discovered.append(
                    path.relative_to(ROOT).as_posix()
                )

    return sorted(discovered)


def read_file(relative_path):
    path = ROOT / relative_path

    if not is_inside_repository(path) or not path.is_file():
        return ""

    if path.stat().st_size > MAX_FILE_BYTES:
        return "[File omitted: exceeds context size limit]"

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace",
        )
        return redact(content)
    except OSError:
        return "[File could not be read]"


def collect_context(stage, logs):
    files = discover_devops_files()
    sections = []

    sections.append("FAILED STAGE:\n" + stage)
    sections.append(
        "ERROR CATEGORY:\n" + classify_error(stage, logs)
    )
    sections.append(
        "REPOSITORY FILES:\n" + "\n".join(files[:500])
    )

    remaining = MAX_CONTEXT_CHARS

    for relative_path in files:
        if remaining <= 0:
            break

        content = read_file(relative_path)

        if not content:
            continue

        section = (
            f"\n--- FILE: {relative_path} ---\n"
            + content
            + "\n--- END FILE ---\n"
        )

        sections.append(section)
        remaining -= len(section)

    sections.append(
        "\n--- FAILURE LOG ---\n"
        + redact(logs)[-MAX_LOG_CHARS:]
    )

    return "\n".join(sections)[:MAX_CONTEXT_CHARS + MAX_LOG_CHARS]


def stage_instructions():
    return """
ROLE: AUTONOMOUS AIOPS AND DEVOPS RECOVERY ENGINEER

Investigate the supplied failure using technical evidence.

Do not assume a particular programming language, cloud provider,
CI/CD system, build tool, container system or infrastructure tool.

Investigate all relevant DevOps configuration and automation
files discovered in the repository.

You may modify relevant DevOps configuration dynamically.
Do not use a hardcoded filename allowlist.

You MUST NOT modify:
- Application business logic or application source code.
- Test source, test assertions or expected results.
- Credentials, secret values, private keys or .env files.
- This recovery engine or its state files.

Do not skip tests, disable security scanners, bypass quality
gates, suppress findings or weaken authentication.

Do not introduce destructive production changes.
Do not escalate permissions to overcome an error.

For workflow, cloud, infrastructure and security changes,
preserve least privilege and existing security controls.

Only modify files that are directly relevant to the failure.
Preserve unrelated configuration and existing functionality.

Use the smallest evidence-supported correction.

Choose exactly one action:
- repair: a safe configuration correction is justified.
- retry: the failure is demonstrably transient.
- report_only: automatic correction is unsafe or unsupported.

Never invent successful validation results.
"""


def parse_ai_response(response_text):
    text = (response_text or "").strip()

    if text.startswith("```"):
        text = re.sub(
            r"^```(?:json)?\s*|\s*```$",
            "",
            text,
            flags=re.IGNORECASE,
        ).strip()

    result = json.loads(text)

    if not isinstance(result, dict):
        raise ValueError("AI response is not a JSON object.")

    if result.get("action") not in {
        "repair", "retry", "report_only",
    }:
        raise ValueError("Invalid AI recovery action.")

    return result


def ask_ai(stage, logs, state, feedback=""):
    api_key = os.environ.get("GEMINI_API_KEY")

    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is unavailable.")

    from google import genai

    client = genai.Client(api_key=api_key)

    prompt = f"""
{stage_instructions()}

RECOVERY ATTEMPTS ALREADY USED:
{state["recovery_attempts"]} of {MAX_RECOVERY_ATTEMPTS}

REPOSITORY AND FAILURE EVIDENCE:
{collect_context(stage, logs)}

PREVIOUS VALIDATION FEEDBACK:
{feedback or "None"}

Return valid JSON only.

For a repair:
{{
  "action": "repair",
  "root_cause": "Evidence-based root cause",
  "evidence": ["Specific log or configuration evidence"],
  "reason": "Why the correction is appropriate",
  "changes": [
    {{
      "file": "relative/path/to/configuration-file",
      "content": "Complete replacement file content"
    }}
  ]
}}

For a transient retry:
{{
  "action": "retry",
  "root_cause": "Transient failure",
  "evidence": ["Evidence"],
  "reason": "Why retrying is appropriate"
}}

For report only:
{{
  "action": "report_only",
  "root_cause": "Diagnosis",
  "evidence": ["Evidence"],
  "reason": "Why automatic correction is inappropriate"
}}

Do not return partial file contents.
Do not include files that do not need changes.
Do not propose application source or test changes.
"""

    last_error = None

    for attempt in range(1, MAX_GEMINI_REQUESTS + 1):
        try:
            response = client.models.generate_content(
                model=MODEL,
                contents=prompt,
            )

            if not response.text:
                raise ValueError("AI returned an empty response.")

            return parse_ai_response(response.text)

        except Exception as exc:
            last_error = exc
            error = str(exc).lower()

            if any(term in error for term in (
                "429", "quota", "resource_exhausted",
                "rate limit",
            )):
                raise RuntimeError(
                    "Gemini quota or rate limit reached."
                ) from exc

            if attempt < MAX_GEMINI_REQUESTS:
                time.sleep(attempt * 3)

    raise RuntimeError(
        f"Gemini recovery request failed: {last_error}"
    )


def validate_yaml(content):
    try:
        import yaml
    except ImportError:
        # Do not claim full YAML validation if PyYAML is absent.
        if "\t" in content:
            raise ValueError(
                "YAML contains tab characters; install PyYAML "
                "for complete YAML validation."
            )
        if not content.strip():
            raise ValueError("YAML file is empty.")
        return "basic_checks_only"

    yaml.safe_load(content)
    return "yaml_parsed"


def validate_content(relative_path, content):
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Proposed content is empty.")

    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("Proposed file exceeds the size limit.")

    path = Path(relative_path)
    suffix = path.suffix.lower()
    name = path.name.lower()

    if suffix in {".yaml", ".yml"}:
        validate_yaml(content)

    elif suffix == ".json":
        json.loads(content)

    elif suffix == ".xml" or name == "pom.xml":
        ET.fromstring(content)

    elif suffix == ".toml":
        import tomllib
        tomllib.loads(content)

    elif suffix == ".properties":
        for line in content.splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "!")):
                if "=" not in line and ":" not in line:
                    raise ValueError(
                        f"Malformed properties line: {line}"
                    )

    elif name in {"dockerfile", "containerfile"}:
        if not re.search(r"(?im)^\s*FROM\s+\S+", content):
            raise ValueError("Dockerfile has no valid FROM instruction.")

    elif suffix == ".tf":
        if not content.strip():
            raise ValueError("Terraform configuration is empty.")

    elif suffix in {".sh", ".ps1"}:
        if "\x00" in content:
            raise ValueError("Script contains a null byte.")

    elif suffix == ".py":
        compile(content, relative_path, "exec")

    # Reject embedded private keys and common credential assignments.
    if "-----BEGIN PRIVATE KEY-----" in content:
        raise ValueError("Private key material is prohibited.")

    if re.search(
        r"(?im)^\s*(GEMINI_API_KEY|MAILTRAP_PASSWORD|"
        r"MAILTRAP_USERNAME)\s*=\s*['\"]?[^$][^\s'\"]+",
        content,
    ):
        raise ValueError(
            "Hardcoded credentials are prohibited."
        )


def validate_workflow_security(relative_path, content):
    path = Path(relative_path)

    if ".github" not in path.parts or "workflows" not in path.parts:
        return

    # Reject obvious permission escalation and unsafe workflow patterns.
    dangerous_patterns = [
        r"(?im)^\s*permissions\s*:\s*write-all\s*$",
        r"(?im)^\s*pull_request_target\s*:",
        r"(?im)^\s*persist-credentials\s*:\s*true\s*$",
    ]

    for pattern in dangerous_patterns:
        if re.search(pattern, content):
            raise ValueError(
                "Workflow change contains a security-sensitive "
                "pattern requiring human review."
            )

    # Prevent common secret exposure through shell output.
    if re.search(
        r"(?im)^\s*run\s*:.*echo\s+.*secrets\.",
        content,
    ):
        raise ValueError(
            "Workflow appears to print a secret."
        )


def validate_changes(changes):
    if not isinstance(changes, list) or not changes:
        raise ValueError("AI proposed no file changes.")

    if len(changes) > MAX_CHANGED_FILES:
        raise ValueError("Too many files proposed for one repair.")

    validated = []
    seen = set()

    for change in changes:
        if not isinstance(change, dict):
            raise ValueError("Invalid file change object.")

        relative = change.get("file")
        content = change.get("content")

        if not isinstance(relative, str) or not relative:
            raise ValueError("Invalid file path.")

        path = Path(relative)

        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Unsafe file path.")

        normalized = path.as_posix()

        if normalized in seen:
            raise ValueError("Duplicate file in repair.")

        seen.add(normalized)

        target = ROOT / path

        if not is_inside_repository(target):
            raise ValueError("File is outside the repository.")

        if target.is_symlink():
            raise ValueError("Symbolic-link changes are prohibited.")

        if not target.exists() or not target.is_file():
            raise ValueError(
                "Only existing repository files may be modified."
            )

        if not is_devops_configuration(target):
            raise ValueError(
                f"File is outside the permitted DevOps scope: {relative}"
            )

        validate_content(normalized, content)
        validate_workflow_security(normalized, content)

        current = target.read_text(
            encoding="utf-8",
            errors="replace",
        )

        if current == content:
            raise ValueError(f"No change proposed for {relative}.")

        validated.append(
            (target, content.rstrip() + "\n")
        )

    return validated


def save_git_patch():
    result = subprocess.run(
        ["git", "diff", "--binary", "--"],
        cwd=ROOT,
        capture_output=True,
        text=False,
        timeout=60,
    )

    if result.returncode != 0:
        raise RuntimeError(
            "Unable to create Git patch: "
            + result.stderr.decode(errors="replace")
        )

    PATCH_FILE.write_bytes(result.stdout)


def apply_changes(validated):
    # Validate every proposed file before writing any of them.
    for target, content in validated:
        target.write_text(content, encoding="utf-8")

    save_git_patch()


def fail(state, stage, logs, reason):
    state["success"] = False
    state["failed_stage"] = stage
    state["root_cause"] = redact(reason)
    state["error_category"] = classify_error(stage, logs)
    state["stage_statuses"][stage] = "FAILED"
    state["stage_logs"][stage] = redact(logs)[-MAX_LOG_CHARS:]

    LOG_FILE.write_text(
        redact(logs),
        encoding="utf-8",
    )

    add_event(
        state,
        "stage_failed",
        stage,
        reason,
        error_category=state["error_category"],
    )

    print("\nPIPELINE STAGE FAILED")
    print("Stage:", stage)
    print("Category:", state["error_category"])
    print("Reason:", reason)

    return 1


def run_stage(stage, command):
    state = load_state()

    if not command:
        raise ValueError("A command must be supplied after --.")

    if state["stage_statuses"].get(stage) in {
        "PASSED",
        "PASSED AFTER AI RECOVERY",
    }:
        print(f"{stage} already passed; not rerunning.")
        return 0

    success, logs, return_code = run_command(command)

    if success:
        state["stage_statuses"][stage] = "PASSED"
        state["stage_logs"][stage] = logs[-MAX_LOG_CHARS:]

        add_event(
            state,
            "stage_passed",
            stage,
            "Stage command completed successfully.",
            return_code=return_code,
        )

        save_state(state)
        return 0

    state["failed_stage"] = stage
    state["stage_statuses"][stage] = "FAILED"
    state["stage_logs"][stage] = logs[-MAX_LOG_CHARS:]
    state["error_category"] = classify_error(stage, logs)

    LOG_FILE.write_text(logs, encoding="utf-8")
    save_state(state)

    feedback = ""

    while state["recovery_attempts"] < MAX_RECOVERY_ATTEMPTS:
        try:
            decision = ask_ai(stage, logs, state, feedback)

        except Exception as exc:
            return fail(
                state,
                stage,
                logs,
                f"AI recovery unavailable: {redact(exc)}",
            )

        action = decision["action"]
        root_cause = str(
            decision.get("root_cause", "Not established")
        )

        state["root_cause"] = redact(root_cause)
        state["error_category"] = classify_error(stage, logs)

        add_event(
            state,
            "ai_diagnosis",
            stage,
            root_cause,
            action=action,
            evidence=decision.get("evidence", []),
            reason=decision.get("reason", ""),
        )

        if action == "report_only":
            return fail(
                state,
                stage,
                logs,
                decision.get("reason", root_cause),
            )

        # Each repair or retry consumes one global recovery attempt.
        state["recovery_attempts"] += 1
        attempt = state["recovery_attempts"]
        save_state(state)

        if action == "repair":
            try:
                validated = validate_changes(
                    decision.get("changes")
                )

                apply_changes(validated)
                state["repair_applied"] = True

                changed_files = [
                    path.relative_to(ROOT).as_posix()
                    for path, _ in validated
                ]

                state["repair_history"].append({
                    "stage": stage,
                    "attempt": attempt,
                    "files": changed_files,
                    "root_cause": root_cause,
                })

                add_event(
                    state,
                    "repair_applied",
                    stage,
                    "Validated DevOps configuration changes applied.",
                    attempt=attempt,
                    files=changed_files,
                )

            except Exception as exc:
                feedback = (
                    "The proposed repair was rejected by validation. "
                    "No accepted correction was made. Reason: "
                    + redact(exc)
                )

                add_event(
                    state,
                    "repair_rejected",
                    stage,
                    feedback,
                    attempt=attempt,
                )

                save_state(state)

                if state["recovery_attempts"] >= MAX_RECOVERY_ATTEMPTS:
                    return fail(state, stage, logs, feedback)

                continue

        elif action == "retry":
            add_event(
                state,
                "transient_retry",
                stage,
                decision.get("reason", "AI recommended retry."),
                attempt=attempt,
            )

            # Bounded delay before a transient retry.
            time.sleep(min(2 ** attempt, 8))

        print(
            f"\nRecovery attempt {attempt}/"
            f"{MAX_RECOVERY_ATTEMPTS}: {stage}"
        )

        success, new_logs, return_code = run_command(command)
        logs = new_logs

        state["stage_logs"][stage] = logs[-MAX_LOG_CHARS:]

        if success:
            state["stage_statuses"][stage] = (
                "PASSED AFTER AI RECOVERY"
            )
            state["failed_stage"] = None

            add_event(
                state,
                "stage_recovered",
                stage,
                "Stage passed after recovery.",
                attempt=attempt,
                return_code=return_code,
            )

            save_state(state)
            save_git_patch()
            return 0

        state["stage_statuses"][stage] = (
            "FAILED - recovery unsuccessful"
        )

        add_event(
            state,
            "recovery_failed",
            stage,
            logs[-6000:],
            attempt=attempt,
            return_code=return_code,
        )

        save_state(state)

        feedback = (
            "The stage still fails after the previous recovery. "
            "Use the latest logs and repository evidence."
        )

    return fail(
        state,
        stage,
        logs,
        "The global recovery limit of three attempts was reached.",
    )


def main():
    if len(sys.argv) < 4 or "--" not in sys.argv:
        raise ValueError(
            "Usage: python stage_runner.py STAGE -- COMMAND [ARGUMENTS...]"
        )

    separator = sys.argv.index("--")

    stage_parts = sys.argv[1:separator]
    command = sys.argv[separator + 1:]

    if len(stage_parts) != 1:
        raise ValueError("Provide exactly one stage name.")

    stage = stage_parts[0].strip().lower()

    if not re.fullmatch(r"[a-z0-9_-]+", stage):
        raise ValueError("Invalid stage name.")

    if not command:
        raise ValueError("No stage command was supplied.")

    return run_stage(stage, command)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("AIOPS ENGINE ERROR:", redact(exc))
        sys.exit(1)
