"""
SuricataMCP Server — A comprehensive MCP server for Suricata IDS/IPS.

Capabilities:
  1. Core Suricata — version, help, run against PCAPs, parse alerts/stats
  2. Rule Analysis — via suricata-check (parse, validate, lint rules)
  3. Rule Management — create, edit, enable/disable rules
"""

import asyncio
import json
import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from config import settings

# ---------------------------------------------------------------------------
# Server setup
# ---------------------------------------------------------------------------
mcp = FastMCP("SuricataMCP")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class SuricataError(Exception):
    """Structured error for Suricata command failures."""

    def __init__(self, message: str, exit_code: int | None = None, stdout: str = "", stderr: str = ""):
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr

    def __str__(self) -> str:
        parts = [f"[Exit {self.exit_code}] {self.message}"]
        if self.stdout:
            parts.append(f"STDOUT: {self.stdout}")
        if self.stderr:
            parts.append(f"STDERR: {self.stderr}")
        return "\n".join(parts)


async def _run_suricata(args: list[str], timeout: int = 300) -> str:
    """Run the Suricata binary with *args* and return decoded stdout."""
    exe = shutil.which("suricata") or str(Path(settings.suricata_dir) / settings.suricata_exe)

    try:
        proc = await asyncio.create_subprocess_exec(
            exe,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise SuricataError(f"Command timed out after {timeout}s", exit_code=None)

        out = stdout.decode().strip()
        err = stderr.decode().strip()

        if proc.returncode != 0:
            raise SuricataError("Non-zero exit code", exit_code=proc.returncode, stdout=out, stderr=err)
        return out

    except FileNotFoundError:
        raise SuricataError(f"Suricata binary not found at: {exe}")


def _read_log(directory: str, filename: str) -> str:
    """Read a Suricata log file from a results directory."""
    path = Path(directory) / filename
    if not path.exists():
        raise SuricataError(f"Log file not found: {path}")
    return path.read_text(encoding="utf-8")


def _parse_fast_log(raw: str) -> list[dict[str, str]]:
    """Parse fast.log lines into structured alert dicts."""
    alerts: list[dict[str, str]] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # fast.log format: MM/DD/YYYY-HH:MM:SS.FFFFFF  [**] [gid:sid:rev] MSG [**] ...
        match = re.match(
            r"(?P<timestamp>\S+)\s+\[\*\*\]\s+\[(?P<gid_sid_rev>[^\]]+)\]\s+(?P<msg>.+?)\s+\[\*\*\]\s*(?P<rest>.*)",
            line,
        )
        if match:
            alerts.append(match.groupdict())
        else:
            alerts.append({"raw": line})
    return alerts


def _parse_eve_json(directory: str) -> list[dict]:
    """Parse eve.json from a results directory, return list of events."""
    path = Path(directory) / "eve.json"
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").strip().splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


# ═════════════════════════════════════════════════════════════════════════
# 1. CORE SURICATA TOOLS
# ═════════════════════════════════════════════════════════════════════════


@mcp.tool()
async def get_suricata_version() -> str:
    """Get the installed Suricata version string."""
    return await _run_suricata(["-V"])


@mcp.tool()
async def get_suricata_help() -> str:
    """Get Suricata CLI help output."""
    return await _run_suricata(["-h"])


@mcp.tool()
async def get_suricata_build_info() -> str:
    """Get Suricata build information including features and libraries."""
    return await _run_suricata(["--build-info"])


@mcp.tool()
async def analyze_pcap(pcap_path: str, output_dir: str | None = None) -> dict[str, Any]:
    """
    Run Suricata against a PCAP file and return alerts, stats, and EVE JSON events.

    Args:
        pcap_path: Path to the .pcap or .pcapng file to analyze.
        output_dir: Directory to store Suricata output. If None, a temp directory is used.

    Returns:
        Dictionary with keys: alerts (parsed fast.log), stats (raw stats.log),
        eve_events (parsed eve.json), and output_dir.
    """
    if not Path(pcap_path).exists():
        raise SuricataError(f"PCAP file not found: {pcap_path}")

    cleanup = False
    if output_dir is None:
        output_dir = tempfile.mkdtemp(prefix="suricata_results_")
        cleanup = False  # keep for caller inspection; they can delete later
    else:
        Path(output_dir).mkdir(parents=True, exist_ok=True)

    await _run_suricata(["-r", pcap_path, "-l", output_dir])

    # Gather results
    fast_raw = ""
    stats_raw = ""
    try:
        fast_raw = _read_log(output_dir, "fast.log")
    except SuricataError:
        pass
    try:
        stats_raw = _read_log(output_dir, "stats.log")
    except SuricataError:
        pass

    eve_events = _parse_eve_json(output_dir)
    alerts = _parse_fast_log(fast_raw) if fast_raw else []

    return {
        "output_dir": output_dir,
        "alert_count": len(alerts),
        "alerts": alerts,
        "eve_event_count": len(eve_events),
        "eve_events": eve_events[:100],  # cap to avoid huge payloads
        "stats": stats_raw[:5000] if stats_raw else "No stats generated.",
    }


@mcp.tool()
async def get_alerts_from_pcap(pcap_path: str, output_dir: str | None = None) -> list[dict[str, str]]:
    """
    Run Suricata on a PCAP and return only the parsed alerts from fast.log.

    Args:
        pcap_path: Path to the .pcap file.
        output_dir: Optional output directory.
    """
    result = await analyze_pcap(pcap_path, output_dir)
    return result["alerts"]


@mcp.tool()
async def get_stats_from_pcap(pcap_path: str, output_dir: str | None = None) -> str:
    """
    Run Suricata on a PCAP and return the stats.log output.

    Args:
        pcap_path: Path to the .pcap file.
        output_dir: Optional output directory.
    """
    result = await analyze_pcap(pcap_path, output_dir)
    return result["stats"]


@mcp.tool()
async def get_eve_events_from_pcap(
    pcap_path: str,
    output_dir: str | None = None,
    event_type: str | None = None,
) -> list[dict]:
    """
    Run Suricata on a PCAP and return EVE JSON events, optionally filtered by event_type.

    Args:
        pcap_path: Path to the .pcap file.
        output_dir: Optional output directory.
        event_type: Filter events by type (e.g. 'alert', 'dns', 'http', 'tls', 'flow').
    """
    result = await analyze_pcap(pcap_path, output_dir)
    events = result["eve_events"]
    if event_type:
        events = [e for e in events if e.get("event_type") == event_type]
    return events


# ═════════════════════════════════════════════════════════════════════════
# 2. RULE ANALYSIS TOOLS (via suricata-check)
# ═════════════════════════════════════════════════════════════════════════

def _ensure_suricata_check():
    """Import suricata_check, raising a clear error if not installed."""
    try:
        import suricata_check
        return suricata_check
    except ImportError:
        raise SuricataError(
            "suricata-check is not installed. Install with: pip install suricata-check"
        )


@mcp.tool()
async def analyze_rule(rule_text: str) -> dict[str, Any]:
    """
    Analyze a single Suricata rule for quality issues using suricata-check.

    Args:
        rule_text: The raw Suricata rule string.

    Returns:
        Dictionary with the parsed rule, list of issues found, and issue count.
    """
    sc = _ensure_suricata_check()

    parsed = sc.utils.rule.parse(rule_text)
    if parsed is None:
        raise SuricataError("Failed to parse the rule. Ensure it is a valid Suricata rule.")

    report = sc.analyze_rule(parsed)

    issues = []
    for issue in report.issues:
        issues.append({
            "code": issue.code,
            "message": issue.message,
        })

    return {
        "rule": str(report.rule),
        "issue_count": len(issues),
        "issues": issues,
    }


@mcp.tool()
async def analyze_rule_with_checkers(
    rule_text: str,
    include_patterns: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """
    Analyze a Suricata rule with specific checker filters.

    Args:
        rule_text: The raw Suricata rule string.
        include_patterns: Regex patterns for checkers to include (e.g. ["M.*"] for metadata only).
        exclude_patterns: Regex patterns for checkers to exclude.

    Returns:
        Dictionary with rule text, issues, and issue count.
    """
    sc = _ensure_suricata_check()

    parsed = sc.utils.rule.parse(rule_text)
    if parsed is None:
        raise SuricataError("Failed to parse the rule.")

    include = tuple(include_patterns) if include_patterns else (".*",)
    exclude = tuple(exclude_patterns) if exclude_patterns else ()
    checkers = sc.get_checkers(include=include, exclude=exclude)

    report = sc.analyze_rule(parsed, checkers=checkers)

    issues = [{"code": i.code, "message": i.message} for i in report.issues]
    return {
        "rule": str(report.rule),
        "issue_count": len(issues),
        "issues": issues,
    }


@mcp.tool()
async def analyze_ruleset_file(
    rules_file_path: str,
    evaluate_disabled: bool = False,
) -> dict[str, Any]:
    """
    Analyze an entire Suricata rules file for quality issues.

    Args:
        rules_file_path: Path to a .rules file.
        evaluate_disabled: Whether to also evaluate commented-out/disabled rules.

    Returns:
        Summary with total rules, rules with issues, and per-rule details.
    """
    sc = _ensure_suricata_check()

    if not Path(rules_file_path).exists():
        raise SuricataError(f"Rules file not found: {rules_file_path}")

    ruleset_report = sc.process_rules_file(rules_file_path, evaluate_disabled=evaluate_disabled)

    results = []
    rules_with_issues = 0
    total_issues = 0

    for rule_report in ruleset_report.rules:
        issues = [{"code": i.code, "message": i.message} for i in rule_report.issues]
        if issues:
            rules_with_issues += 1
            total_issues += len(issues)
        results.append({
            "rule": str(rule_report.rule),
            "issue_count": len(issues),
            "issues": issues,
        })

    return {
        "file": rules_file_path,
        "total_rules": len(results),
        "rules_with_issues": rules_with_issues,
        "total_issues": total_issues,
        "rules": results[:200],  # cap output size
    }


# ═════════════════════════════════════════════════════════════════════════
# 3. RULE MANAGEMENT TOOLS
# ═════════════════════════════════════════════════════════════════════════

def _get_rules_path() -> Path:
    """Resolve the rules file path from settings."""
    return Path(settings.rules_file)


def _backup_rules(rules_path: Path) -> Path:
    """Create a timestamped backup of the rules file."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = rules_path.with_suffix(f".backup_{ts}.rules")
    shutil.copy2(rules_path, backup)
    return backup


@mcp.tool()
async def list_rules(
    rules_file: str | None = None,
    enabled_only: bool = False,
    disabled_only: bool = False,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """
    List Suricata rules from a rules file.

    Args:
        rules_file: Path to a .rules file. Uses config default if not provided.
        enabled_only: Only return enabled (uncommented) rules.
        disabled_only: Only return disabled (commented) rules.
        search: Filter rules containing this substring (case-insensitive).

    Returns:
        List of rule dicts with line_number, enabled status, sid, msg, and raw text.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()
    if not path.exists():
        raise SuricataError(f"Rules file not found: {path}")

    rules = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        disabled = stripped.startswith("#")
        rule_text = stripped.lstrip("#").strip()

        # Only consider lines that look like Suricata rules
        if not re.match(r"^(alert|pass|drop|reject|rejectboth|rejectdst|rejectsrc)\s+", rule_text):
            continue

        if enabled_only and disabled:
            continue
        if disabled_only and not disabled:
            continue

        # Extract SID and msg
        sid_match = re.search(r"sid\s*:\s*(\d+)", rule_text)
        msg_match = re.search(r'msg\s*:\s*"([^"]*)"', rule_text)

        entry = {
            "line_number": i,
            "enabled": not disabled,
            "sid": int(sid_match.group(1)) if sid_match else None,
            "msg": msg_match.group(1) if msg_match else None,
            "raw": stripped,
        }

        if search and search.lower() not in stripped.lower():
            continue

        rules.append(entry)

    return rules


@mcp.tool()
async def get_rule_by_sid(sid: int, rules_file: str | None = None) -> dict[str, Any] | None:
    """
    Find a specific rule by its SID.

    Args:
        sid: The Suricata rule SID to look for.
        rules_file: Path to a .rules file.

    Returns:
        Rule dict or None if not found.
    """
    rules = await list_rules(rules_file=rules_file)
    for r in rules:
        if r["sid"] == sid:
            return r
    return None


@mcp.tool()
async def enable_rule(sid: int, rules_file: str | None = None) -> dict[str, str]:
    """
    Enable a disabled rule by uncommenting it.

    Args:
        sid: SID of the rule to enable.
        rules_file: Path to the .rules file.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()
    if not path.exists():
        raise SuricataError(f"Rules file not found: {path}")

    _backup_rules(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"sid\s*:\s*{sid}\s*;")
    found = False

    for i, line in enumerate(lines):
        if pattern.search(line) and line.strip().startswith("#"):
            lines[i] = line.lstrip("#").lstrip()
            found = True
            break

    if not found:
        return {"status": "not_found", "message": f"No disabled rule with SID {sid} found."}

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"status": "enabled", "sid": str(sid)}


@mcp.tool()
async def disable_rule(sid: int, rules_file: str | None = None) -> dict[str, str]:
    """
    Disable an enabled rule by commenting it out.

    Args:
        sid: SID of the rule to disable.
        rules_file: Path to the .rules file.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()
    if not path.exists():
        raise SuricataError(f"Rules file not found: {path}")

    _backup_rules(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"sid\s*:\s*{sid}\s*;")
    found = False

    for i, line in enumerate(lines):
        stripped = line.strip()
        if pattern.search(line) and not stripped.startswith("#"):
            lines[i] = "# " + line
            found = True
            break

    if not found:
        return {"status": "not_found", "message": f"No enabled rule with SID {sid} found."}

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"status": "disabled", "sid": str(sid)}


@mcp.tool()
async def add_rule(
    rule_text: str,
    rules_file: str | None = None,
) -> dict[str, str]:
    """
    Append a new Suricata rule to the rules file.

    Args:
        rule_text: The full Suricata rule string to add.
        rules_file: Path to the .rules file.

    Returns:
        Confirmation with the SID of the added rule.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()

    # Validate it looks like a rule
    if not re.match(r"^(alert|pass|drop|reject|rejectboth|rejectdst|rejectsrc)\s+", rule_text.strip()):
        raise SuricataError("Invalid rule: must start with an action (alert, pass, drop, reject, etc.)")

    sid_match = re.search(r"sid\s*:\s*(\d+)", rule_text)
    if not sid_match:
        raise SuricataError("Invalid rule: missing sid keyword.")

    if path.exists():
        _backup_rules(path)

    with open(path, "a", encoding="utf-8") as f:
        f.write(rule_text.strip() + "\n")

    return {"status": "added", "sid": sid_match.group(1), "file": str(path)}


@mcp.tool()
async def edit_rule(
    sid: int,
    new_rule_text: str,
    rules_file: str | None = None,
) -> dict[str, str]:
    """
    Replace an existing rule (identified by SID) with new rule text.

    Args:
        sid: The SID of the rule to replace.
        new_rule_text: The replacement rule text.
        rules_file: Path to the .rules file.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()
    if not path.exists():
        raise SuricataError(f"Rules file not found: {path}")

    _backup_rules(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"sid\s*:\s*{sid}\s*;")
    found = False

    for i, line in enumerate(lines):
        if pattern.search(line):
            lines[i] = new_rule_text.strip()
            found = True
            break

    if not found:
        return {"status": "not_found", "message": f"No rule with SID {sid} found."}

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"status": "updated", "sid": str(sid)}


@mcp.tool()
async def delete_rule(sid: int, rules_file: str | None = None) -> dict[str, str]:
    """
    Remove a rule from the rules file by SID.

    Args:
        sid: The SID of the rule to delete.
        rules_file: Path to the .rules file.
    """
    path = Path(rules_file) if rules_file else _get_rules_path()
    if not path.exists():
        raise SuricataError(f"Rules file not found: {path}")

    _backup_rules(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"sid\s*:\s*{sid}\s*;")
    new_lines = []
    found = False

    for line in lines:
        if pattern.search(line):
            found = True
            continue
        new_lines.append(line)

    if not found:
        return {"status": "not_found", "message": f"No rule with SID {sid} found."}

    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return {"status": "deleted", "sid": str(sid)}


@mcp.tool()
async def validate_rule_syntax(rule_text: str) -> dict[str, Any]:
    """
    Validate a Suricata rule's syntax by running it through Suricata's engine.

    Args:
        rule_text: The Suricata rule to validate.

    Returns:
        Dictionary with valid (bool) and any error output.
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".rules", delete=False, encoding="utf-8") as f:
        f.write(rule_text.strip() + "\n")
        tmp_rules = f.name

    try:
        output = await _run_suricata(["-T", "-S", tmp_rules, "-l", tempfile.gettempdir()])
        return {"valid": True, "output": output}
    except SuricataError as e:
        return {"valid": False, "error": str(e)}
    finally:
        os.unlink(tmp_rules)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    print("🚀 Starting SuricataMCP Server")
    print(f"📂 Suricata dir: {settings.suricata_dir}")
    print(f"📄 Rules file:   {settings.rules_file}")
    mcp.run(transport="stdio")
