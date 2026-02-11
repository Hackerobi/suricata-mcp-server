"""
Quick test script for SuricataMCP tools.
Run: python test_tools.py
"""

import asyncio
import json

# Import tools directly from server
from server import (
    get_suricata_version,
    get_suricata_help,
    get_suricata_build_info,
    analyze_rule,
    analyze_rule_with_checkers,
    list_rules,
    validate_rule_syntax,
)


def section(title: str):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


async def main():
    # ── 1. Core Suricata ─────────────────────────────────────────────
    section("1. CORE SURICATA")

    print("\n[get_suricata_version]")
    try:
        version = await get_suricata_version()
        print(f"  ✅ {version}")
    except Exception as e:
        print(f"  ❌ {e}")

    print("\n[get_suricata_build_info]")
    try:
        info = await get_suricata_build_info()
        # Just show first 5 lines
        for line in info.splitlines()[:5]:
            print(f"  {line}")
        print("  ... (truncated)")
        print("  ✅ Build info retrieved")
    except Exception as e:
        print(f"  ❌ {e}")

    # ── 2. Rule Analysis (suricata-check) ────────────────────────────
    section("2. RULE ANALYSIS (suricata-check)")

    test_rule = 'alert ip any any -> any any (msg:"Test rule with issues"; sid:1;)'

    print(f"\n[analyze_rule]")
    print(f"  Rule: {test_rule}")
    try:
        result = await analyze_rule(test_rule)
        print(f"  ✅ Issues found: {result['issue_count']}")
        for issue in result["issues"]:
            print(f"     - [{issue['code']}] {issue['message']}")
    except Exception as e:
        print(f"  ❌ {type(e).__name__}: {e}")

    print(f"\n[analyze_rule_with_checkers] (metadata checkers only)")
    try:
        result = await analyze_rule_with_checkers(test_rule, include_patterns=["M.*"])
        print(f"  ✅ Issues found: {result['issue_count']}")
        for issue in result["issues"]:
            print(f"     - [{issue['code']}] {issue['message']}")
    except Exception as e:
        print(f"  ❌ {e}")

    # ── 3. Rule Management ───────────────────────────────────────────
    section("3. RULE MANAGEMENT")

    print("\n[list_rules] (first 5 rules)")
    try:
        rules = await list_rules()
        for r in rules[:5]:
            status = "✓" if r["enabled"] else "✗"
            print(f"  [{status}] SID {r['sid']}: {r['msg']}")
        print(f"  ✅ Total rules found: {len(rules)}")
    except Exception as e:
        print(f"  ❌ {e}")

    print("\n[list_rules] (search='dns', enabled only)")
    try:
        rules = await list_rules(search="dns", enabled_only=True)
        for r in rules[:3]:
            print(f"  SID {r['sid']}: {r['msg']}")
        print(f"  ✅ Matching rules: {len(rules)}")
    except Exception as e:
        print(f"  ❌ {e}")

    print("\n[validate_rule_syntax]")
    good_rule = 'alert http any any -> any any (msg:"Valid test"; content:"test"; sid:9999999; rev:1;)'
    try:
        result = await validate_rule_syntax(good_rule)
        status = "✅ Valid" if result["valid"] else f"❌ Invalid: {result.get('error', '')}"
        print(f"  {status}")
    except Exception as e:
        print(f"  ❌ {e}")

    # ── Summary ──────────────────────────────────────────────────────
    section("DONE")
    print("\n  All tests completed. Review results above.\n")


if __name__ == "__main__":
    asyncio.run(main())
