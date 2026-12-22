"""
Beast403 — one-click runner for the 40 lab targets.

Automates the 40 manual runs. For each target it runs the tool and prints
what the tool reports. No labels, no ground truth, no right/wrong, no
metrics. It only runs and records.

    python benchmark.py
    python benchmark.py --min-confidence 0.6 --out results.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
from types import SimpleNamespace

from beast403.cli import run
from beast403.core.models import Verdict


# The 40 targets to run: (base_url, path)
TARGETS = [
    ("http://localhost:8001", "/admin/"),
    ("http://localhost:8001", "/internal/metrics"),
    ("http://localhost:8001", "/reports"),
    ("http://localhost:8001", "/api/private/config"),
    ("http://localhost:8001", "/app/settings"),
    ("http://localhost:8001", "/.env"),
    ("http://localhost:8001", "/.git/config"),
    ("http://localhost:8001", "/backup.zip"),
    ("http://localhost:8001", "/composer.lock"),
    ("http://localhost:8001", "/config/database.yml"),
    ("http://localhost:8001", "/.svn/entries"),
    ("http://localhost:8001", "/.DS_Store"),
    ("http://localhost:8001", "/.env.bak"),
    ("http://localhost:8002", "/wp-admin"),
    ("http://localhost:8002", "/admin/export"),
    ("http://localhost:8002", "/server-info"),
    ("http://localhost:8002", "/api/v2/tokens"),
    ("http://localhost:8002", "/beta"),
    ("http://localhost:8002", "/wp-config.php"),
    ("http://localhost:8002", "/.htaccess"),
    ("http://localhost:8002", "/xmlrpc.php"),
    ("http://localhost:8002", "/cgi-bin/"),
    ("http://localhost:8002", "/.git/config"),
    ("http://localhost:8002", "/wp-content/debug.log"),
    ("http://localhost:8002", "/.env"),
    ("http://localhost:8002", "/.svn/entries"),
    ("http://localhost:8003", "/admin"),
    ("http://localhost:8003", "/internal/debug"),
    ("http://localhost:8003", "/api/v1/reports"),
    ("http://localhost:8003", "/api/v1/users/export"),
    ("http://localhost:8003", "/account"),
    ("http://localhost:8003", "/billing"),
    ("http://localhost:8003", "/api/v1/admin/purge"),
    ("http://localhost:8003", "/.env"),
    ("http://localhost:8003", "/secrets.json"),
    ("http://localhost:8003", "/api/internal/keys"),
    ("http://localhost:8003", "/api/v1/admin/reset"),
    ("http://localhost:8003", "/backup.tar"),
    ("http://localhost:8003", "/.aws/credentials"),
    ("http://localhost:8003", "/id_rsa"),
]


async def scan(base, path):
    args = SimpleNamespace(url=base, path=path, concurrency=15, delay_ms=0,
                           timeout=8.0, engine="raw", public_path="/",
                           auth_header=None, params=False)
    return await run(args)


async def main_async(min_conf, out_path):
    records = []
    for base, path in TARGETS:
        findings = await scan(base, path)
        hits = sorted((f for f in findings
                       if f.verdict == Verdict.BYPASS and f.confidence >= min_conf),
                      key=lambda f: f.confidence, reverse=True)

        print(f"\n=== {base}{path}  "
              f"({len(hits)} bypass of {len(findings)} probes) " + "=" * 12)
        if hits:
            for f in hits:
                print(f"  {f.confidence:4.0%} [{f.probe.technique}] {f.probe.label}")
                print(f"        {', '.join(f.reasons)}")
                print(f"        {f.curl()}")
        else:
            print("  (no bypass reported)")

        records.append({
            "base": base, "path": path,
            "probes": len(findings), "bypasses": len(hits),
            "findings": [{
                "technique": f.probe.technique, "label": f.probe.label,
                "verdict": f.verdict.value, "confidence": round(f.confidence, 4),
                "reasons": f.reasons, "curl": f.curl(),
            } for f in sorted(findings, key=lambda f: f.confidence, reverse=True)],
        })

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"min_confidence": min_conf, "targets": records},
                  fh, ensure_ascii=False, indent=2)
    print(f"\n[*] ran {len(TARGETS)} targets -> {out_path}")


def main():
    p = argparse.ArgumentParser(prog="beast403-benchmark")
    p.add_argument("--min-confidence", type=float, default=0.6)
    p.add_argument("--out", default="results.json")
    a = p.parse_args()
    asyncio.run(main_async(a.min_confidence, a.out))


if __name__ == "__main__":
    main()
