"""JSON and Markdown report writers."""

import json
from datetime import datetime, timezone
from pathlib import Path


def write_report(data: dict, output_dir: str = "reports") -> tuple[Path, Path]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"recon-{stamp}.json"
    md_path = directory / f"recon-{stamp}.md"

    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    homepage = data.get("homepage", {})
    lines = [
        "# WHALE Security Reconnaissance",
        "",
        f"- Target: {data.get('target')}",
        f"- Mode: {data.get('mode')}",
        f"- HTTP status: {homepage.get('status')}",
        f"- Requests sent: {data.get('request_policy', {}).get('actual_requests')}",
        "",
        "## DNS",
        "",
        ", ".join(data.get("dns", {}).get("addresses", [])) or "No addresses resolved.",
        "",
        "## TLS",
        "",
        f"- Verified: {data.get('tls', {}).get('verified')}",
        f"- Protocol: {data.get('tls', {}).get('protocol')}",
        f"- Cipher: {data.get('tls', {}).get('cipher')}",
        "",
        "## Public paths",
        "",
        "| Path | Status | Content type | Bytes |",
        "|---|---:|---|---:|",
    ]

    for item in data.get("public_paths", []):
        lines.append(
            f"| {item.get('path')} | {item.get('status')} | "
            f"{item.get('content_type') or '-'} | {item.get('bytes')} |"
        )

    lines.extend(["", "## JavaScript assets", ""])
    for item in data.get("javascript_assets", []):
        lines.append(
            f"- {item.get('url')} — HTTP {item.get('status')}, "
            f"{item.get('bytes')} bytes, SHA-256 {item.get('sha256')}"
        )

    lines.extend(["", "## Route candidates (not requested)", ""])
    routes = data.get("route_candidates", [])
    lines.extend([f"- {route}" for route in routes] if routes else ["None found."])

    lines.extend(["", "## Observations", ""])
    for item in data.get("observations", []):
        lines.append(f"### {item.get('title')} ({item.get('severity')})")
        lines.append("")
        lines.append(item.get("note", ""))
        lines.append("")
        for detail in item.get("details", []):
            lines.append(f"- {detail}")

    lines.extend([
        "",
        "---",
        "This report contains low-impact public-surface observations only. "
        "It does not establish exploitability.",
        "",
    ])
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
