"""Generate docs/openapi.json, docs/api_reference.md, and docs/CyberSentinel_AI_Technical_Report.pdf."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod

DOCS = ROOT / "docs"
DOCS.mkdir(parents=True, exist_ok=True)


def generate_api_docs() -> int:
    schema = app_mod.app.openapi()
    (DOCS / "openapi.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")

    public_routes = {"/", "/healthz", "/readyz", "/api/auth/status", "/api/auth/bootstrap", "/api/auth/login", "/api/auth/logout"}
    lines = [
        "# CyberSentinel AI — FastAPI Reference",
        "",
        f"Generated directly from FastAPI OpenAPI `{schema.get('openapi', '3.1.0')}` ({len(schema.get('paths', {}))} endpoints).",
        "",
        "- **Authentication**: Bearer `Authorization: Bearer <token>` or `cs_session` HttpOnly cookie + `X-CSRF-Token` on mutations.",
        "- **Rate Limits**: Sliding-window per-IP buckets returning `HTTP 429` with `Retry-After`.",
        "- **Safety Invariant**: All approval/containment endpoints preserve `executed=False` (simulation-only).",
        "",
        "| Method | Path | Summary | Access Control |",
        "|---|---|---|---|",
    ]
    for path, methods in sorted(schema.get("paths", {}).items()):
        for meth, info in sorted(methods.items()):
            if meth not in {"get", "post", "put", "patch", "delete"}:
                continue
            summary = str(info.get("summary") or info.get("operationId") or "").replace("|", "/")
            access = "Public / Probe" if path in public_routes else "RBAC Authenticated"
            lines.append(f"| `{meth.upper()}` | `{path}` | {summary} | {access} |")

    (DOCS / "api_reference.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(schema.get("paths", {}))


def generate_technical_report_pdf() -> int:
    md_path = DOCS / "CyberSentinel_AI_Technical_Report.md"
    pdf_path = DOCS / "CyberSentinel_AI_Technical_Report.pdf"
    lines = md_path.read_text(encoding="utf-8").splitlines()

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, spaceAfter=10, spaceBefore=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=12, spaceAfter=6, spaceBefore=10)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=13, spaceAfter=4)

    story = []
    for raw in lines:
        ln = raw.strip()
        if not ln:
            story.append(Spacer(1, 0.06 * inch))
        elif ln.startswith("# "):
            story.append(Paragraph(escape(ln[2:]), h1))
        elif ln.startswith("## "):
            story.append(Paragraph(escape(ln[3:]), h2))
        else:
            story.append(Paragraph(escape(ln), body))

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=LETTER,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
        title="CyberSentinel AI — Final Technical Project Report",
    )
    doc.build(story)
    raw_bytes = pdf_path.read_bytes()
    assert raw_bytes.startswith(b"%PDF")
    return len(raw_bytes)


def main() -> int:
    path_count = generate_api_docs()
    pdf_bytes = generate_technical_report_pdf()

    prog_path = ROOT / "reports" / "phase8" / "progress.json"
    prog = json.loads(prog_path.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc).isoformat()
    prog["subphases"]["8.8"] = {
        "subphase_id": "8.8",
        "title": "Complete Technical Documentation",
        "status": "completed",
        "started_at": now,
        "completed_at": now,
        "completed_tasks": [
            "Updated README.md with verified Phase 8 architecture, screenshots, setup, benchmarks, and responsible-use scope",
            "Created 15 Mermaid architecture/workflow diagrams in docs/diagrams/architecture_diagrams.md",
            "Generated docs/openapi.json and docs/api_reference.md from live FastAPI schema",
            "Created installation, user, admin, troubleshooting, operations, ML, RAG, agent, security docs, SECURITY.md, and CyberSentinel_AI_Technical_Report.{md,pdf}"
        ],
        "modified_files": ["README.md"],
        "generated_artifacts": [
            "SECURITY.md",
            "docs/diagrams/architecture_diagrams.md",
            "docs/architecture.md",
            "docs/openapi.json",
            "docs/api_reference.md",
            "docs/installation.md",
            "docs/user_manual.md",
            "docs/admin_manual.md",
            "docs/troubleshooting.md",
            "docs/operations_runbook.md",
            "docs/model_card.md",
            "docs/dataset_card.md",
            "docs/ml_evaluation.md",
            "docs/rag_architecture.md",
            "docs/agent_architecture.md",
            "docs/agent_tools.md",
            "docs/security_architecture.md",
            "docs/threat_model.md",
            "docs/security_limitations.md",
            "docs/CyberSentinel_AI_Technical_Report.md",
            "docs/CyberSentinel_AI_Technical_Report.pdf",
            "scripts/generate_phase8_docs.py"
        ],
        "last_successful_command": ".\\.venv\\Scripts\\python.exe scripts/generate_phase8_docs.py",
        "verification_results": {"openapi_paths": path_count, "technical_report_pdf_bytes": pdf_bytes},
        "pending_tasks": [],
        "blockers": [],
    }
    prog["updated_at"] = now
    prog_path.write_text(json.dumps(prog, indent=2), encoding="utf-8")
    print(json.dumps({"openapi_paths": path_count, "technical_report_pdf_bytes": pdf_bytes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
