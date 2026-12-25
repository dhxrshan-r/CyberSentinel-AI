"""Loaders converting structured and unstructured cybersecurity datasets into LangChain Documents."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

import yaml
from langchain_core.documents import Document

from rag.preprocessing import chunk_long_document, compute_content_hash, sanitize_metadata

ROOT = Path(__file__).resolve().parent.parent
KNOWLEDGE_DIR = ROOT / "data" / "knowledge"
MANIFEST_PATH = ROOT / "data" / "metadata" / "dataset_manifest.json"
AGENT_CFG_PATH = ROOT / "config" / "agent_config.yaml"


def _load_manifest_versions() -> Dict[str, str]:
    if not MANIFEST_PATH.exists():
        return {}
    try:
        m = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        return {k: str(v.get("version", "unknown")) for k, v in m.get("knowledge_sources", {}).items()}
    except Exception:
        return {}


def _load_rag_cfg() -> Dict[str, Any]:
    with open(AGENT_CFG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)["rag"]


def _dedup_documents(docs: List[Document]) -> List[Document]:
    """Remove empty documents and exact content duplicates before indexing."""
    seen_hashes: set[str] = set()
    unique: List[Document] = []
    for doc in docs:
        txt = (doc.page_content or "").strip()
        if len(txt) < 15:
            continue
        text_hash = hashlib.sha256(txt.encode("utf-8", errors="ignore")).hexdigest()
        if text_hash in seen_hashes:
            continue
        seen_hashes.add(text_hash)
        unique.append(doc)
    return unique


def load_mitre_attack_documents() -> List[Document]:
    """Load MITRE ATT&CK Enterprise techniques and mitigations as record-level documents."""
    stix_path = KNOWLEDGE_DIR / "mitre_attack" / "enterprise-attack.json"
    if not stix_path.exists():
        return []

    versions = _load_manifest_versions()
    ver = versions.get("mitre_attack", "enterprise-attack")
    rel_file = str(stix_path.relative_to(ROOT))
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    mitigations_by_id: Dict[str, Dict[str, Any]] = {}
    tech_mitigation_names: Dict[str, List[str]] = {}
    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj.get("type") == "course-of-action":
            mitigations_by_id[obj["id"]] = obj

    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "mitigates":
            src = obj.get("source_ref", "")
            tgt = obj.get("target_ref", "")
            if src in mitigations_by_id:
                tech_mitigation_names.setdefault(tgt, []).append(mitigations_by_id[src].get("name", ""))

    docs: List[Document] = []
    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type")
        if otype not in {"attack-pattern", "course-of-action"}:
            continue

        ext_refs = obj.get("external_references", [])
        mitre_id = ""
        url = "https://attack.mitre.org/"
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack":
                mitre_id = ref.get("external_id", "")
                url = ref.get("url", url)
                break

        name = obj.get("name", "Unknown")
        desc = obj.get("description", "").strip()
        created = obj.get("created", "")
        modified = obj.get("modified", "")

        if otype == "attack-pattern":
            tactics = [p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])]
            detection = obj.get("x_mitre_detection", "").strip()
            mits = tech_mitigation_names.get(obj["id"], [])
            title = f"{mitre_id}: {name}" if mitre_id else name
            text = (
                f"MITRE ATT&CK Technique {title}\n"
                f"Tactics: {', '.join(tactics) or 'unspecified'}\n"
                f"Description: {desc}\n"
                f"Detection Guidance: {detection or 'Refer to telemetry and log analytics.'}\n"
                f"Associated Mitigations: {', '.join(mits[:12]) or 'See MITRE course-of-action guidance.'}\n"
                f"Reference: {url}"
            )
            doc_id = f"mitre_technique::{mitre_id or obj['id']}"
            category = "mitre_technique"
        else:
            title = f"{mitre_id}: {name}" if mitre_id else name
            text = (
                f"MITRE ATT&CK Mitigation {title}\n"
                f"Description: {desc}\n"
                f"Reference: {url}"
            )
            doc_id = f"mitre_mitigation::{mitre_id or obj['id']}"
            category = "mitre_mitigation"

        meta = sanitize_metadata(
            {
                "document_id": doc_id,
                "document_title": title,
                "source_name": "MITRE ATT&CK Enterprise",
                "source_url": url,
                "file_path": rel_file,
                "publication_date": created,
                "last_updated_date": modified,
                "cve_id": "",
                "mitre_technique_id": mitre_id,
                "severity": "Informational",
                "document_category": category,
                "dataset_version": ver,
                "content_hash": compute_content_hash(text, doc_id),
            }
        )
        docs.append(Document(page_content=text, metadata=meta))
    return _dedup_documents(docs)


def load_nvd_cve_documents() -> List[Document]:
    """Load NVD CVE JSON records as structured record-level documents."""
    nvd_path = KNOWLEDGE_DIR / "nvd_cve" / "nvd_cves.json"
    if not nvd_path.exists():
        return []

    versions = _load_manifest_versions()
    ver = versions.get("nvd_cve", "NVD-API-2.0")
    rel_file = str(nvd_path.relative_to(ROOT))
    data = json.loads(nvd_path.read_text(encoding="utf-8"))
    docs: List[Document] = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        descs = [d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
        desc = descs[0] if descs else ""

        metrics = cve.get("metrics", {})
        severity = "UNKNOWN"
        cvss_score = ""
        vector = ""
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            mlist = metrics.get(metric_key, [])
            if mlist:
                cvss_data = mlist[0].get("cvssData", {})
                cvss_score = str(cvss_data.get("baseScore", ""))
                severity = str(cvss_data.get("baseSeverity") or mlist[0].get("baseSeverity") or "UNKNOWN")
                vector = str(cvss_data.get("vectorString", ""))
                break

        cwes = []
        for w in cve.get("weaknesses", []):
            for wd in w.get("description", []):
                val = wd.get("value", "")
                if val and val != "NVD-CWE-noinfo":
                    cwes.append(val)

        refs = [r.get("url", "") for r in cve.get("references", [])[:5] if r.get("url")]
        source_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        text = (
            f"Vulnerability Record {cve_id}\n"
            f"Severity: {severity} (CVSS Base Score: {cvss_score or 'N/A'}, Vector: {vector or 'N/A'})\n"
            f"Weaknesses (CWE): {', '.join(cwes) or 'Unspecified'}\n"
            f"Description: {desc}\n"
            f"References: {', '.join(refs) or source_url}\n"
            f"NVD Detail URL: {source_url}"
        )
        doc_id = f"nvd_cve::{cve_id}"
        meta = sanitize_metadata(
            {
                "document_id": doc_id,
                "document_title": f"{cve_id} ({severity})",
                "source_name": "National Vulnerability Database (NVD)",
                "source_url": source_url,
                "file_path": rel_file,
                "publication_date": cve.get("published", ""),
                "last_updated_date": cve.get("lastModified", ""),
                "cve_id": cve_id,
                "mitre_technique_id": "",
                "severity": severity,
                "cvss_score": cvss_score,
                "document_category": "cve_vulnerability",
                "dataset_version": ver,
                "content_hash": compute_content_hash(text, doc_id),
            }
        )
        docs.append(Document(page_content=text, metadata=meta))
    return _dedup_documents(docs)


def load_cisa_kev_documents() -> List[Document]:
    """Load CISA Known Exploited Vulnerabilities catalog records."""
    kev_path = KNOWLEDGE_DIR / "cisa_kev" / "known_exploited_vulnerabilities.json"
    if not kev_path.exists():
        return []

    rel_file = str(kev_path.relative_to(ROOT))
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    ver = str(data.get("catalogVersion", "CISA-KEV"))
    docs: List[Document] = []
    for v in data.get("vulnerabilities", []):
        cve_id = v.get("cveID", "")
        if not cve_id:
            continue
        vuln_name = v.get("vulnerabilityName", "")
        source_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        text = (
            f"CISA Known Exploited Vulnerability: {cve_id} — {vuln_name}\n"
            f"Vendor / Product: {v.get('vendorProject', '')} / {v.get('product', '')}\n"
            f"Date Added: {v.get('dateAdded', '')} | Remediation Due Date: {v.get('dueDate', '')}\n"
            f"Known Ransomware Campaign Use: {v.get('knownRansomwareCampaignUse', 'Unknown')}\n"
            f"Description: {v.get('shortDescription', '')}\n"
            f"Required Action: {v.get('requiredAction', '')}\n"
            f"Catalog Reference: {source_url}"
        )
        doc_id = f"cisa_kev::{cve_id}"
        meta = sanitize_metadata(
            {
                "document_id": doc_id,
                "document_title": f"CISA KEV {cve_id}: {vuln_name}",
                "source_name": "CISA KEV Catalog",
                "source_url": source_url,
                "file_path": rel_file,
                "publication_date": v.get("dateAdded", ""),
                "last_updated_date": data.get("dateReleased", ""),
                "cve_id": cve_id,
                "mitre_technique_id": "",
                "severity": "Critical" if v.get("knownRansomwareCampaignUse") == "Known" else "High",
                "document_category": "cisa_kev",
                "dataset_version": ver,
                "content_hash": compute_content_hash(text, doc_id),
            }
        )
        docs.append(Document(page_content=text, metadata=meta))
    return _dedup_documents(docs)


def _extract_pdf_text(pdf_path: Path) -> str:
    from pypdf import PdfReader

    reader = PdfReader(str(pdf_path))
    pages = [(page.extract_text() or "").strip() for page in reader.pages]
    return "\n\n".join(p for p in pages if p)


def load_security_policy_documents() -> List[Document]:
    """Load OWASP Top 10 Markdown, NIST PDF/text documents, and local knowledge.json."""
    rag_cfg = _load_rag_cfg()
    chunk_size = int(rag_cfg.get("chunk_size_tokens", 700))
    chunk_overlap = int(rag_cfg.get("chunk_overlap_tokens", 100))
    versions = _load_manifest_versions()
    docs: List[Document] = []
    raw_sha_seen: set[str] = set()

    # 1. OWASP Top 10 Markdown/text files (deduplicate identical raw files such as 0x00 vs A00)
    owasp_dir = KNOWLEDGE_DIR / "owasp"
    if owasp_dir.exists():
        for p in sorted(owasp_dir.glob("*")):
            if p.suffix.lower() not in {".md", ".txt"}:
                continue
            raw_bytes = p.read_bytes()
            raw_h = hashlib.sha256(raw_bytes).hexdigest()
            if raw_h in raw_sha_seen:
                continue
            raw_sha_seen.add(raw_h)
            text = raw_bytes.decode("utf-8", errors="ignore")
            title = p.stem.replace("_", " ").replace("-", " ")
            base_meta = {
                "document_id": f"owasp::{p.stem}",
                "document_title": f"OWASP Top 10: {title}",
                "source_name": f"OWASP Top 10 ({p.stem})",
                "source_url": "https://owasp.org/www-project-top-ten/",
                "file_path": str(p.relative_to(ROOT)),
                "publication_date": "2021-09-24",
                "last_updated_date": "2021-09-24",
                "cve_id": "",
                "mitre_technique_id": "",
                "severity": "High",
                "document_category": "owasp_guidance",
                "dataset_version": versions.get("owasp", "OWASP-Top10-2021"),
            }
            docs.extend(chunk_long_document(text, base_meta, chunk_size, chunk_overlap))

    # 2. NIST CSF text and PDF documents
    nist_dir = KNOWLEDGE_DIR / "nist"
    if nist_dir.exists():
        for p in sorted(nist_dir.glob("*")):
            if p.suffix.lower() == ".txt":
                text = p.read_text(encoding="utf-8", errors="ignore")
            elif p.suffix.lower() == ".pdf":
                text = _extract_pdf_text(p)
            else:
                continue
            if not text.strip():
                continue
            base_meta = {
                "document_id": f"nist::{p.stem}",
                "document_title": f"NIST Cybersecurity Framework 2.0 ({p.stem})",
                "source_name": "NIST Cybersecurity Framework 2.0",
                "source_url": "https://www.nist.gov/cyberframework",
                "file_path": str(p.relative_to(ROOT)),
                "publication_date": "2024-02-26",
                "last_updated_date": "2024-02-26",
                "cve_id": "",
                "mitre_technique_id": "",
                "severity": "Informational",
                "document_category": "nist_csf_guidance",
                "dataset_version": versions.get("nist", "NIST-CSF-2.0"),
            }
            docs.extend(chunk_long_document(text, base_meta, chunk_size, chunk_overlap))

    # 3. Local data/knowledge.json
    local_kb = ROOT / "data" / "knowledge.json"
    if local_kb.exists():
        entries = json.loads(local_kb.read_text(encoding="utf-8"))
        for idx, item in enumerate(entries):
            txt = item.get("text", "").strip()
            src = item.get("source", "Local demo policy")
            if not txt:
                continue
            doc_id = f"local_policy::{idx}"
            meta = sanitize_metadata(
                {
                    "document_id": doc_id,
                    "document_title": f"CyberSentinel Local Security Policy #{idx + 1}",
                    "source_name": "CyberSentinel Local Security Policy",
                    "source_url": src,
                    "file_path": str(local_kb.relative_to(ROOT)),
                    "publication_date": "2026-01-01",
                    "last_updated_date": "2026-01-01",
                    "cve_id": "",
                    "mitre_technique_id": "T1110" if "T1110" in src else "",
                    "severity": "High",
                    "document_category": "local_security_policy",
                    "dataset_version": "local-v1",
                    "content_hash": compute_content_hash(txt, doc_id),
                }
            )
            docs.append(Document(page_content=txt, metadata=meta))

    return _dedup_documents(docs)


def load_sigma_rule_documents() -> List[Document]:
    """Load Sigma YAML rules as structured detection rule documents."""
    sigma_dir = KNOWLEDGE_DIR / "sigma"
    if not sigma_dir.exists():
        return []

    versions = _load_manifest_versions()
    ver = versions.get("sigma", "SigmaHQ")
    docs: List[Document] = []

    for yml_path in sorted(sigma_dir.rglob("*.yml")):
        try:
            rule = yaml.safe_load(yml_path.read_text(encoding="utf-8", errors="ignore"))
            if not isinstance(rule, dict):
                continue
        except Exception:
            continue

        rid = str(rule.get("id", yml_path.stem))
        title = str(rule.get("title", yml_path.stem))
        desc = str(rule.get("description", "")).strip()
        level = str(rule.get("level", "medium")).title()
        tags = rule.get("tags", []) or []
        mitre_tags = [t.upper().replace("ATTACK.", "") for t in tags if isinstance(t, str) and "attack.t" in t.lower()]
        logsource = rule.get("logsource", {})
        detection = rule.get("detection", {})
        fp = rule.get("falsepositives", []) or []

        rel_path = yml_path.relative_to(sigma_dir).as_posix()
        src_url = f"https://github.com/SigmaHQ/sigma/blob/master/rules/{rel_path}"
        text = (
            f"Sigma Detection Rule: {title} (ID: {rid})\n"
            f"Severity Level: {level} | Status: {rule.get('status', 'unknown')}\n"
            f"Log Source: {json.dumps(logsource)}\n"
            f"MITRE Tags: {', '.join(mitre_tags) or ', '.join(str(t) for t in tags[:6])}\n"
            f"Description: {desc}\n"
            f"Detection Logic Summary: {json.dumps(detection)[:600]}\n"
            f"False Positives: {', '.join(str(x) for x in fp[:4]) or 'None listed'}\n"
            f"Rule URL: {src_url}"
        )
        doc_id = f"sigma::{rid}"
        meta = sanitize_metadata(
            {
                "document_id": doc_id,
                "document_title": title,
                "source_name": "SigmaHQ Detection Rules",
                "source_url": src_url,
                "file_path": str(yml_path.relative_to(ROOT)),
                "publication_date": str(rule.get("date", "")),
                "last_updated_date": str(rule.get("modified", rule.get("date", ""))),
                "cve_id": "",
                "mitre_technique_id": mitre_tags[0] if mitre_tags else "",
                "severity": level,
                "document_category": "sigma_detection_rule",
                "dataset_version": ver,
                "content_hash": compute_content_hash(text, doc_id),
            }
        )
        docs.append(Document(page_content=text, metadata=meta))
    return _dedup_documents(docs)


def load_historical_incident_documents(db_path: Path | None = None) -> List[Document]:
    """Load ONLY analyst-approved historical incidents from SQLite plus verified baseline summaries."""
    docs: List[Document] = []
    target_db = db_path or (ROOT / "sentinel.db")
    if target_db.exists():
        try:
            with sqlite3.connect(target_db) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT id, payload, status FROM incidents WHERE status='Approved'").fetchall()
                for row in rows:
                    p = json.loads(row["payload"])
                    ident = row["id"]
                    mitre_list = p.get("mitre_techniques", [])
                    text = (
                        f"Validated Historical Incident {ident}: {p.get('kind', 'Incident')}\n"
                        f"Severity: {p.get('severity', 'Medium')} (Score: {p.get('score', 0)})\n"
                        f"Account: {p.get('account', '')} | IP: {p.get('ip', '')}\n"
                        f"Recommendation / Resolution: {p.get('recommendation', '')}\n"
                        f"Trace: {' | '.join(str(x) for x in p.get('trace', [])[:6])}"
                    )
                    doc_id = f"incident::{ident}"
                    meta = sanitize_metadata(
                        {
                            "document_id": doc_id,
                            "document_title": f"Approved Incident {ident}: {p.get('kind', 'Incident')}",
                            "source_name": "CyberSentinel Historical Incident DB",
                            "source_url": f"local://sentinel.db/incidents/{ident}",
                            "file_path": str(target_db.relative_to(ROOT)) if target_db.is_relative_to(ROOT) else str(target_db),
                            "publication_date": "",
                            "last_updated_date": "",
                            "cve_id": "",
                            "mitre_technique_id": mitre_list[0] if mitre_list else "",
                            "severity": str(p.get("severity", "Medium")),
                            "document_category": "historical_incident",
                            "dataset_version": "local-db-approved",
                            "content_hash": compute_content_hash(text, doc_id),
                        }
                    )
                    docs.append(Document(page_content=text, metadata=meta))
        except Exception:
            pass

    baseline_summaries = [
        {
            "id": "baseline_ssh_bruteforce",
            "title": "Validated Baseline: Repeated SSH/Authentication Failures Followed by Login",
            "mitre": "T1110",
            "severity": "High",
            "source_url": "https://github.com/logpai/loghub/tree/master/OpenSSH",
            "text": (
                "Validated Historical Pattern: Repeated SSH/Authentication Failures Followed by Successful Login. "
                "Observed in LogHub OpenSSH logs and simulated authentication incidents. "
                "Recommended defensive measures: enforce account lockout or rate-limiting (fail2ban), verify account ownership, "
                "revoke suspicious active sessions, enforce phishing-resistant MFA, audit source IP reputation, and disable password-only SSH auth."
            ),
        },
        {
            "id": "baseline_dos_high_volume",
            "title": "Validated Baseline: Abnormal Network Volume / SlowHTTPTest or Hulk DoS",
            "mitre": "T1498",
            "severity": "High",
            "source_url": "https://www.unb.ca/cic/datasets/ids-2018.html",
            "text": (
                "Validated Historical Pattern: Abnormal Outbound Network Volume / SlowHTTPTest or Hulk DoS Traffic. "
                "Recommended defensive measures: correlate flow duration and packet rate anomalies against baseline, "
                "apply rate limiting or WAF rules, verify authorized data transfer context, and obtain analyst approval before blocking IPs."
            ),
        },
    ]
    for item in baseline_summaries:
        doc_id = f"historical::{item['id']}"
        meta = sanitize_metadata(
            {
                "document_id": doc_id,
                "document_title": item["title"],
                "source_name": "CyberSentinel Validated Incident Knowledge",
                "source_url": item["source_url"],
                "file_path": "rag/document_loader.py",
                "publication_date": "2026-01-01",
                "last_updated_date": "2026-01-01",
                "cve_id": "",
                "mitre_technique_id": item["mitre"],
                "severity": item["severity"],
                "document_category": "historical_incident",
                "dataset_version": "baseline-v1",
                "content_hash": compute_content_hash(item["text"], doc_id),
            }
        )
        docs.append(Document(page_content=item["text"], metadata=meta))
    return _dedup_documents(docs)
