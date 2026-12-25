"""Reusable, security-hardened dataset and threat-intelligence acquisition engine."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from security.input_validation import validate_outbound_url

import requests
import yaml
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from tqdm import tqdm

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

CONFIG_PATH = ROOT / "config" / "datasets.yaml"
MANIFEST_PATH = ROOT / "data" / "metadata" / "dataset_manifest.json"
LOG_PATH = ROOT / "logs" / "dataset_downloads.log"

USER_AGENT = "Mozilla/5.0 (compatible; CyberSentinelAI/2.0; +https://localhost)"
DISALLOWED_EXTRACT_EXTS = {".exe", ".bat", ".cmd", ".ps1", ".sh", ".dll", ".msi", ".vbs"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _setup_logger() -> logging.Logger:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("cybersentinel.acquisition")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    return logger


LOGGER = _setup_logger()


def load_dataset_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_manifest() -> Dict[str, Any]:
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    if MANIFEST_PATH.exists():
        try:
            return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"updated_at": _utc_now(), "datasets": {}, "knowledge_sources": {}}


def save_manifest(manifest: Dict[str, Any]) -> None:
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    manifest["updated_at"] = _utc_now()
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def check_disk_space(min_free_gb: float, target_dir: Path = ROOT) -> Tuple[bool, float]:
    usage = shutil.disk_usage(target_dir)
    free_gb = usage.free / (1024 ** 3)
    return free_gb >= min_free_gb, round(free_gb, 2)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_extract_archive(archive_path: Path, dest_dir: Path) -> List[Path]:
    """Safely extract zip or tar archives while preventing path traversal and script execution."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    extracted: List[Path] = []
    name_lower = archive_path.name.lower()

    if name_lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                target = (dest_dir / member.filename).resolve()
                if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                    raise ValueError(f"Unsafe zip member path blocked: {member.filename}")
                if target.suffix.lower() in DISALLOWED_EXTRACT_EXTS:
                    LOGGER.warning("Skipping potentially executable member: %s", member.filename)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(target)
    elif name_lower.endswith((".tar.gz", ".tgz", ".tar")):
        mode = "r:gz" if name_lower.endswith((".tar.gz", ".tgz")) else "r:"
        with tarfile.open(archive_path, mode) as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev():
                    LOGGER.warning("Skipping unsafe tar link/device member: %s", member.name)
                    continue
                if not member.isfile():
                    continue
                target = (dest_dir / member.name).resolve()
                if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                    raise ValueError(f"Unsafe tar member path blocked: {member.name}")
                if target.suffix.lower() in DISALLOWED_EXTRACT_EXTS:
                    LOGGER.warning("Skipping potentially executable member: %s", member.name)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    extracted.append(target)
    return extracted


class ResilientDownloader:
    """HTTP downloader with retries, timeout handling, streaming, resume, and integrity verification."""

    def __init__(
        self,
        timeout: int = 30,
        max_retries: int = 3,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self.progress_cb = progress_cb
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

    def _emit(self, msg: str) -> None:
        LOGGER.info(msg)
        if self.progress_cb:
            self.progress_cb(msg)

    def request_with_retry(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        validate_outbound_url(url, allow_http=True)
        kwargs.setdefault("timeout", self.timeout)
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.max_retries + 1):
            try:
                resp = self.session.request(method, url, **kwargs)
                if getattr(resp, "url", None):
                    validate_outbound_url(resp.url, allow_http=True)
                if resp.status_code in {429, 500, 502, 503, 504} and attempt < self.max_retries:
                    wait = min(2 ** attempt, 12)
                    LOGGER.warning("HTTP %s for %s; retrying in %ss", resp.status_code, url, wait)
                    time.sleep(wait)
                    continue
                return resp
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    wait = min(2 ** attempt, 12)
                    LOGGER.warning("Request error for %s (%s); retrying in %ss", url, exc, wait)
                    time.sleep(wait)
        raise RuntimeError(f"Request failed after {self.max_retries} attempts for {url}: {last_exc}")

    def download_file(
        self,
        url: str,
        dest_path: Path,
        expected_sha256: Optional[str] = None,
        force: bool = False,
        min_free_gb: float = 1.0,
    ) -> Dict[str, Any]:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if dest_path.exists() and not force:
            existing_sha = sha256_file(dest_path)
            if not expected_sha256 or existing_sha.lower() == expected_sha256.lower():
                return {
                    "path": str(dest_path.relative_to(ROOT)),
                    "url": url,
                    "size_bytes": dest_path.stat().st_size,
                    "sha256": existing_sha,
                    "status": "cached",
                    "downloaded_at": _utc_now(),
                }

        ok_disk, free_gb = check_disk_space(min_free_gb, dest_path.parent)
        if not ok_disk:
            raise RuntimeError(f"Insufficient disk space ({free_gb} GB free, need >= {min_free_gb} GB)")

        part_path = dest_path.with_suffix(dest_path.suffix + ".part")
        existing_bytes = part_path.stat().st_size if part_path.exists() and not force else 0
        headers: Dict[str, str] = {}
        if existing_bytes > 0:
            headers["Range"] = f"bytes={existing_bytes}-"

        resp = self.request_with_retry("GET", url, headers=headers, stream=True)
        if resp.status_code == 416 and part_path.exists():
            part_path.unlink(missing_ok=True)
            existing_bytes = 0
            resp = self.request_with_retry("GET", url, stream=True)
        if resp.status_code not in (200, 206):
            raise RuntimeError(f"HTTP {resp.status_code} downloading {url}")

        mode = "ab" if resp.status_code == 206 and existing_bytes > 0 else "wb"
        if mode == "wb":
            existing_bytes = 0

        total_hdr = resp.headers.get("Content-Length")
        total_bytes = int(total_hdr) + existing_bytes if total_hdr and total_hdr.isdigit() else None
        if total_bytes:
            needed_gb = total_bytes / (1024 ** 3)
            if needed_gb > free_gb - 0.5:
                raise RuntimeError(f"File requires {needed_gb:.2f} GB, only {free_gb:.2f} GB free")

        desc = dest_path.name
        with open(part_path, mode) as f, tqdm(
            total=total_bytes,
            initial=existing_bytes,
            unit="B",
            unit_scale=True,
            desc=desc,
            disable=False,
        ) as bar:
            for chunk in resp.iter_content(chunk_size=1024 * 256):
                if chunk:
                    f.write(chunk)
                    bar.update(len(chunk))

        part_path.replace(dest_path)
        actual_sha = sha256_file(dest_path)
        if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
            raise ValueError(f"SHA-256 mismatch for {dest_path.name}: expected {expected_sha256}, got {actual_sha}")

        return {
            "path": str(dest_path.relative_to(ROOT)),
            "url": url,
            "size_bytes": dest_path.stat().st_size,
            "sha256": actual_sha,
            "etag": resp.headers.get("ETag"),
            "last_modified": resp.headers.get("Last-Modified"),
            "status": "downloaded",
            "downloaded_at": _utc_now(),
        }

    def download_csv_range_sample(
        self,
        url: str,
        dest_path: Path,
        byte_slices: List[Tuple[int, int]],
        force: bool = False,
    ) -> Dict[str, Any]:
        """Stream header plus bounded byte-range slices of a large CSV, preserving only complete lines."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if dest_path.exists() and not force and dest_path.stat().st_size > 1024:
            return {
                "path": str(dest_path.relative_to(ROOT)),
                "url": url,
                "size_bytes": dest_path.stat().st_size,
                "sha256": sha256_file(dest_path),
                "status": "cached",
                "downloaded_at": _utc_now(),
            }

        head_resp = self.request_with_retry("HEAD", url)
        total_len = int(head_resp.headers.get("Content-Length", "0") or 0)
        accept_ranges = head_resp.headers.get("Accept-Ranges", "").lower()
        if accept_ranges != "bytes" or total_len <= 0:
            raise RuntimeError(f"Range requests not supported for {url}")

        # Always capture the header line from byte 0
        hdr_resp = self.request_with_retry("GET", url, headers={"Range": "bytes=0-4095"})
        if hdr_resp.status_code != 206:
            raise RuntimeError(f"Expected 206 Partial Content for {url}, got {hdr_resp.status_code}")
        first_newline = hdr_resp.content.find(b"\n")
        if first_newline == -1:
            raise RuntimeError(f"Could not find CSV header line in {url}")
        header_line = hdr_resp.content[: first_newline + 1]
        header_cols = len(header_line.decode("utf-8", errors="ignore").split(","))

        collected_lines: List[bytes] = [header_line]
        for start, length in byte_slices:
            if start >= total_len:
                continue
            end = min(start + length - 1, total_len - 1)
            r = self.request_with_retry("GET", url, headers={"Range": f"bytes={start}-{end}"})
            if r.status_code != 206:
                continue
            lines = r.content.splitlines(keepends=True)
            # Drop first partial line if start > 0 and drop last partial line if end < total_len - 1
            if start > 0 and lines:
                lines = lines[1:]
            if end < total_len - 1 and lines:
                lines = lines[:-1]
            for ln in lines:
                decoded = ln.decode("utf-8", errors="ignore").strip()
                if not decoded:
                    continue
                if decoded.startswith("Dst Port,") or decoded.startswith("Flow ID,"):
                    continue
                if len(decoded.split(",")) == header_cols:
                    collected_lines.append(ln if ln.endswith(b"\n") else ln + b"\n")

        dest_path.write_bytes(b"".join(collected_lines))
        return {
            "path": str(dest_path.relative_to(ROOT)),
            "url": url,
            "size_bytes": dest_path.stat().st_size,
            "sha256": sha256_file(dest_path),
            "status": "downloaded_sample_slice",
            "downloaded_at": _utc_now(),
        }


def _count_csv_rows_fast(path: Path) -> int:
    try:
        with open(path, "rb") as f:
            return max(sum(1 for _ in f) - 1, 0)
    except Exception:
        return 0


def _discover_unb_cicids2017(dl: ResilientDownloader, cfg: Dict[str, Any], raw_dir: Path) -> Dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    local_files = sorted([p for p in raw_dir.rglob("*.csv") if p.is_file()])
    if local_files:
        files_meta = [
            {
                "path": str(p.relative_to(ROOT)),
                "url": "local_user_supplied",
                "size_bytes": p.stat().st_size,
                "sha256": sha256_file(p),
                "status": "local_available",
                "downloaded_at": _utc_now(),
            }
            for p in local_files
        ]
        return {
            "status": "downloaded",
            "error": None,
            "resolved_urls": [cfg["source_url"]],
            "files": files_meta,
            "total_size_bytes": sum(f["size_bytes"] for f in files_meta),
            "record_count": sum(_count_csv_rows_fast(p) for p in local_files),
            "version": "CICIDS2017-local",
        }

    resp = dl.request_with_retry("GET", cfg["source_url"])
    soup = BeautifulSoup(resp.text, "html.parser")
    candidate_urls: List[str] = []
    for a in soup.find_all("a", href=True):
        href = urljoin(cfg["source_url"], a["href"])
        if "cicresearch.ca" in href or "205.174.165.80" in href or href.lower().endswith((".zip", ".csv")):
            if href not in candidate_urls:
                candidate_urls.append(href)

    blocker_msg = "No direct downloadable CSV archive links found on official UNB page."
    for curl in candidate_urls:
        try:
            r2 = dl.request_with_retry("GET", curl)
            txt = r2.text
            if "CIC DATASET DOWNLOAD FORM" in txt or 'id="regForm"' in txt or "insert.php" in txt:
                blocker_msg = (
                    "Official CICIDS2017 download portal requires completing a manual registration form "
                    "(name, email, organization, job title, country) at "
                    f"{curl} (linked from {cfg['source_url']}). Automated bypass is intentionally disabled."
                )
                break
        except Exception as exc:
            blocker_msg = f"Failed probing discovered CICIDS2017 URL {curl}: {exc}"

    return {
        "status": "blocked",
        "error": blocker_msg,
        "resolved_urls": candidate_urls or [cfg["source_url"]],
        "files": [],
        "total_size_bytes": 0,
        "record_count": 0,
        "version": "CICIDS2017",
    }


def _discover_unsw_nb15(dl: ResilientDownloader, cfg: Dict[str, Any], raw_dir: Path) -> Dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    local_files = sorted([p for p in raw_dir.rglob("*.csv") if p.is_file()])
    if local_files:
        files_meta = [
            {
                "path": str(p.relative_to(ROOT)),
                "url": "local_user_supplied",
                "size_bytes": p.stat().st_size,
                "sha256": sha256_file(p),
                "status": "local_available",
                "downloaded_at": _utc_now(),
            }
            for p in local_files
        ]
        return {
            "status": "downloaded",
            "error": None,
            "resolved_urls": [cfg["source_url"]],
            "files": files_meta,
            "total_size_bytes": sum(f["size_bytes"] for f in files_meta),
            "record_count": sum(_count_csv_rows_fast(p) for p in local_files),
            "version": "UNSW-NB15-local",
        }

    errors: List[str] = []
    resolved: List[str] = [cfg["source_url"]]
    try:
        resp = dl.request_with_retry("GET", cfg["source_url"])
        if resp.status_code != 200:
            errors.append(f"Official UNSW-NB15 page {cfg['source_url']} returned HTTP {resp.status_code} (Service Unavailable).")
        else:
            soup = BeautifulSoup(resp.text, "html.parser")
            csv_links = [
                urljoin(cfg["source_url"], a["href"])
                for a in soup.find_all("a", href=True)
                if a["href"].lower().endswith((".csv", ".zip"))
            ]
            if not csv_links:
                errors.append(f"Official UNSW-NB15 page {cfg['source_url']} did not expose direct CSV/ZIP download links (external OneDrive/CloudStor sharing).")
            resolved.extend(csv_links[:10])
    except Exception as exc:
        errors.append(f"Error accessing {cfg['source_url']}: {exc}")

    # Check UNB's official CIC-UNSW mirror page as well
    cic_unsw_page = "https://www.unb.ca/cic/datasets/cic-unsw-nb15.html"
    try:
        r_unb = dl.request_with_retry("GET", cic_unsw_page)
        if r_unb.status_code == 200:
            m = re.search(r'href="(http://cicresearch\.ca/[^"]*CIC-UNSW[^"]*)"', r_unb.text, re.I)
            if m:
                portal = m.group(1)
                resolved.append(portal)
                r_p = dl.request_with_retry("GET", portal)
                if "CIC DATASET DOWNLOAD FORM" in r_p.text or 'id="regForm"' in r_p.text:
                    errors.append(f"UNB CIC-UNSW mirror ({portal}) requires manual registration form.")
    except Exception:
        pass

    return {
        "status": "blocked",
        "error": " ".join(errors) or "Official UNSW-NB15 source unavailable for automated download.",
        "resolved_urls": list(dict.fromkeys(resolved)),
        "files": [],
        "total_size_bytes": 0,
        "record_count": 0,
        "version": "UNSW-NB15",
    }


def _download_cicids2018(
    dl: ResilientDownloader,
    cfg: Dict[str, Any],
    raw_dir: Path,
    profile: str,
    profile_cfg: Dict[str, Any],
    confirm_large: bool = False,
) -> Dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    # Discover AWS S3 bucket from official UNB page
    resp = dl.request_with_retry("GET", cfg["source_url"])
    s3_registry_urls = re.findall(r"https://registry\.opendata\.aws/[^\s\"'<>]+", resp.text)
    s3_base = "https://cse-cic-ids2018.s3.amazonaws.com"
    list_url = f"{s3_base}/?list-type=2&prefix=Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
    s3_xml = dl.request_with_retry("GET", list_url).text
    keys = re.findall(r"<Key>([^<]+)</Key>", s3_xml)
    sizes = [int(s) for s in re.findall(r"<Size>([^<]+)</Size>", s3_xml)]
    csv_entries = [(k, s) for k, s in zip(keys, sizes) if k.lower().endswith(".csv") and s > 0]

    if not csv_entries:
        return {
            "status": "failed",
            "error": "No processed CSV objects discovered in official CSE-CIC-IDS2018 S3 bucket.",
            "resolved_urls": [cfg["source_url"], *s3_registry_urls, list_url],
            "files": [],
            "total_size_bytes": 0,
            "record_count": 0,
            "version": "CSE-CIC-IDS2018",
        }

    downloaded: List[Dict[str, Any]] = []
    if profile == "sample":
        # Pick 3 diverse attack-day CSVs and stream bounded slices from head, middle, and late offsets
        target_names = [
            "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",  # Benign + FTP/SSH-BruteForce
            "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",     # Benign + DoS
            "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",     # Benign + Bot
        ]
        selected = [(k, s) for k, s in csv_entries if Path(k).name in target_names] or csv_entries[:2]
        for key, size in selected:
            file_url = f"{s3_base}/{key.replace(' ', '%20')}"
            dest = raw_dir / Path(key).name
            # Sample slices: 1.5 MB near start, 1.5 MB at 25%, 1.5 MB at 60%, 1.5 MB at 85%
            chunk = 1_500_000
            offsets = [
                (0, chunk),
                (int(size * 0.25), chunk),
                (int(size * 0.60), chunk),
                (max(size - chunk, 0), chunk),
            ]
            meta = dl.download_csv_range_sample(file_url, dest, offsets)
            downloaded.append(meta)
    else:
        total_mb = sum(s for _, s in csv_entries) / (1024 * 1024)
        max_no_confirm = float(profile_cfg.get("max_download_mb_without_confirm", 2048))
        if total_mb > max_no_confirm and not confirm_large:
            return {
                "status": "confirmation_required",
                "error": (
                    f"Full CSE-CIC-IDS2018 download is {total_mb:.1f} MB ({len(csv_entries)} CSVs), "
                    f"exceeding confirmation threshold ({max_no_confirm} MB). Re-run with --yes to confirm."
                ),
                "resolved_urls": [cfg["source_url"], *s3_registry_urls, s3_base],
                "files": [],
                "total_size_bytes": 0,
                "record_count": 0,
                "version": "CSE-CIC-IDS2018",
            }
        min_free = float(profile_cfg.get("min_free_disk_gb", 15.0))
        for key, _size in csv_entries:
            file_url = f"{s3_base}/{key.replace(' ', '%20')}"
            dest = raw_dir / Path(key).name
            meta = dl.download_file(file_url, dest, min_free_gb=min_free)
            downloaded.append(meta)

    total_bytes = sum(f["size_bytes"] for f in downloaded)
    total_rows = sum(_count_csv_rows_fast(ROOT / f["path"]) for f in downloaded)
    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": [cfg["source_url"], *s3_registry_urls, s3_base],
        "files": downloaded,
        "total_size_bytes": total_bytes,
        "record_count": total_rows,
        "version": f"CSE-CIC-IDS2018-{profile}",
    }


def _download_loghub(dl: ResilientDownloader, cfg: Dict[str, Any], raw_dir: Path, profile: str) -> Dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    systems = cfg.get("prioritize_systems", ["Linux", "OpenSSH", "Apache", "Windows", "HDFS"])
    downloaded: List[Dict[str, Any]] = []
    resolved_urls: List[str] = [cfg["source_url"]]
    errors: List[str] = []

    for sys_name in systems:
        api_url = f"https://api.github.com/repos/logpai/loghub/contents/{sys_name}"
        try:
            r = dl.request_with_retry("GET", api_url)
            if r.status_code != 200:
                errors.append(f"{sys_name}: HTTP {r.status_code}")
                continue
            entries = r.json()
            for item in entries:
                name = item.get("name", "")
                dl_url = item.get("download_url")
                if not dl_url:
                    continue
                if name.endswith(("_2k.log", "_2k.log_structured.csv", "_2k.log_templates.csv", "README.md")):
                    dest = raw_dir / sys_name / name
                    meta = dl.download_file(dl_url, dest, min_free_gb=0.5)
                    downloaded.append(meta)
                    resolved_urls.append(dl_url)
        except Exception as exc:
            errors.append(f"{sys_name}: {exc}")

    # Capture LogHub license
    try:
        lic_dest = raw_dir / "LICENSE"
        downloaded.append(dl.download_file("https://raw.githubusercontent.com/logpai/loghub/master/LICENSE", lic_dest, min_free_gb=0.1))
    except Exception:
        pass

    total_bytes = sum(f["size_bytes"] for f in downloaded)
    row_count = 0
    for f in downloaded:
        p = ROOT / f["path"]
        if p.suffix.lower() == ".csv" and "structured" in p.name:
            row_count += _count_csv_rows_fast(p)

    return {
        "status": "downloaded" if downloaded else "failed",
        "error": "; ".join(errors) if errors else None,
        "resolved_urls": list(dict.fromkeys(resolved_urls))[:20],
        "files": downloaded,
        "total_size_bytes": total_bytes,
        "record_count": row_count,
        "version": f"logpai-loghub-2k-{profile}",
    }


def _download_mitre_attack(dl: ResilientDownloader, cfg: Dict[str, Any], dest_dir: Path) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    api_url = "https://api.github.com/repos/mitre-attack/attack-stix-data/contents/enterprise-attack"
    r = dl.request_with_retry("GET", api_url)
    if r.status_code != 200:
        raise RuntimeError(f"GitHub API returned {r.status_code} for MITRE ATT&CK STIX")
    files = [x for x in r.json() if x.get("name", "").startswith("enterprise-attack-") and x.get("name", "").endswith(".json")]
    # Sort numerically by semantic version in enterprise-attack-X.Y.json
    def _ver_key(item: Dict[str, Any]) -> Tuple[int, ...]:
        m = re.findall(r"\d+", item.get("name", ""))
        return tuple(int(x) for x in m) if m else (0,)

    latest = max(files, key=_ver_key) if files else None
    if latest and latest.get("download_url"):
        stix_url = latest["download_url"]
        version_name = latest["name"].replace(".json", "")
    else:
        stix_url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
        version_name = "enterprise-attack-latest"

    stix_path = dest_dir / "enterprise-attack.json"
    meta = dl.download_file(stix_url, stix_path, min_free_gb=0.5)
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    obj_count = len(bundle.get("objects", []))

    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": [cfg["source_url"], cfg["repo_url"], stix_url],
        "files": [meta],
        "total_size_bytes": meta["size_bytes"],
        "record_count": obj_count,
        "version": version_name,
    }


def _download_nvd_cve(
    dl: ResilientDownloader,
    cfg: Dict[str, Any],
    dest_dir: Path,
    profile: str,
    profile_cfg: Dict[str, Any],
    previous_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    api_key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.75 if api_key else 6.2
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    max_results = int(profile_cfg.get("nvd_max_results", 150))
    cves_path = dest_dir / "nvd_cves.json"
    existing_map: Dict[str, Any] = {}
    if cves_path.exists():
        try:
            for item in json.loads(cves_path.read_text(encoding="utf-8")).get("vulnerabilities", []):
                cid = item.get("cve", {}).get("id")
                if cid:
                    existing_map[cid] = item
        except Exception:
            existing_map = {}

    now_dt = datetime.now(timezone.utc)
    last_sync = (previous_meta or {}).get("last_synced")
    params: Dict[str, Any] = {"resultsPerPage": min(max_results, 200), "startIndex": 0}
    if last_sync and existing_map:
        try:
            start_dt = datetime.fromisoformat(last_sync.replace("Z", "+00:00")) - timedelta(minutes=5)
            end_dt = min(now_dt, start_dt + timedelta(days=119))
            params["lastModStartDate"] = start_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["lastModEndDate"] = end_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
        except Exception:
            pass
    else:
        start_dt = now_dt - timedelta(days=90)
        params["pubStartDate"] = start_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
        params["pubEndDate"] = now_dt.strftime("%Y-%m-%dT%H:%M:%S.000")

    fetched_urls: List[str] = []
    collected = 0
    while collected < max_results:
        r = dl.request_with_retry("GET", base_url, params=params, headers=headers)
        fetched_urls.append(r.url)
        if r.status_code != 200:
            raise RuntimeError(f"NVD API returned HTTP {r.status_code}: {r.text[:200]}")
        payload = r.json()
        batch = payload.get("vulnerabilities", [])
        for v in batch:
            cid = v.get("cve", {}).get("id")
            if cid:
                existing_map[cid] = v
        collected += len(batch)
        total_avail = int(payload.get("totalResults", 0))
        params["startIndex"] += len(batch)
        if not batch or params["startIndex"] >= total_avail or collected >= max_results:
            break
        time.sleep(delay)

    # Ensure well-known benchmark CVEs (including CVE-2021-44228) are synced if missing
    for anchor_cve in ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-3094"]:
        if anchor_cve not in existing_map:
            time.sleep(delay)
            r_anchor = dl.request_with_retry("GET", base_url, params={"cveId": anchor_cve}, headers=headers)
            if r_anchor.status_code == 200:
                fetched_urls.append(r_anchor.url)
                for v in r_anchor.json().get("vulnerabilities", []):
                    cid = v.get("cve", {}).get("id")
                    if cid:
                        existing_map[cid] = v

    out_payload = {
        "source": base_url,
        "synced_at": _utc_now(),
        "total_records": len(existing_map),
        "vulnerabilities": list(existing_map.values()),
    }
    tmp_cves = cves_path.with_suffix(".json.tmp")
    tmp_cves.write_text(json.dumps(out_payload, indent=2), encoding="utf-8")
    tmp_cves.replace(cves_path)
    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": [cfg["source_url"], *fetched_urls[:5]],
        "files": [
            {
                "path": str(cves_path.relative_to(ROOT)),
                "url": base_url,
                "size_bytes": cves_path.stat().st_size,
                "sha256": sha256_file(cves_path),
                "status": "downloaded",
                "downloaded_at": _utc_now(),
            }
        ],
        "total_size_bytes": cves_path.stat().st_size,
        "record_count": len(existing_map),
        "version": f"NVD-API-2.0-{now_dt.strftime('%Y%m%d')}",
    }


def _download_cisa_kev(dl: ResilientDownloader, cfg: Dict[str, Any], dest_dir: Path) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    r = dl.request_with_retry("GET", cfg["source_url"])
    m = re.search(r'href="([^"]*known_exploited_vulnerabilities\.json)"', r.text, re.I)
    feed_url = urljoin(cfg["source_url"], m.group(1)) if m else "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    kev_path = dest_dir / "known_exploited_vulnerabilities.json"
    meta = dl.download_file(feed_url, kev_path, force=True, min_free_gb=0.1)
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    vulns = data.get("vulnerabilities", [])
    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": [cfg["source_url"], feed_url],
        "files": [meta],
        "total_size_bytes": meta["size_bytes"],
        "record_count": len(vulns),
        "version": str(data.get("catalogVersion", "unknown")),
    }


def _download_owasp(dl: ResilientDownloader, cfg: Dict[str, Any], dest_dir: Path) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    r = dl.request_with_retry("GET", cfg["source_url"])
    api_url = "https://api.github.com/repos/OWASP/Top10/contents/2021/docs/en"
    r_api = dl.request_with_retry("GET", api_url)
    files_meta: List[Dict[str, Any]] = []
    urls: List[str] = [cfg["source_url"], "https://github.com/OWASP/Top10"]
    if r_api.status_code == 200:
        for item in r_api.json():
            name = item.get("name", "")
            dl_url = item.get("download_url")
            if dl_url and name.endswith(".md") and name.startswith(("A", "0x")):
                dest = dest_dir / name
                files_meta.append(dl.download_file(dl_url, dest, min_free_gb=0.1))
                urls.append(dl_url)
    if not files_meta:
        # Fallback: store text extracted from official OWASP Top 10 project page
        soup = BeautifulSoup(r.text, "html.parser")
        txt = soup.get_text("\n", strip=True)
        out = dest_dir / "owasp_top_ten_overview.txt"
        out.write_text(txt, encoding="utf-8")
        files_meta.append({
            "path": str(out.relative_to(ROOT)),
            "url": cfg["source_url"],
            "size_bytes": out.stat().st_size,
            "sha256": sha256_file(out),
            "status": "downloaded",
            "downloaded_at": _utc_now(),
        })
    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": list(dict.fromkeys(urls))[:15],
        "files": files_meta,
        "total_size_bytes": sum(f["size_bytes"] for f in files_meta),
        "record_count": len(files_meta),
        "version": "OWASP-Top10-2021",
    }


def _download_nist_csf(dl: ResilientDownloader, cfg: Dict[str, Any], dest_dir: Path) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    r = dl.request_with_retry("GET", cfg["source_url"])
    soup = BeautifulSoup(r.text, "html.parser")
    text_parts = [f"Source: {cfg['source_url']}\nTitle: {soup.title.string.strip() if soup.title and soup.title.string else 'NIST CSF'}"]
    for el in soup.find_all(["h1", "h2", "h3", "p", "li"]):
        t = el.get_text(" ", strip=True)
        if len(t) > 25:
            text_parts.append(t)

    sub_links = []
    for a in soup.find_all("a", href=True):
        href = urljoin(cfg["source_url"], a["href"])
        if "nist.gov/cyberframework/" in href and href not in sub_links and not href.endswith((".png", ".jpg")):
            sub_links.append(href)

    for sub in sub_links[:6]:
        try:
            rs = dl.request_with_retry("GET", sub)
            if rs.status_code == 200:
                ss = BeautifulSoup(rs.text, "html.parser")
                text_parts.append(f"\n=== Section: {sub} ===")
                for el in ss.find_all(["h1", "h2", "h3", "p", "li"]):
                    t = el.get_text(" ", strip=True)
                    if len(t) > 25:
                        text_parts.append(t)
        except Exception:
            continue

    out_path = dest_dir / "nist_cybersecurity_framework.txt"
    out_path.write_text("\n".join(dict.fromkeys(text_parts)), encoding="utf-8")
    return {
        "status": "downloaded",
        "error": None,
        "resolved_urls": [cfg["source_url"], *sub_links[:6]],
        "files": [
            {
                "path": str(out_path.relative_to(ROOT)),
                "url": cfg["source_url"],
                "size_bytes": out_path.stat().st_size,
                "sha256": sha256_file(out_path),
                "status": "downloaded",
                "downloaded_at": _utc_now(),
            }
        ],
        "total_size_bytes": out_path.stat().st_size,
        "record_count": len(text_parts),
        "version": "NIST-CSF-2.0",
    }


def _download_sigma_rules(
    dl: ResilientDownloader,
    cfg: Dict[str, Any],
    dest_dir: Path,
    profile_cfg: Dict[str, Any],
) -> Dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    max_rules = int(profile_cfg.get("sigma_max_rules", 200))
    # Use GitHub recursive tree API to fetch official Sigma rules efficiently in 1 API call
    tree_url = "https://api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1"
    r = dl.request_with_retry("GET", tree_url)
    if r.status_code != 200:
        raise RuntimeError(f"GitHub tree API returned {r.status_code} for SigmaHQ/sigma")
    tree = r.json().get("tree", [])
    rule_paths = [
        item["path"]
        for item in tree
        if item.get("type") == "blob"
        and item.get("path", "").startswith("rules/")
        and item.get("path", "").endswith(".yml")
    ]
    # Prioritize authentication, linux, network, web, windows/process_creation rules
    priority_prefixes = (
        "rules/linux/",
        "rules/network/",
        "rules/web/",
        "rules/windows/builtin/security/",
        "rules/windows/process_creation/",
    )
    prioritized = [p for p in rule_paths if p.startswith(priority_prefixes)]
    others = [p for p in rule_paths if not p.startswith(priority_prefixes)]
    selected = (prioritized + others)[:max_rules]

    files_meta: List[Dict[str, Any]] = []
    for rel in selected:
        raw_url = f"https://raw.githubusercontent.com/SigmaHQ/sigma/master/{rel}"
        dest = dest_dir / rel.replace("rules/", "")
        try:
            files_meta.append(dl.download_file(raw_url, dest, min_free_gb=0.2))
        except Exception as exc:
            LOGGER.warning("Failed downloading Sigma rule %s: %s", rel, exc)

    return {
        "status": "downloaded" if files_meta else "failed",
        "error": None if files_meta else "Failed to download Sigma rules",
        "resolved_urls": [cfg["source_url"], "https://github.com/SigmaHQ/sigma/tree/master/rules"],
        "files": files_meta,
        "total_size_bytes": sum(f["size_bytes"] for f in files_meta),
        "record_count": len(files_meta),
        "version": f"SigmaHQ-master-{len(files_meta)}rules",
    }


def run_acquisition(
    profile: str = "sample",
    datasets: Optional[List[str]] = None,
    knowledge_only: bool = False,
    confirm_large: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Run automated dataset & threat-intelligence acquisition and update dataset_manifest.json."""
    cfg = load_dataset_config()
    if profile not in cfg["profiles"]:
        raise ValueError(f"Unknown profile '{profile}'. Valid: {list(cfg['profiles'].keys())}")
    profile_cfg = cfg["profiles"][profile]
    min_free = float(profile_cfg.get("min_free_disk_gb", 2.0))
    ok_disk, free_gb = check_disk_space(min_free)
    if not ok_disk:
        raise RuntimeError(f"Insufficient disk space: {free_gb} GB free, profile '{profile}' requires >= {min_free} GB")

    manifest = load_manifest()
    dl = ResilientDownloader(progress_cb=progress_cb)

    def _update_entry(section: str, key: str, entry_cfg: Dict[str, Any], result: Dict[str, Any]) -> None:
        prev_entry = manifest.get(section, {}).get(key, {})
        if result.get("status") == "confirmation_required" and prev_entry.get("files"):
            result = {
                **prev_entry,
                "status": "confirmation_required",
                "error": result.get("error"),
            }
        manifest[section][key] = {
            "id": key,
            "name": entry_cfg["name"],
            "category": entry_cfg.get("category", entry_cfg.get("collection")),
            "source_url": entry_cfg["source_url"],
            "license": entry_cfg["license"],
            "profile": profile,
            "last_synced": _utc_now(),
            **result,
        }
        save_manifest(manifest)

    if not knowledge_only:
        ds_map = cfg["datasets"]
        selected_ds = datasets or list(ds_map.keys())
        for key in selected_ds:
            if key not in ds_map:
                continue
            dcfg = ds_map[key]
            raw_dir = ROOT / dcfg["raw_dir"]
            dl._emit(f"Acquiring dataset {dcfg['name']} ({profile} profile)...")
            try:
                if key == "cicids2017":
                    res = _discover_unb_cicids2017(dl, dcfg, raw_dir)
                elif key == "cicids2018":
                    res = _download_cicids2018(dl, dcfg, raw_dir, profile, profile_cfg, confirm_large=confirm_large)
                elif key == "unsw_nb15":
                    res = _discover_unsw_nb15(dl, dcfg, raw_dir)
                elif key == "loghub":
                    res = _download_loghub(dl, dcfg, raw_dir, profile)
                else:
                    res = {"status": "skipped", "error": "Unsupported dataset key", "files": [], "total_size_bytes": 0, "record_count": 0}
            except Exception as exc:
                LOGGER.exception("Dataset %s failed", key)
                res = {
                    "status": "failed",
                    "error": str(exc),
                    "resolved_urls": [dcfg["source_url"]],
                    "files": [],
                    "total_size_bytes": 0,
                    "record_count": 0,
                    "version": key,
                }
            _update_entry("datasets", key, dcfg, res)

    ks_map = cfg["knowledge_sources"]
    selected_ks = [k for k in (datasets or list(ks_map.keys())) if k in ks_map]
    if datasets and not selected_ks and not knowledge_only:
        selected_ks = []
    elif not datasets:
        selected_ks = list(ks_map.keys())

    for key in selected_ks:
        kcfg = ks_map[key]
        dest_dir = ROOT / kcfg["storage_dir"]
        dl._emit(f"Acquiring knowledge source {kcfg['name']}...")
        try:
            if key == "mitre_attack":
                res = _download_mitre_attack(dl, kcfg, dest_dir)
            elif key == "nvd_cve":
                prev = manifest.get("knowledge_sources", {}).get("nvd_cve")
                res = _download_nvd_cve(dl, kcfg, dest_dir, profile, profile_cfg, previous_meta=prev)
            elif key == "cisa_kev":
                res = _download_cisa_kev(dl, kcfg, dest_dir)
            elif key == "owasp":
                res = _download_owasp(dl, kcfg, dest_dir)
            elif key == "nist":
                res = _download_nist_csf(dl, kcfg, dest_dir)
            elif key == "sigma":
                res = _download_sigma_rules(dl, kcfg, dest_dir, profile_cfg)
            else:
                res = {"status": "skipped", "error": "Unknown knowledge key", "files": [], "total_size_bytes": 0, "record_count": 0}
        except Exception as exc:
            LOGGER.exception("Knowledge source %s failed; retaining last valid local files/index", key)
            prev_ks = manifest.get("knowledge_sources", {}).get(key, {})
            if prev_ks.get("status") == "downloaded" and prev_ks.get("files"):
                res = {
                    **prev_ks,
                    "sync_error": str(exc),
                    "error": f"Sync failed ({exc}); retained last valid knowledge snapshot.",
                }
            else:
                res = {
                    "status": "failed",
                    "error": str(exc),
                    "resolved_urls": [kcfg["source_url"]],
                    "files": [],
                    "total_size_bytes": 0,
                    "record_count": 0,
                    "version": key,
                }
        _update_entry("knowledge_sources", key, kcfg, res)

    return manifest
