# CyberSentinel AI — Dataset Card

## Integrated & Validated Sources
1. **CSE-CIC-IDS2018** (`AWS S3` public processed CSV slices): `57,275` raw -> `40,277` cleaned rows, `81` flow features across `5` classes. Strictly separated from system log schemas.
2. **LogHub** (`https://github.com/logpai/loghub`): `10,000` raw -> `7,535` deduplicated records across Apache, HDFS, Linux, OpenSSH, and Windows (`14` fields).
3. **MITRE ATT&CK Enterprise STIX (`v20.1`)**: `750` indexed techniques & mitigations in `mitre_attack`.
4. **NVD CVE 2.0**: `303` CVE records in `vulnerability_intelligence` with incremental `lastModStartDate` sync.
5. **CISA KEV Catalog**: `1,850` exploited CVE entries in `cisa_kev`.
6. **OWASP Top 10, NIST CSF 2.0 & SigmaHQ Rules**: `94` chunked policy sections (`security_policies`), `200` Sigma YAML rules (`detection_rules`), and `2` validated historical summaries (`historical_incidents`) totaling **`3,199`** ChromaDB documents.

## Unavailable / Externally Blocked Datasets
- **CICIDS2017** (`https://www.unb.ca/cic/datasets/ids-2017.html`): Official mirror requires interactive UNB registration (`regForm`). Automated bypass is prohibited; manually download official CSVs into `data/raw/cicids2017/` to ingest.
- **UNSW-NB15** (`https://research.unsw.edu.au/projects/unsw-nb15-dataset`): Official portal returned HTTP 503 Service Unavailable (UNB mirror also requires registration). Manually place official CSVs in `data/raw/unsw_nb15/`.
