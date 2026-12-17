# CTI

Cyber threat intelligence: finished intelligence reports, published from findings that an analyst has reviewed and confirmed.

Every report is **TLP:CLEAR** and may be shared freely. Indicators are defanged and are leads for investigation; validate them in your own environment before blocking.

## What is here

- `reports/<year>/CTI-<year>-<nnnn>-<slug>.md`: the finished report (bottom line, key judgments, details, timeline, indicators, detection, recommended actions, sources).
- Next to each report, under the same name:
  - `.stix.json`: the STIX 2.1 bundle.
  - `.iocs.csv` and `.iocs.json`: the indicators (the CSV is defanged; the JSON has both forms).
  - `.yar`: YARA rules built on what is unique to the activity, published only when false positives are unlikely. Rules that merely list a finding's hashes, domains or addresses are not published as signatures; those values are in the indicator files.
- `feed.json`: every report with its summary and direct links to each file, for a website to list.
- `misp/`: every active report as a MISP feed event (indicators, YARA, CVE, link and summary). Add it to MISP as a feed with the URL `https://raw.githubusercontent.com/R0N1N9/cti/main/misp`, source format "MISP Feed".
- `index.json`: the publisher's own catalogue.

How reports get here is described in [docs/publishing.md](docs/publishing.md).

## On the website

Reports are listed at [roninsec.org/cti](https://roninsec.org/cti/), each with its files and the full report.

| | |
| :---: | :---: |
| <img src="docs/screenshots/cti.png" alt="The report list at roninsec.org/cti with the MISP subscribe box"> | <img src="docs/screenshots/cti-report.png" alt="One report on the website: metadata, TLP, file buttons, bottom line and key judgments"> |
| The report list | One report |

The pictures use a made-up demo feed (reports marked DEMO), not real reports. They are made by
`scripts/screenshots.py --cti PATH` in the roninsec repo.

## Reports

<!-- INDEX:START -->
| ID | Title | Type | Confidence | Status | Updated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [CTI-2026-0002](reports/2026/CTI-2026-0002-cve-2026-2699-ear-vulnerability-in.md) | CVE-2026-2699: EAR vulnerability in Progress ShareFile Storage Zones Controller (SZC) | Vulnerability exploitation | high | active | 2026-12-17 |
| [CTI-2026-0001](reports/2026/CTI-2026-0001-unattributed-malware-sample-cluster-of.md) | Unattributed malware sample cluster of near-identical files (3 msi samples) | Malware | high | active | 2026-12-17 |
<!-- INDEX:END -->
