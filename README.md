# CTI

Cyber threat intelligence: finished intelligence reports, published from findings that an analyst has reviewed and confirmed.

Every report is **TLP:CLEAR** and may be shared freely. Indicators are defanged and are leads for investigation; validate them in your own environment before blocking.

## What is here

- `reports/<year>/CTI-<year>-<nnnn>-<slug>.md`: the finished report (bottom line, key judgments, details, timeline, indicators, detection, recommended actions, sources).
- Next to each report, under the same name:
  - `.stix.json`: the STIX 2.1 bundle.
  - `.iocs.csv` and `.iocs.json`: the indicators (the CSV is defanged; the JSON has both forms).
  - `.yar`: the YARA rules, where the finding has samples or an analyst wrote one. Also `.sigma.yml` and `.suricata.rules` where available.
- `feed.json`: every report with its summary and direct links to each file, for a website to list.
- `index.json`: the publisher's own catalogue.

How reports get here is described in [docs/publishing.md](docs/publishing.md).

## Reports

<!-- INDEX:START -->
No reports published yet.
<!-- INDEX:END -->
