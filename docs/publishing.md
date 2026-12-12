# Publishing

Reports in this repo are produced from findings of [Atari](https://github.com/R0N1N9/atari), which watches public feeds for threat activity nobody has written up yet. Atari's own output is raw leads; only the findings an analyst confirms become reports here.

## Publish a finding

1. Read the finding on the Atari site or in `campaigns/reports/` of the Atari repo.
2. In the Atari repo, add it to `campaigns/review.yml` and commit:

   ```yaml
   at-actor-kotik:
     verdict: confirmed
     note: Seen in our own telemetry; the brand reuses a known locker.   # optional, shown as "Analyst comment"
     by: jr                                                               # optional, shown as the analyst
   ```

3. Within the hour, the **Publish Atari finished intel** workflow here renders it as `CTI-<year>-<nnnn>` and commits it. Run the workflow by hand from the Actions tab to publish at once.

`watching` and `dismissed` findings are never published. To confirm a finding in Atari without publishing it, add `publish: false`.

## After publishing

- **IDs and paths are permanent.** A report keeps its number and file name.
- **Updates.** When Atari's finding changes (new indicators, new evidence) or you edit the note, the report is re-rendered and its `updated` date moves. The `published` date never changes.
- **Withdrawal.** Changing the verdict to `dismissed` keeps the report but marks it `withdrawn` with your note, and removes its detection rules.
- **Archived findings.** When Atari archives a finding, the last version of the report stays as it is.
- Do not edit reports by hand: the next update to the finding overwrites them. Put analysis in the `note` instead.

## How it works

`publisher/publish.py` reads a checkout of the Atari repo (`campaigns/findings`, `campaigns/archive`, `campaigns/stix`, `campaigns/exports`, `campaigns/feeds/rules.json` and `campaigns/review.yml`) and writes `reports/`, `index.json` and the table in `README.md`. The workflow runs it hourly.

Atari is a private repo, so the workflow reads it with the `ATARI_READ_TOKEN` secret of this repo. To create it: GitHub, Settings, Developer settings, Personal access tokens, Fine-grained tokens, Generate new token. Repository access: Only select repositories, `R0N1N9/atari`. Permissions: Repository permissions, Contents, Read-only (Metadata is added automatically). Then in this repo: Settings, Secrets and variables, Actions, New repository secret, name `ATARI_READ_TOKEN`. Fine-grained tokens expire, at most a year out; when the workflow starts failing at its second checkout step, generate a new one and replace the secret.

Only what the publisher writes into `reports/` leaves Atari: confirmed findings, their indicators, rules and your note. Nothing else from the private repo is copied here. The "Produced from Atari finding" link in each report points into the private repo and opens only for you.

Confidence words map from Atari's confidence score: high is 70 and above, moderate is 40 to 69, low is below 40.

Run it locally:

```sh
git clone https://github.com/R0N1N9/atari ../atari
pip install pyyaml pytest
python publisher/publish.py --atari ../atari --out .
python -m pytest -q publisher/tests
```
