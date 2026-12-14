# Publishing

Reports in this repo are produced from findings of [Atari](https://github.com/R0N1N9/atari), which watches public feeds for threat activity nobody has written up yet. Atari's own output is raw leads; only the findings an analyst confirms become reports here.

## Publish a finding

1. Read the finding on the Atari site.
2. Press **Approve** on it (waiting list, daily digest or the finding's page) and submit the GitHub form it opens. That writes the entry below into `campaigns/review.yml` of the Atari repo for you. You can also add it by hand and commit:

   ```yaml
   at-actor-kotik:
     verdict: confirmed
     note: Seen in our own telemetry; the brand reuses a known locker.   # optional, shown as "Analyst comment"
     by: jr                                                               # optional, shown as the analyst
   ```

3. Within the hour, the **Publish Atari finished intel** workflow here renders it as `CTI-<year>-<nnnn>` and commits it. Run the workflow by hand from the Actions tab to publish at once.

`watching` and `dismissed` findings are never published. Add `blog: true` (the **Approve + blog post** button does) to have the website also show the report as a journal entry; it is carried as `blog` in `feed.json`. To confirm a finding in Atari without publishing it, add `publish: false`.

## What is published for each finding

| File | Content |
| :--- | :--- |
| `CTI-<year>-<nnnn>-<slug>.md` | The finished (FINTEL) report. Its front matter carries the title, summary, tags, dates, confidence, the report's public address and direct links to the files below, so a website can render it as it is. YARA rules are also shown inside the report when they are short. |
| `.stix.json` | STIX 2.1 bundle from Atari. |
| `.iocs.csv`, `.iocs.json` | The indicators. The CSV is defanged; the JSON gives each one defanged and plain, with type, dates and sources. Absent when the finding has no indicators (a new extortion brand, for one). |
| `.yar` | YARA rules that are safe to share (see below). Absent when the finding has none. |

### Which signatures are shared

Only YARA, and only rules built on what is unique to the activity:

- a rule you saved for the finding in Atari's rule editor (`campaigns/rules/custom`), unless it is withheld or failed validation;
- the one generated rule for the finding that passed every gate in Atari: false-positive risk rated low, built on strings that appear in no unrelated finding and are absent from the clean-software string set, its unit tests pass, it matches at least two parsed samples of the finding and none of any unrelated finding. Atari lists these in `campaigns/feeds/autonomy.json` under `ready_rules`.

Never shared as a signature: a rule that only lists the finding's hashes, domains or addresses, in any format (the Sigma and Suricata exports are of this kind, as are hash-list YARA rules), a rule on a bare fingerprint such as one import hash, and any rule with no strings section or whose condition does not use its strings. Those values are already in the indicator files and the STIX bundle.

Many findings therefore have no `.yar`. To publish one for such a finding, write and save a rule for it in the rule editor.

`feed.json` at the root lists every report, newest first, with its summary, tags, absolute links to every file and a ready post for X (`tweet`). It is the one file a website needs to read.

### The test record on a generated rule

A generated YARA rule is published with a comment block above it saying what it was checked against in Atari: the date, how many of the finding's parsed samples it matches, that it matched no parsed sample of an unrelated finding, how many of its strings occur in no other finding and are absent from the clean-software set, and how many unit tests it passed. Every number is copied from Atari's draft. It is a record of automated checks on public data, not a guarantee, and the file says so. A rule you wrote yourself is marked as an analyst rule with no automated record.

### The release check

Before anything is written for a confirmed finding, the publisher checks it. A finding that fails is held back, the others are published as usual, and the run ends red with the reason in the "Render reports" step. What is already public for that finding stays as it was.

- **Complete indicator list.** Every indicator of the finding must be publishable. If one has no value to write out, the finding is held, because the list would be silently incomplete. If Atari's own CSV export has fewer rows than the finding has indicators, the publisher writes the full list itself.
- **Nothing first-party.** An indicator that names the honeynet or the sandbox as a source, or a STIX bundle carrying honeynet or sandbox detail, holds the finding.
- **Nothing that identifies the publisher.** When the `PROTECTED_IDENTIFIERS` secret is set (your real names, personal emails, usernames, phones, places, employers, one per line), a finding whose text, review note, research trail, evidence captions, screenshot text, STIX bundle, YARA rules or indicator export carries one of them is held. Matching ignores case, spacing and punctuation (`Jane Q Doe` also catches `jane.q.doe`), and phones match on their digits. The log names the identifier by its number in your list, never the identifier itself, because Actions logs of a public repo are public. Fill the secret from Katana: Kemuridama > Identity > Separation > "Copy for the cti release check", then paste it in this repo's Settings > Secrets and variables > Actions as `PROTECTED_IDENTIFIERS`. The identifiers are never written into this repo.

### Persona guard before every commit

After the reports are rendered, `publisher/persona_guard.py --changed` reads every file the run wrote. A protected identifier in any of them, or a picture that still carries metadata (PNG text or EXIF chunks, JPEG EXIF, XMP or comments), fails the run before the commit, so nothing is pushed. To check what is already published as well, run the workflow by hand with **audit_all** ticked. Without the secret the run prints a warning and checks picture metadata only.

Git history is not part of this check. Commits made through GitHub (merges, web edits) carry the name on your GitHub profile; Kemuridama's Separation check lists them.

### One bundle for everything

`stix/all.stix.json` holds the objects of every active report in one STIX 2.1 bundle, for anyone who imports the whole library. `feed.json` links it as `bundle`. A withdrawn report's objects leave it.

### Blog post

When a finding is approved with "Approve + blog post" (`blog: true`), the publisher writes `<report>.post.md` beside the report and `feed.json` links it as `post`. The post is built from a fixed template and the finding's own facts: what was found, why it matters, how to detect it, where to get the data. No text is generated by a model. Turning the choice off removes the file.

## How we found this

When Atari has a research trail for a finding (`campaigns/feeds/trails.json`), the report and the blog post gain a "How we found this" section: a numbered, dated list of the steps that led to it, and `feed.json` carries the same list as `trail`. The publisher reads only each step's day, title and `public` sentence. Atari writes those sentences from fixed templates, with no handle, forum, account, victim or honeynet detail, and steps the analyst marked hidden are left out. A single step is not printed.

Under the trail come the evidence pictures (`publisher/evidence.py`). Atari writes each one as data in `campaigns/feeds/evidence.json`: a title, a day, up to four numbered rows and a caption per row, built from counts, days and fixed words. The publisher checks every word (allowed characters, values that are a count, a day or a plain word, and the same leak patterns as the trail), then draws a 1,200-pixel PNG with a numbered box around each value and prints the captions as a numbered list under it. The picture is drawn from checked text, so nothing has to be read back out of it, and it carries no metadata. Files sit beside the report in `<report>.evidence/`, at most six; a card left out later has its file removed. A card that fails a check holds the report. `feed.json` carries them as `evidence` (url, alt text, captions). The workflow installs Pillow for this.

Screenshots from Kaginawa and Shikoro (`kind: "shot"` in evidence.json, PNG files under `campaigns/evidence/shots/` in Atari) are real pixels, so they get one more check. The publisher reads the text back out of each one with Tesseract and holds the report if it finds an email, onion, handle, wallet, key or token, a private address, or any address, host name or long hash that is not one of the report's own indicators. If Tesseract is missing or cannot read the picture, the report is held too. A screenshot that passes gets its numbered boxes drawn in and is re-encoded with no metadata. Leaving a screenshot out in Atari releases a report it was holding. Both workflows install `tesseract-ocr`.

The release check reads every sentence again before anything is written. A sentence that holds an email address, an onion address, a link, a handle, a host name, a network address, a wallet address, a key or a long hash holds the whole report back, and the run ends red with the step named.

## On the website

`feed.json` and the report files are served from `raw.githubusercontent.com`, which any page may fetch. A site can list `feed.json` and render each report's Markdown, at build time or in the browser.

Once the site shows reports, set the repository variable `CTI_SITE_URL` here (Settings, Secrets and variables, Actions, Variables) to the page's address, such as `https://roninsec.org/cti`. From the next run, each report's `url` and the link in its X post read `<CTI_SITE_URL>/?r=<CTI id>`, which is how the page at roninsec.org/cti (`cti/index.html` in R0N1N9/roninsec) addresses one report. Without the variable they point at the report on GitHub.

## MISP feed

`misp/` holds the active reports in MISP's feed format, so another team's MISP (or OpenCTI's MISP feed connector) can subscribe to them:

| File | Content |
| :--- | :--- |
| `manifest.json` | One row per event: uuid, title, date, timestamps and tags. |
| `<uuid>.json` | One event per active report. Attributes: each indicator (sha256/md5/sha1, `ip-dst`, `domain`, `hostname`, `url`, with `to_ids` set), the shared YARA file as one `yara` attribute, the CVE for an exploitation report (`vulnerability`), the report's address (`link`) and its summary (`text`). Tags: `tlp:clear`, `roninsec:report`, `roninsec:type`, `roninsec:confidence`. |
| `hashes.csv` | md5 of every attribute value and its event uuid, which MISP uses for fast lookups. |
| `withdrawn.json` | uuids of events that left the feed, with the report id and day, and no values. Present only when there are any. |

To subscribe in MISP: Sync Actions, Feeds, Add Feed; URL `https://raw.githubusercontent.com/R0N1N9/cti/main/misp`, source format **MISP Feed**, then enable it and fetch.

`publisher/misp.py` builds the feed at the end of every publisher run, from `index.json` and the indicator and YARA files already written beside each report. It reads nothing from Atari, so it can only carry what the reports already carry, after the release check. A report that is held is not in it; a report that is withdrawn (dismissed, taken back with `publish: false`, or marked anything other than TLP:CLEAR) has its event removed and its uuid listed in `withdrawn.json`. MISP does not delete events it already pulled when they leave a feed, so a subscriber who wants withdrawals honoured deletes those uuids. Approving a report again puts the event back under the same uuid.

Event and attribute uuids are derived from the report id and value, so they never change. An event's timestamp moves only when its content changes, which is what makes a subscribed MISP pull the new version; an unchanged run rewrites nothing. `python publisher/misp.py --out .` rebuilds the folder from `index.json` alone.

## Posting to X

Nothing is posted automatically. The publisher writes a post of at most 280 characters (as X counts them) for each active report: its ID and title, up to two defanged indicators, confidence, what the package holds (YARA is named only when a rule was shared), the link and hashtags. It is in `feed.json` and `index.json` as `tweet`, and Atari shows it on the finding's page with a Copy button.

## After publishing

- **IDs and paths are permanent.** A report keeps its number and file name.
- **Updates.** When Atari's finding changes (new indicators, new evidence) or you edit the note, the report is re-rendered and its `updated` date moves. The `published` date never changes.
- **Withdrawal.** Changing the verdict to `dismissed` keeps the report but marks it `withdrawn` with your note, and removes its detection rules, indicator files and X post.
- **Taking a report back.** Atari's **Withdraw report** button sets `publish: false` on a finding that is already public. The effect is the same as a withdrawal, but the finding stays confirmed in Atari. Approving it again publishes it again under the same ID. Earlier versions stay in this repository's git history: a withdrawal is not a deletion.
- **Removing a blog post.** Atari's **Remove blog post** button drops `blog: true`. The post file is deleted and the website's journal no longer lists it; the report stays.
- **Editing by hand.** You can edit a report (`.md`) or a post (`.post.md`) in this repository, for example with GitHub's pencil button. The publisher remembers what it last wrote and leaves a file alone once it differs, so your text survives later updates of the finding; `index.json` lists such files under `edited`. Delete the file to get the generated text back at the next publish. A withdrawal always rewrites the report. The title and summary shown in lists come from the finding, not from the edited file.
- **Confidence and TLP.** `confidence: 0-100` in review.yml (Atari's **Confidence and TLP** control) replaces the automated score in the report, the post and the lists; the report says both. `tlp: GREEN`, `AMBER`, `AMBER+STRICT` or `RED` means the finding is not published, and a report that is already public is withdrawn. Everything in this repository is TLP:CLEAR.
- **Order.** `order: 1`, `order: 2`, ... in review.yml (Atari's **Move up** and **Move down** set them) put those reports first in `feed.json` and the README table, in that order. Reports without one follow, newest first.
- **Archived findings.** When Atari archives a finding, the last version of the report stays as it is.
- Do not edit reports by hand: the next update to the finding overwrites them. Put analysis in the `note` instead.

## How it works

`publisher/publish.py` reads a checkout of the Atari repo (`campaigns/findings`, `campaigns/archive`, `campaigns/stix`, `campaigns/exports`, `campaigns/feeds/rules.json`, `campaigns/feeds/autonomy.json`, `campaigns/feeds/signature_drafts.json`, `campaigns/feeds/trails.json` and `campaigns/review.yml`) and writes `reports/`, `index.json`, `feed.json` and the table in `README.md`. The workflow runs it hourly.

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
