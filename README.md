# threat-watch

A daily, machine-readable feed of **newly exploited vulnerabilities** and **AI incidents**, compiled from public sources by a short Python script with no dependencies.

It is the feed behind the threat panel on [noxwarden.com](https://noxwarden.com). Use it in a dashboard, a chat channel or a feed reader.

| File | Format | Link |
|---|---|---|
| `data/feed.xml` | Atom 1.0 | [raw](https://raw.githubusercontent.com/NoxwardenHQ/threat-watch/main/data/feed.xml) |
| `data/feed.json` | JSON Feed 1.1 | [raw](https://raw.githubusercontent.com/NoxwardenHQ/threat-watch/main/data/feed.json) |
| `data/watch.json` | compact JSON (below) | [raw](https://raw.githubusercontent.com/NoxwardenHQ/threat-watch/main/data/watch.json) |
| `data/browsers.json` | current stable browser majors | [raw](https://raw.githubusercontent.com/NoxwardenHQ/threat-watch/main/data/browsers.json) |

The files are rebuilt every day at 05:23 UTC by GitHub Actions and committed only when they change.

## What goes in

| Kind | Source | Selection |
|---|---|---|
| `EXPLOITED`, `RANSOMWARE` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | the 14 most recently added entries; `RANSOMWARE` when known ransomware use is recorded |
| `EU · EXPLOITED` | [ENISA EU Vulnerability Database](https://euvd.enisa.europa.eu/) | exploited entries not already in KEV, at most 6 |
| `CRITICAL` | ENISA EU Vulnerability Database | critical entries not already listed, at most 5 |
| `AI INCIDENT` | [AI Incident Database](https://incidentdatabase.ai/) | one entry per incident, English headlines, at most 7 |

Duplicates are removed by CVE and by product, labels are shortened to one readable line, and the newest 36 items are kept. If a source is unreachable, the run continues with the others and records which sources loaded.

`browsers.json` holds the current stable major versions of Chrome, Firefox (and Firefox ESR) and Edge, from the vendors' own release endpoints. Use it to tell a visitor that their browser is out of date.

## Compact format

```json
{"updated": "2026-12-20T07:37:19Z",
 "sources": ["CISA KEV", "ENISA EUVD", "AI Incident Database"],
 "items": [{"d": "2026-12-19", "k": "EXPLOITED", "w": 1,
            "t": "Example Router — OS Command Injection · CVE-2026-0001",
            "u": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001", "s": "CISA KEV"}]}
```

`d` date (UTC) · `k` kind · `w` 1 when the item should be highlighted · `t` one-line title · `u` link to the authoritative record · `s` source.

## Run it yourself

```bash
python3 watch.py data
python3 feeds.py data
python3 -m unittest discover -s tests -t .
```

Python 3.10 or later, standard library only. The script identifies itself with the User-Agent `noxwarden-threat-watch/1.0` and makes one request per source per run.

## Limits

- This is a pointer to authoritative records, not an advisory. Always read the linked entry before acting.
- Headlines are shortened. AI-incident headlines come from the reports indexed by the AI Incident Database and are not verified by us.
- A day with no change produces no commit.

## Data and licence

The code is licensed under [Apache-2.0](LICENSE). The feed content comes from the sources above and remains subject to their terms: CISA KEV is a U.S. Government work, ENISA EUVD data is published by ENISA, and AI Incident Database records belong to that project and its contributors. Every item links back to its source. See [NOTICE](NOTICE).

## Security

To report a vulnerability in this project, write to security@noxwarden.com. Our policy: [noxwarden.com/security.html](https://noxwarden.com/security.html).

---

Maintained by [Noxwarden](https://noxwarden.com) · Every intelligence needs a guardian.
