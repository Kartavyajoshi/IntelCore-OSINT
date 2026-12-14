# Analyst Workflow

IntelCore is organised around a case, not around a scan. A scan produces evidence;
the case is the analyst's work on that evidence, and it is what gets handed over,
reviewed or escalated.

## The loop

```
Case queue ──► Triage ──► Notebook ──► Activity ──► Brief
   ▲               │          │           │           │
   └───────────────┴──────────┴───────────┴───────────┘
        state persists per target in the browser
```

1. **Pick or open a case.** The left rail lists saved targets with a status dot
   and the last risk score. Each open target gets a tab; the tab is the case.
2. **Triage first.** The default view is ranked by severity, not by module. Each
   finding carries severity, confidence, category, source and remediation, and
   you decide what it is.
3. **Record the decision.** Every finding has four dispositions — *open*,
   *acknowledged*, *follow-up*, *false positive*. The summary strip and the
   notebook keep the count in front of you.
4. **Write it down.** Notes are timestamped and belong to the case. Indicators are
   extracted from findings and surface data; one click copies one, one click
   copies all.
5. **Move the case.** Status moves through *New → In review → Escalated → Closed*.
   Every move, disposition and note is appended to the activity log.
6. **Hand it over.** The Brief is the backend report plus an analyst appendix
   containing the status, triage counts, notes, dispositions and the activity log.

## Where the state lives

| State | Storage | Lifetime |
|---|---|---|
| Case status, notes, dispositions, activity | `localStorage["intelcore_cases_v1"]` | Per browser profile, per target |
| Notebook open/closed preference | `localStorage["intelcore_notebook_open"]` | Per browser profile |
| Scans, findings and raw evidence | SQLite (`osint_data.db`) + `reports/` | Persistent, shared by CLI/web/GUI |
| Theme | `localStorage["intelcore_theme"]` | Per browser profile |

Keys are the lower-cased target string, so `Example.com` and `example.com` are the
same case. Nothing in the case file is sent to the server; clearing site data
clears the case work, while the scans remain in the database and can be reloaded.

## Views

| View | Question it answers |
|---|---|
| **Triage** | What did we find, how bad is it, and what have I decided about it? |
| **Surface** | What is exposed — DNS, subdomains, ports, buckets, endpoints, headers? |
| **Graph** | How is the target connected to the infrastructure around it? |
| **Timeline** | What happened, in order — scan evidence plus my own actions? |
| **Raw** | What exactly did the scanner return, and how does it compare to an earlier run? |

## Keyboard

| Keys | Action |
|---|---|
| `Enter` in the target field | Run the selected profile |
| `Ctrl` + `K` | Command palette: jump to a view, switch tab, or investigate a new target |
| `j` / `k` in Triage | Move focus down / up across findings |
| `o` / `a` / `f` / `x` in Triage | Mark focused finding Open / Acknowledged / Follow-up / False positive |
| `n` in Triage | Focus the Case Notebook note composer (`Ctrl` + `Enter` saves) |
| `Esc` | Close the palette, report modal, or module picker |

## Multi-target work

Open a second target from any IOC: pivot chips, notebook indicators and finding
evidence all open a new tab. Tabs are independent cases, so you can hold a
provider, a client host and a suspicious domain side by side while keeping each
one's triage state separate.
