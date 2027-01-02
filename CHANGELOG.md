# Changelog

## 2.23 · 2027-01-02

- Clicking a Windows alert brings the browser window with PULSE to the front, also when it is covered or minimized, and shows the alert there. A new tab opens only when PULSE is not the current tab of any window.
- News in the Basic view: the only filters are period and read status. Publisher buttons stay in Advanced.

## 2.22 · 2027-01-02

- Fixed: the same Windows alert came back after every check. A PULSE tab opened before the alert thresholds changed kept restoring the old ones.
- Fixed: an alert that was slow to appear could be shown again after every check.
- Alert thresholds are only in **Windows alerts**. **Watchlist** now sets what appears in **My threats**. Existing rules are kept.
- Clicking a Windows alert no longer leaves another PULSE tab open. The open tab shows the alert, or the new tab replaces it.
- Changes to the watchlist and alerts apply at once in all open tabs of the browser.

## 2.21 · 2027-01-02

- New layout: navigation and sources on the left, Morning Brief next to the search, full-width list.
- **Basic** and **Advanced** views. PULSE starts in Basic and remembers each person's choice.
- My threats is split into **Act now**, **Check today** and **Later**. Direct, Possible and Mentioned labels are visible in both views.
- Rows show the CVE ID, the affected product and the type of problem. The full description is in the details. Read entries are greyed out.
- **All** in Morning Brief opens the whole brief as one list. The read status filter is also in Basic.
- Entry buttons are the same in both views: **Mark as reported**, **Mark read**, **Bookmark** and **Actions** (Outlook draft, Teams draft, Jira search, new Jira ticket).
- **Older CVE IDs** switch next to **Mark shown as read** in both views.
- **Mentioned only** entries have their own section with an explanation and a count.
- **Mark as reported** and the **Reported** list. PULSE shows what changed after the report.
- **Jira Cloud** through its API, with each person's own API token from **Settings → Jira connection**. **Find in Jira** lists tickets that mention the CVE in your projects. **Create Jira ticket** prepares a ticket to check, warns about existing ones and marks the CVE as reported.
- **Windows alerts** now also has thresholds for vulnerabilities: for all software, for a group and for a single program.
- Fixed: a WordPress plugin named after a product, such as a third-party Grafana plugin, was shown as **Direct**. It is now **Mentioned**. The same applies to packages by other authors and tools made for a product, such as “Time Tracking for Grafana”.
- Select several priorities, matches, groups and news sources at once. Save filters as a view.
- Periods of 1, 2 and 8 hours and a custom range. Lists also include CVEs that reached PULSE in the period up to 7 days after publication.
- **Undo** after marking entries as read. Opening an entry scrolls to its details.
- Fixed: new CVEs with last year's ID were hidden by default. After New Year this affected most new entries.
- News looks like the alert list, with summaries, read marks and bookmarks.
- Settings, read marks, bookmarks, cases and accounts are kept.

## 2.20 · 2026-12-30

- Databases, profiles and logs moved to `data/`. The update moves them and keeps settings, read marks, cases and accounts.
- To back up PULSE, close it and copy `data` and `config`.
- `UPDATE.cmd --rollback` to an older version moves the databases back.

## 2.19 · 2026-12-30

- Company catalog moved to `config/catalog.local.json`. The package ships an example catalog only.
- `UPDATE.cmd` migrates the 2.15–2.18 catalog and Defender names, and keeps settings, read marks, cases and accounts.
- New **Updates** button: checks GitHub Releases, shows the changelog and installs after confirmation with SHA-256 verification and a backup.
- `UPDATE.cmd --rollback` restores the previous program files and keeps current data.
- Own vendor feeds live in `config/advisories.local.json`. Earlier edits are moved there.
- An interrupted update is undone on the next run of `UPDATE.cmd`.
- Watchlist groups in filters come from the active catalog.
- Fixed the container build, which could not find `login.html`.
