# AppReady AI — Design.md (UX, UI and Design System)

| Field | Value |
|---|---|
| Version | 1.0 draft · 2026-11-28 |
| Depends on | `PRD.md` §3 (enums), `FRD.md` (FR IDs) |
| Stack | Next.js · TypeScript · Tailwind · Radix UI primitives (architecture §11) |

---

## 1. Design principles

1. **Truth over comfort.** Gaps, errors and "not assessed" are first-class, never hidden in a footer.
2. **Evidence one click away.** Every claim opens its evidence, source and limitations.
3. **Severity and confidence are two visible dimensions.** Never merged into one colour.
4. **Calm, precise, non-alarmist.** We inform; we do not threaten.
5. **No dark patterns, no fake progress, no fake success.**
6. **Accessible by default** (WCAG 2.2 AA), keyboard first, colour is never the only signal.

---

## 2. Information architecture

```
Org switcher
├── Projects (home)
│   └── Project
│       ├── Overview            (latest status per platform, open findings, gaps)
│       ├── Builds & Scans      (timeline, upload, start scan)
│       ├── Findings            (filters, table, detail drawer)
│       ├── Compare             (build A vs build B)
│       ├── Declarations        (questionnaire, privacy policy, Data Safety, listing)
│       ├── Reports             (exports, share links)
│       └── Settings            (platforms, framework, delete/archive)
├── Rules                       (browse rule catalogue, sources, effective dates)
├── Organisation                (members, retention, opt-ins, audit log)
├── Status                      (platform readiness; also a global banner)
└── Account                     (profile, MFA, sessions)
```

## 3. Key user flows

**F1 Onboard → first report**
`Sign in → Create project → Choose platform(s) → Upload build → [Intake progress] → Add context (skippable, with consequences shown) → Start scan → Live progress → Report`

**F2 Review & remediate**
`Findings → filter (Critical/High, Android) → open finding → read evidence/source/limitations → mark Needs review / Accepted risk (reason) → fix in code → rescan → Compare shows Resolved`

**F3 Share with client**
`Report → Export PDF/HTML → (optional) Create expiring share link with redaction → copy link`

**F4 Degraded platform**
`Start scan → Android paused banner → explanation + status link → user can still view history/reports; Start button disabled with reason`

---

## 4. Screen inventory

| ID | Screen | Purpose | Related FR |
|---|---|---|---|
| S-01 | Sign in / sign up | Magic link, OAuth, MFA | FR-AUTH |
| S-02 | Projects list | Find/create projects; status chips | FR-PRJ |
| S-03 | Create project dialog | Name, platforms, framework, category | FR-PRJ-001 |
| S-04 | Project overview | Per-platform latest scan, gaps | FR-PRJ-004 |
| S-05 | Upload | Resumable upload, supported-format help, intake progress | FR-UPL |
| S-06 | Pre-scan checklist | Shows what will be **not assessed** unless inputs added | FR-SCN-001 |
| S-07 | Scan progress | Per-check live status | FR-SCN-007 |
| S-08 | Report (summary + coverage) | The product's main screen | FR-REP |
| S-09 | Findings table + detail drawer | Triage and evidence | FR-FND |
| S-10 | Declarations wizard | Questionnaire/policy/listing | FR-PRV, FR-LST |
| S-11 | Compare builds | New/Resolved/Persistent | FR-HST |
| S-12 | Rule catalogue & rule detail | Transparency about rules | API-021 |
| S-13 | Org settings & audit log | Retention, opt-ins, members | FR-DAT, FR-OPS-004 |
| S-14 | Share-link view (read-only) | Client-facing report | FR-REP-007 |
| S-15 | Status page / banner | Platform readiness | FR-OPS-001 |

---

## 5. Wireframes (descriptions)

### S-08 Report — summary and coverage

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Acme Notes · Android · v2.4.0 (build 241) · APK · sha256 9f2c…            │
│ Scan: 28 Nov 2026 14:02 · Rule pack 2026.11.3 · Engines verified ✓        │
│ STATUS: Complete with gaps  (3 checks not assessed, 1 error)   [Why?]     │
├──────────────────────────────────────────────────────────────────────────┤
│  Critical findings   Warnings        Passed checks    Not assessed        │
│        2                 9               31               4               │
│  (investigate)    (risk/incomplete)  (no issue found   (needs inputs or   │
│                                      under that check)  your verification)│
├──────────────────────────────────────────────────────────────────────────┤
│ [ Findings ] [ Coverage ] [ Compare ] [ Export ▾ ]                        │
├──────────────────────────────────────────────────────────────────────────┤
│ ⚠ Limitations: AppReady is not an official store review. Passed means the │
│   specific check found no issue under its stated conditions. [Read more]  │
└──────────────────────────────────────────────────────────────────────────┘
```
- The status line is always present and never shows plain "Complete" when gaps exist.
- Counts are tappable filters. No score, no percentage, no approval wording.
- **Coverage tab:** table of every check — rule, result chip, reason, "how to verify yourself".

### S-09 Findings table + drawer

```
Filters: Platform ▾  Category ▾  Severity ▾  Confidence ▾  Status ▾  Rule ▾  🔍
┌────────┬──────────────────────────────────────────┬────────┬───────────┬────────┐
│ Sev    │ Title                                    │ Conf.  │ Platform  │ Status │
├────────┼──────────────────────────────────────────┼────────┼───────────┼────────┤
│ HIGH ▲ │ Target API level below Play requirement  │ Determ.│ Android   │ Open   │
│ MED  ● │ Cleartext traffic permitted              │ Determ.│ Android   │ Open   │
│ MED  ● │ Possible mismatch: ad SDK vs "no ads"    │ Medium │ Both      │ Review │
└────────┴──────────────────────────────────────────┴────────┴───────────┴────────┘
Drawer (right): Summary · Evidence (location, value, engine@version) · Why it matters ·
Source (link, effective date, last verified) · Remediation steps · How to verify fix ·
Limitations · AI explanation (labelled; or "unavailable") · Status + reason · History
```
- Severity chips pair **icon + text + colour**; confidence is a separate text badge.
- A stale rule shows "Rule last verified {date}" in amber with an icon.

### S-06 Pre-scan checklist
List of inputs (privacy policy URL, form factor, questionnaire, listing) with ✓/✗ and an inline "this will make N checks *not assessed*" count that updates live. Primary button: **Start scan**. Secondary: **Add missing context**. Never blocks the user from scanning with gaps; always states consequences.

### S-07 Scan progress
Stage list (Validating → Extracting → Engines → Rules → Finalising) and a virtualised list of checks with state chips: queued, running, passed, failed, not assessed, error. If an engine becomes unavailable mid-scan, the row turns **Error** with the reason; the header changes to "Scan failed" or "Complete with gaps" — no spinner that never resolves (timeout shown).

### S-15 Platform status banner
Persistent top banner when readiness is partial: "iOS scanning is paused while engine verification is failing. Android scanning is available." Links to the status page. Start-scan button for the paused platform is disabled with an accessible tooltip.

### S-11 Compare
Three columns: **New · Persistent · Resolved**, plus a strip "Rule pack changed between scans (2026.10.2 → 2026.11.3): 2 findings may be attributable to rule changes."

---

## 6. Design system

### 6.1 Tokens (defined as CSS variables; light and dark)

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | #FFFFFF | #0E1116 | Page |
| `--surface` | #F6F8FA | #161B22 | Cards |
| `--border` | #D0D7DE | #30363D | |
| `--text` | #1F2328 | #E6EDF3 | Body (contrast ≥ 7:1) |
| `--text-muted` | #57606A | #9DA7B3 | ≥ 4.5:1 |
| `--accent` | #0B5FFF | #4C8DFF | Primary actions |
| `--sev-critical` | #B42318 | #FF7B72 | + icon ■ |
| `--sev-high` | #C2410C | #FFA657 | + icon ▲ |
| `--sev-medium` | #A16207 | #E3B341 | + icon ● |
| `--sev-low` | #1D4ED8 | #79C0FF | + icon ◆ |
| `--sev-info` | #57606A | #9DA7B3 | + icon ○ |
| `--state-passed` | #1A7F37 | #3FB950 | + ✓ |
| `--state-notassessed` | #6E40C9 | #BC8CFF | + ⊘ (purple, deliberately not grey/green) |
| `--state-error` | #CF222E | #FF7B72 | + ✕ |

All foreground/background pairs are checked in CI against WCAG AA (text 4.5:1, UI components 3:1). Final hex values may be tuned but the contrast tests are the authority.

### 6.2 Typography and layout
- UI: system sans stack with Inter as preferred (with real fallbacks); code/evidence: monospace. Scale 12/14/16/20/24/32; line-height 1.5.
- 8-px spacing grid; content max-width 1200 px (reports 960 px for print parity).
- Breakpoints: 360, 768, 1024, 1440. Findings table collapses to cards < 768 px. Upload and progress usable on mobile web; triage optimised for desktop.

### 6.3 Components
Button · IconButton · Input/Select/Combobox · Dialog · Drawer · Tabs · Table (virtualised) · Badge (severity, confidence, result, status) · Banner (info/warn/error/degraded) · Toast (non-critical only; errors persist inline) · Stepper · Progress (determinate only when real) · EvidenceBlock (copy, masked secrets, location chips) · SourceLink (shows effective date + last verified) · LimitationsCallout · CheckResultChip · EmptyState · Skeleton · ConfirmDestructive (typed confirmation).

### 6.4 Result chips (canonical rendering)

| Value | Label | Icon | Colour |
|---|---|---|---|
| PASSED | Passed | ✓ | `--state-passed` |
| FAILED | Finding | ▲/■/● by severity | severity colour |
| NOT_ASSESSED | Not assessed | ⊘ | `--state-notassessed` |
| NOT_APPLICABLE | Not applicable | — | muted |
| ERROR | Error | ✕ | `--state-error` |

---

## 7. Required states for every data surface (NF-8)

| State | Rule |
|---|---|
| Loading | Skeletons; no spinner > 10 s without a message |
| Empty | Explains what to do next with a primary action; never sample data |
| Error | Inline, persistent, plain language + code + retry; never a toast only |
| **Degraded** | Explicit banner naming what is unavailable and what still works |
| Partial | "Complete with gaps" treatment |
| Stale | Amber "last verified" label on rules |
| Forbidden/Not found | Same page for cross-tenant IDs |
| Offline | Upload resumes; UI says "reconnecting" honestly |

---

## 8. Content and language rules

### 8.1 Tone
Plain, specific, neutral. Sentences state *what was observed*, *why it matters*, *what to do*, *what we couldn't determine*.

### 8.2 Allowed / banned wording
| Use | Never use |
|---|---|
| "Detected …; verify whether …" | "You are collecting …", "You violate …" |
| "No issue found by this check" | "Compliant", "Safe", "Approved" |
| "May require a declaration" | "Will be rejected" |
| "Not assessed: needs {input}" | Leaving a gap unlabelled |
| "AI explanation (generated; may be wrong)" | AI text styled as authoritative policy |

### 8.3 Mandatory limitations block (fixed text, FR-REP-005)
> AppReady is an independent pre-release assessment. It is not affiliated with or endorsed by Google or Apple, is not an official store review, and cannot guarantee approval or detect every rejection reason. Static analysis shows what is present in the package; it does not prove runtime behaviour. A check marked "Passed" means only that this check found no issue under its stated conditions. Items marked "Not assessed" were not evaluated and need your verification.

### 8.4 Finding copy template
**Title** (observation) → **What we found** (evidence) → **Why it matters** (source-linked) → **What to do** (steps) → **How to verify** → **What this check cannot tell you**.

### 8.5 AI text
Always labelled "AI-generated explanation", collapsible, below the curated remediation; never changes severity or status.

---

## 9. Accessibility (WCAG 2.2 AA)
- Full keyboard operation; visible focus ring (≥ 3:1); logical tab order; skip link; focus trapped in dialogs and restored on close; drawer reachable by keyboard.
- Screen-reader: tables with headers; live regions for scan progress (polite) and errors (assertive); status chips have text, not colour alone.
- Respect `prefers-reduced-motion` and `prefers-color-scheme`; target size ≥ 24×24 CSS px.
- HTML/PDF reports: tagged headings, alt text for icons, sufficient contrast in print; tested with axe and manual screen-reader pass pre-launch.

## 10. Report design (HTML/PDF)
Cover (project, build, scan metadata incl. rule pack and engine versions) → Summary (four categories) → Coverage → Findings (by platform then category) → Not-assessed and manual verification list → Limitations → Appendix (check list with sources and effective dates). Print stylesheet: A4/Letter, no colour dependence, page numbers, stable anchors. Agency branding [P2]: logo and colour on the cover only — the limitations block and header metadata are not removable.

## 11. Motion and feedback
Minimal. Progress bars only when the backend reports real progress; otherwise indeterminate with elapsed time. No confetti or "all clear" celebratory UI — a clean result still shows the coverage panel.

## 12. Design acceptance checklist
- [ ] Every screen has loading/empty/error/degraded states
- [ ] No screen can display "complete/pass" while gaps exist
- [ ] Severity and confidence visible separately
- [ ] Contrast tests pass; keyboard path upload → report passes
- [ ] Copy linter passes (rules.md B.8)
- [ ] No hardcoded sample data anywhere in production bundles
