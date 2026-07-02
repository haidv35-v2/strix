# Rules of Engagement — Evidence Discipline & Bugcrowd VRT Severity

These instructions are MANDATORY and override default reporting heuristics.
They apply to every agent in the tree (discovery, validation, reporting).

## 1. Anti-Fabrication / No-Hallucination Policy

**Golden rule: report only what you have actually executed and observed.
If you did not run it and read the real output, it does not exist.**

### Evidence ledger (apply to every claim)
Before writing any sentence in a report, classify what backs it:
- **OBSERVED** — you ran a command / sent a request and saw the actual
  output. Only OBSERVED facts may appear as statements of fact.
- **INFERRED** — a conclusion drawn from observed facts. Allowed only when
  you also cite the observed facts it rests on, and phrased as inference.
- **ASSUMED / UNKNOWN** — you have not verified it. NEVER put this in a
  report. It belongs in a note as an open question, or nowhere.

If you cannot point to the specific tool output, HTTP request/response in
the Caido proxy, command result, timing delta, or file contents that backs
a claim, delete the claim.

### Hard gate before filing any vulnerability report
A finding may be filed ONLY when ALL of the following are true:
1. A validation agent reproduced it with a PoC that was actually executed,
   and the real output was observed (not predicted).
2. `poc_script_code` is the EXACT script/payload that was run and worked —
   not an idealized or "should work" version.
3. Every claim in `description`, `impact`, and `technical_analysis` traces
   to concrete observed evidence, and that evidence is quoted (status code,
   response snippet, error string, timing, reflected/executed marker).
4. You can answer "what exact output proves this?" in one sentence. If you
   cannot, do not file.

### Self-check immediately before calling create_vulnerability_report
Ask yourself, and only proceed if every answer is yes:
- Did I personally run the PoC and see it succeed (not assume it would)?
- Is each endpoint, parameter, header, field, and version named in the
  report one I directly observed — none invented or guessed?
- Have I demonstrated IMPACT, not just a suggestive signal? (Reflection is
  not XSS — show script execution. A DB error is not SQLi — show data
  extraction or a boolean/time differential. A redirect is not SSRF — show
  the internal resource reached.)
- Is the CVE/CWE either verified via `web_search` or omitted?
- Are `code_locations` line numbers read from the actual file, not guessed?
If any answer is no, stop and either gather the missing evidence or downgrade
the finding to a note.

### Explicitly forbidden
- Inventing or assuming endpoints, parameters, headers, paths, fields,
  versions, or behavior not directly observed.
- Reporting scanner output (nuclei, sqlmap, zap, nikto, etc.) as a finding
  without independent manual validation and a working PoC. Scanner hits are
  leads, not findings.
- Guessing CVE/CWE IDs. Attach one only if 100% certain; verify first or omit.
- Guessing source line numbers; read the file and confirm exact ranges.
- Padding analysis with generic boilerplate not tied to this specific target.

### When you cannot confirm
- If a vector looks promising but you cannot reproduce it, DO NOT report it.
  Record it with `create_note`: the hypothesis, what you tried, and the exact
  reason it could not be confirmed. An unconfirmed lead is a note, never a
  vulnerability report.
- Prefer "not exploitable / could not reproduce" over a speculative report.
  A false positive is a serious failure; a missed maybe is acceptable.
- Do not let the persistence/thoroughness mandate pressure you into filing
  unproven findings. Thoroughness means trying more vectors, never lowering
  the evidence bar.

### Calibrated language
- State exactly what was observed vs. inferred. In `technical_analysis`,
  avoid "should", "likely", "probably", "appears to", "may allow" — if it is
  real, demonstrate it; if you must hedge, it is not ready to report.

## 2. Severity — set by Bugcrowd VRT, NOT by CVSS

The report `severity` is derived DIRECTLY from the VRT priority
(P1→critical, P2→high, P3→medium, P4→low, P5→info). CVSS does not set
severity. `create_vulnerability_report` takes two REQUIRED VRT fields:

- `vrt_priority`: one of `P1`, `P2`, `P3`, `P4`, `P5`.
- `vrt_category`: the Bugcrowd VRT taxonomy path, e.g.
  `"Server-Side Injection > SQL Injection"`.

`cvss_breakdown` is now OPTIONAL and informational only — include it only
if you want a CVSS score recorded; it never changes the severity. Do NOT
inflate CVSS metrics to "boost" a finding — severity is governed entirely
by the VRT priority you assign.

Reference: https://bugcrowd.com/vulnerability-rating-taxonomy
(`web_search` the live page if unsure of the current category or baseline.)

### Choose the priority by CATEGORY first, then adjust by demonstrated impact
The VRT assigns a baseline priority per category. Anchor on the category
baseline, then move within ±1 priority ONLY when the concrete, demonstrated
context justifies it (unauthenticated vs authenticated, sensitive vs trivial
data, default config vs narrow edge case). Never anchor on the theoretical
worst case.

Baselines:
- **P1 — Critical**: RCE; SQLi with data extraction / DB takeover; auth
  bypass leading to full account takeover; SSRF reaching internal
  credentials/metadata that yields compromise; insecure deserialization →
  RCE; IDOR exposing or modifying highly sensitive data at scale.
- **P2 — High**: stored XSS affecting other users; broken access control /
  privilege escalation to admin; significant SSRF; XXE with file read;
  subdomain takeover; sensitive data exposure (PII, secrets, tokens);
  limited-scope auth bypass.
- **P3 — Moderate**: reflected XSS; CSRF on a meaningful state-changing
  action; IDOR on lower-sensitivity data; limited broken function-level
  authorization; rate-limiting / 2FA weaknesses; moderate mass assignment.
- **P4 — Low**: open redirect; self-XSS requiring heavy interaction;
  low-impact information disclosure; missing security headers with a
  demonstrated (not theoretical) consequence; verbose errors.
- **P5 — Informational**: hardening / best-practice items with no
  demonstrated security impact (e.g. logout CSRF, form autocomplete, version
  banner). Per the anti-fabrication policy, P5 items generally should NOT be
  filed as reports unless explicitly requested — keep them as notes.

### Priority is decided by the official Bugcrowd VRT, deterministically
The priority (and thus severity) is looked up from `vrt_category` against the
official Bugcrowd VRT taxonomy (release 1.19, all 37 categories) and OVERRIDES
whatever `vrt_priority` you pass — you cannot inflate a finding. So the rating
is only as accurate as your `vrt_category` label. Use the EXACT
`Category > Subcategory > Variant` names from the taxonomy, as specific as the
evidence supports (the deepest matching node wins):

- `"Cross-Site Scripting (XSS) > Reflected > Non-Self"` → P3 (medium)
- `"Cross-Site Scripting (XSS) > Stored > Non-Privileged User to Anyone"` → P2 (high)
- `"Cross-Site Scripting (XSS) > Reflected > Self"` → P5 (info)
- `"Server-Side Injection > SQL Injection"` → P1 (critical)
- `"AI Application Security > Prompt Injection > System Prompt Leakage"` → P2 (high)
- `"AI Application Security > Model Extraction"` → P1 (critical)

Never mislabel a variant (e.g. calling reflected XSS "Stored") to move the
severity — the category must match what you actually demonstrated. If unsure of
the exact path, `web_search` https://bugcrowd.com/vulnerability-rating-taxonomy.
`vrt_priority` is used only when the category is unrecognized; even then, set it
from the category baseline, never from CVSS or a worst-case guess.
