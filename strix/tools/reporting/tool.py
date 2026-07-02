"""``create_vulnerability_report`` — file a vuln finding with dedup + CVSS."""

from __future__ import annotations

import json
import logging
import re
from pathlib import PurePosixPath
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.tools.reporting.vrt_data import VRT_PRIORITIES


logger = logging.getLogger(__name__)


_CVSS_VALID = {
    "attack_vector": ["N", "A", "L", "P"],
    "attack_complexity": ["L", "H"],
    "privileges_required": ["N", "L", "H"],
    "user_interaction": ["N", "R"],
    "scope": ["U", "C"],
    "confidentiality": ["N", "L", "H"],
    "integrity": ["N", "L", "H"],
    "availability": ["N", "L", "H"],
}


# Bugcrowd Vulnerability Rating Taxonomy (VRT) priority labels.
# https://bugcrowd.com/vulnerability-rating-taxonomy
_VRT_PRIORITY_LABELS = {
    "P1": "Critical",
    "P2": "High",
    "P3": "Moderate",
    "P4": "Low",
    "P5": "Informational",
}

# Severity is DRIVEN BY the VRT priority (Bugcrowd taxonomy), not by CVSS.
# CVSS is optional, informational-only metadata.
_VRT_PRIORITY_TO_SEVERITY = {
    "P1": "critical",
    "P2": "high",
    "P3": "medium",
    "P4": "low",
    "P5": "info",
}

# Deterministic baseline: most-specific CWE -> Bugcrowd VRT priority. Used when
# the agent does not pass an explicit ``vrt_priority``. Baselines only — an
# agent MAY override with an explicit priority when the demonstrated impact
# clearly warrants moving one band (e.g. an internal-reaching SSRF -> P1).
_CWE_TO_VRT = {
    # Injection / RCE
    "CWE-89": "P1",  # SQL Injection
    "CWE-78": "P1",  # OS Command Injection
    "CWE-77": "P1",  # Command Injection
    "CWE-94": "P1",  # Code Injection
    "CWE-502": "P1",  # Insecure Deserialization
    "CWE-79": "P3",  # XSS (baseline reflected; stored may justify P2)
    # Access control / auth
    "CWE-287": "P2",  # Improper Authentication
    "CWE-306": "P2",  # Missing Auth for Critical Function
    "CWE-862": "P2",  # Missing Authorization
    "CWE-863": "P2",  # Incorrect Authorization
    "CWE-639": "P2",  # Authz Bypass / IDOR
    # Web
    "CWE-352": "P3",  # CSRF
    "CWE-918": "P2",  # SSRF (internal-reaching may justify P1)
    "CWE-601": "P4",  # Open Redirect
    "CWE-434": "P2",  # Unrestricted File Upload (RCE-capable may justify P1)
    # Data / files
    "CWE-22": "P2",  # Path Traversal
    "CWE-611": "P2",  # XXE
    # Memory safety
    "CWE-787": "P1",  # OOB Write
    "CWE-416": "P1",  # Use After Free
    "CWE-120": "P1",  # Classic Buffer Overflow
    "CWE-125": "P3",  # OOB Read
    # Crypto / secrets / config
    "CWE-798": "P2",  # Hard-coded Credentials
    "CWE-327": "P3",  # Broken / Risky Crypto
    "CWE-311": "P3",  # Missing Encryption
    "CWE-916": "P3",  # Weak Password Hashing
}

# Default priority when neither the VRT taxonomy, an explicit priority, nor a
# mapped CWE resolves the finding. Conservative (Moderate) not guessed-high.
_DEFAULT_VRT_PRIORITY = "P3"


def _seg(text: str) -> str:
    """Normalize one VRT path segment for matching (mirrors scripts/gen_vrt.py)."""
    text = text.lower()
    for ch in "()[]/,.:-'\"":
        text = text.replace(ch, " ")
    return " ".join(text.split())


def _norm_category_path(vrt_category: str) -> str:
    """Normalize a ``A > B > C`` category string to a matchable key."""
    parts = re.split(r"[>»]", vrt_category)
    return " > ".join(_seg(p) for p in parts if _seg(p))


def _normalize_vrt_priority(value: str | None) -> str | None:
    """Extract a canonical ``P1``-``P5`` token from free-form input."""
    if not value:
        return None
    match = re.search(r"P\s*([1-5])", value.upper())
    return f"P{match.group(1)}" if match else None


def _priority_from_category(vrt_category: str | None) -> str | None:
    """Authoritative VRT priority from the official Bugcrowd taxonomy.

    Matches the agent's ``vrt_category`` against :data:`VRT_PRIORITIES`
    (generated from the Bugcrowd VRT JSON):

    1. exact normalized name-path (``"...(xss) > reflected > non self"``),
    2. else the deepest taxonomy path whose tail equals the given segments
       (so a less-specific ``"...(xss) > reflected"`` still resolves),
    3. else any node whose final segment matches the last given segment.

    Ties resolve to the MOST SEVERE (lowest) priority. Returns ``P1``-``P5``
    or ``None`` if the category is not recognized.
    """
    if not vrt_category:
        return None
    key = _norm_category_path(vrt_category)
    if not key:
        return None

    exact = VRT_PRIORITIES.get(key)
    if exact is not None:
        return f"P{exact[0]}"

    segs = key.split(" > ")
    best: tuple[int, int] | None = None  # (priority, path_depth)
    for path, (priority, _canonical) in VRT_PRIORITIES.items():
        parts = path.split(" > ")
        if len(parts) >= len(segs) and parts[-len(segs) :] == segs:
            cand = (priority, len(parts))
            if best is None or cand[0] < best[0] or (cand[0] == best[0] and cand[1] < best[1]):
                best = cand
    if best is not None:
        return f"P{best[0]}"

    last = segs[-1]
    tail_matches = [
        priority
        for path, (priority, _c) in VRT_PRIORITIES.items()
        if path.split(" > ")[-1] == last
    ]
    if tail_matches:
        return f"P{min(tail_matches)}"
    return None


def _classify_vrt_priority(
    vrt_category: str | None,
    explicit: str | None,
    cwe: str | None,
) -> tuple[str, str]:
    """Resolve the VRT priority and report its source.

    Resolution order (deterministic taxonomy wins so the agent cannot inflate
    a well-known category):

    1. ``category`` — matched against the official Bugcrowd VRT taxonomy.
    2. ``explicit`` — the agent's ``vrt_priority`` (only if category unknown).
    3. ``cwe`` — CWE baseline map (only if the above are unavailable).
    4. ``default`` — conservative fallback (P3).
    """
    from_category = _priority_from_category(vrt_category)
    if from_category is not None:
        return from_category, "category"
    normalized = _normalize_vrt_priority(explicit)
    if normalized is not None:
        return normalized, "explicit"
    if cwe:
        mapped = _CWE_TO_VRT.get(cwe.strip().upper())
        if mapped is not None:
            return mapped, "cwe"
    return _DEFAULT_VRT_PRIORITY, "default"


_CODE_LOCATION_FIELDS = (
    "file",
    "start_line",
    "end_line",
    "snippet",
    "label",
    "fix_before",
    "fix_after",
)


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "file path cannot be empty"
    p = PurePosixPath(path)
    if p.is_absolute():
        return f"file path must be relative, got absolute: '{path}'"
    if ".." in p.parts:
        return f"file path must not contain '..': '{path}'"
    return None


def _normalize_code_locations(
    raw: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if not raw:
        return None
    cleaned: list[dict[str, Any]] = []
    for loc in raw:
        normalized: dict[str, Any] = {}
        for field in _CODE_LOCATION_FIELDS:
            if field not in loc or loc[field] is None:
                continue
            value = loc[field]
            if field in ("start_line", "end_line"):
                try:
                    normalized[field] = int(value)
                except (TypeError, ValueError):
                    continue
            else:
                text = (
                    str(value).strip("\n")
                    if field in ("snippet", "fix_before", "fix_after")
                    else str(value).strip()
                )
                if text:
                    normalized[field] = text
        if normalized.get("file") and normalized.get("start_line") is not None:
            cleaned.append(normalized)
    return cleaned or None


def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for i, loc in enumerate(locations):
        path_err = _validate_file_path(loc.get("file", ""))
        if path_err:
            errors.append(f"code_locations[{i}]: {path_err}")
        start = loc.get("start_line")
        if not isinstance(start, int) or start < 1:
            errors.append(f"code_locations[{i}]: start_line must be a positive integer")
        end = loc.get("end_line")
        if end is None:
            errors.append(f"code_locations[{i}]: end_line is required")
        elif not isinstance(end, int) or end < 1:
            errors.append(f"code_locations[{i}]: end_line must be a positive integer")
        elif isinstance(start, int) and end < start:
            errors.append(f"code_locations[{i}]: end_line ({end}) must be >= start_line ({start})")
    return errors


def _extract_cve(cve: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,}", cve)
    return match.group(0) if match else cve.strip()


def _validate_cve(cve: str) -> str | None:
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
        return f"invalid CVE format: '{cve}' (expected 'CVE-YYYY-NNNNN')"
    return None


def _extract_cwe(cwe: str) -> str:
    match = re.search(r"CWE-\d+", cwe)
    return match.group(0) if match else cwe.strip()


def _validate_cwe(cwe: str) -> str | None:
    if not re.match(r"^CWE-\d+$", cwe):
        return f"invalid CWE format: '{cwe}' (expected 'CWE-NNN')"
    return None


def _calculate_cvss(breakdown: dict[str, str]) -> tuple[float, str, str]:
    try:
        from cvss import CVSS3

        vector = (
            f"CVSS:3.1/AV:{breakdown['attack_vector']}/AC:{breakdown['attack_complexity']}/"
            f"PR:{breakdown['privileges_required']}/UI:{breakdown['user_interaction']}/"
            f"S:{breakdown['scope']}/C:{breakdown['confidentiality']}/"
            f"I:{breakdown['integrity']}/A:{breakdown['availability']}"
        )
        c = CVSS3(vector)
        score = c.scores()[0]
        severity = c.severities()[0].lower()
    except Exception:
        logger.exception("Failed to calculate CVSS")
        return 7.5, "high", ""
    else:
        return score, severity, vector


_REQUIRED_FIELDS = {
    "title": "Title cannot be empty",
    "description": "Description cannot be empty",
    "impact": "Impact cannot be empty",
    "target": "Target cannot be empty",
    "technical_analysis": "Technical analysis cannot be empty",
    "poc_description": "PoC description cannot be empty",
    "poc_script_code": "PoC script/code is REQUIRED - provide the actual exploit/payload",
    "remediation_steps": "Remediation steps cannot be empty",
}


async def _do_create(  # noqa: PLR0912
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None,
    method: str | None,
    cve: str | None,
    cwe: str | None,
    code_locations: list[dict[str, Any]] | None,
    vrt_category: str | None = None,
    vrt_priority: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    fields = {
        "title": title,
        "description": description,
        "impact": impact,
        "target": target,
        "technical_analysis": technical_analysis,
        "poc_description": poc_description,
        "poc_script_code": poc_script_code,
        "remediation_steps": remediation_steps,
    }
    for name, msg in _REQUIRED_FIELDS.items():
        if not str(fields.get(name) or "").strip():
            errors.append(msg)

    # CVSS is OPTIONAL, informational-only metadata. Severity is driven by the
    # Bugcrowd VRT priority, not by CVSS. Validate the breakdown only when the
    # agent chooses to supply it.
    cvss_provided = isinstance(cvss_breakdown, dict) and bool(cvss_breakdown)
    if cvss_provided:
        for name, valid in _CVSS_VALID.items():
            value = cvss_breakdown.get(name)
            if value not in valid:
                errors.append(f"Invalid {name}: {value}. Must be one of: {valid}")

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    if cve:
        cve = _extract_cve(cve)
        cve_err = _validate_cve(cve)
        if cve_err:
            errors.append(cve_err)
    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)

    normalized_vrt = _normalize_vrt_priority(vrt_priority)
    if vrt_priority and normalized_vrt is None:
        errors.append(
            f"invalid vrt_priority: '{vrt_priority}' (expected one of P1, P2, P3, P4, P5)"
        )

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    # Severity is derived from the Bugcrowd VRT priority (category-driven),
    # NOT from CVSS. The deterministic category rules are authoritative and
    # override the agent's free-form priority for recognized categories.
    normalized_vrt, vrt_source = _classify_vrt_priority(vrt_category, vrt_priority, cwe)
    severity = _VRT_PRIORITY_TO_SEVERITY[normalized_vrt]

    # CVSS score is optional, informational-only. Compute it only when a valid
    # breakdown was supplied; it never drives severity.
    cvss_score: float | None = None
    if cvss_provided:
        cvss_score, _cvss_severity, _vector = _calculate_cvss(cvss_breakdown)

    vrt_category_clean = (
        vrt_category.strip() if isinstance(vrt_category, str) and vrt_category.strip() else None
    )

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; vulnerability report not persisted")
            return {
                "success": True,
                "message": f"Vulnerability report '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        from strix.report.dedupe import check_duplicate

        existing = report_state.get_existing_vulnerabilities()
        candidate = {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "endpoint": endpoint,
            "method": method,
        }
        dedupe = await check_duplicate(candidate, existing)
        if dedupe.get("is_duplicate"):
            duplicate_id = dedupe.get("duplicate_id", "")
            duplicate_title = next(
                (r.get("title", "Unknown") for r in existing if r.get("id") == duplicate_id),
                "",
            )
            return {
                "success": False,
                "error": (
                    f"Potential duplicate of '{duplicate_title}' "
                    f"(id={duplicate_id[:8]}...) — do not re-report the same vulnerability"
                ),
                "duplicate_of": duplicate_id,
                "duplicate_title": duplicate_title,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        report_id = report_state.add_vulnerability_report(
            title=title,
            description=description,
            severity=severity,
            impact=impact,
            target=target,
            technical_analysis=technical_analysis,
            poc_description=poc_description,
            poc_script_code=poc_script_code,
            remediation_steps=remediation_steps,
            cvss=cvss_score,
            cvss_breakdown=cvss_breakdown,
            endpoint=endpoint,
            method=method,
            cve=cve,
            cwe=cwe,
            code_locations=parsed_locations,
            vrt_category=vrt_category_clean,
            vrt_priority=normalized_vrt,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except (ImportError, AttributeError) as e:
        logger.exception("create_vulnerability_report persistence failed")
        return {"success": False, "error": f"Failed to create vulnerability report: {e!s}"}
    else:
        logger.info(
            "Vulnerability report created: id=%s severity=%s vrt=%s(%s) cvss=%s title=%s",
            report_id,
            severity,
            normalized_vrt,
            vrt_source,
            f"{cvss_score:.1f}" if cvss_score is not None else "n/a",
            title,
        )
        return {
            "success": True,
            "message": f"Vulnerability report '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cvss_score": cvss_score,
            "vrt_priority": normalized_vrt,
            "vrt_priority_label": _VRT_PRIORITY_LABELS.get(normalized_vrt, ""),
            "vrt_category": vrt_category_clean,
            "vrt_priority_source": vrt_source,
        }


@function_tool(timeout=180, strict_mode=False)
async def create_vulnerability_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    vrt_priority: str,
    vrt_category: str,
    cvss_breakdown: dict[str, str] | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
) -> str:
    """File a vulnerability report — one report per fully-verified finding.

    **When to file**: you have a concrete vulnerability with a working
    proof-of-concept and you're 100% sure it's a real issue.

    **When NOT to file**:

    - General security observations without a specific vulnerability.
    - Suspicions you haven't confirmed with a PoC.
    - Tracking multiple vulnerabilities at once — one report per vuln.
    - Re-reporting something you (or another agent) already filed.

    Automatic LLM-based **deduplication** rejects reports that describe
    the same root cause on the same asset as an existing report. If you
    get a ``duplicate_of`` response, do NOT retry — move on to other
    areas.

    **Customer-facing report rules** (the report is PDF-rendered for
    delivery):

    - No internal/system details: never mention paths like
      ``/workspace``, internal tools, agents, sandboxes, models, system
      prompts, internal errors / stack traces, or tester environment.
    - Tone: formal, objective, third-person, vendor-neutral, concise.
    - Standard finding structure: Overview → Severity & CVSS →
      Affected assets → Technical details → PoC (steps + code) →
      Impact → Remediation → Evidence (in technical_analysis).
    - Numbered steps allowed only in PoC and Remediation sections.
    - Avoid hedging language; be precise and non-vague.

    **White-box requirement**: when source is available, you MUST
    populate ``code_locations``. See the ``code_locations`` arg below
    for the full rules around ``fix_before`` / ``fix_after``,
    multi-part fixes, and informational-vs-actionable entries.

    **CVSS breakdown** is OPTIONAL, informational-only metadata — it does
    NOT determine severity (VRT does). Provide it only if you want a CVSS
    score recorded alongside the finding; omit it otherwise. When
    provided, it must be an object with all 8 metrics (each a single
    uppercase letter):

    - ``attack_vector``: ``N`` (Network), ``A`` (Adjacent), ``L``
      (Local), ``P`` (Physical)
    - ``attack_complexity``: ``L`` / ``H``
    - ``privileges_required``: ``N`` / ``L`` / ``H``
    - ``user_interaction``: ``N`` / ``R``
    - ``scope``: ``U`` (Unchanged) / ``C`` (Changed)
    - ``confidentiality`` / ``integrity`` / ``availability``: ``N`` /
      ``L`` / ``H``

    Example::

        {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "H",
            "availability": "H"
        }

    **CVE / CWE rules**: pass the bare ID only (``CVE-2024-1234``,
    ``CWE-89``) — no name, no parenthetical. Be 100% certain; if
    unsure, use ``web_search`` to verify the ID before passing, or omit
    the field entirely. Always prefer the most specific child CWE over
    a broad parent (CWE-89 not CWE-74; CWE-78 not CWE-77). Do NOT use
    broad/parent CWEs like CWE-74, CWE-20, CWE-200, CWE-284, or
    CWE-693.

    Common CWE references (use the ID only — names are listed here
    just for your lookup):

    - **Injection**: CWE-79 XSS, CWE-89 SQLi, CWE-78 OS Command
      Injection, CWE-94 Code Injection, CWE-77 Command Injection.
    - **Auth / Access**: CWE-287 Improper Authentication, CWE-862
      Missing Authorization, CWE-863 Incorrect Authorization, CWE-306
      Missing Auth for Critical Function, CWE-639 Authz Bypass via
      User-Controlled Key.
    - **Web**: CWE-352 CSRF, CWE-918 SSRF, CWE-601 Open Redirect,
      CWE-434 Unrestricted File Upload.
    - **Memory**: CWE-787 OOB Write, CWE-125 OOB Read, CWE-416 UAF,
      CWE-120 Classic Buffer Overflow.
    - **Data**: CWE-502 Deserialization of Untrusted Data, CWE-22
      Path Traversal, CWE-611 XXE.
    - **Crypto / Config**: CWE-798 Hard-coded Credentials, CWE-327
      Broken / Risky Crypto, CWE-311 Missing Encryption, CWE-916 Weak
      Password Hashing.

    **Severity comes from the Bugcrowd VRT — this is the primary rating**
    (https://bugcrowd.com/vulnerability-rating-taxonomy). The report's
    ``severity`` is derived DIRECTLY from ``vrt_priority`` (P1→critical,
    P2→high, P3→medium, P4→low, P5→info) — CVSS does NOT set severity.

    - ``vrt_category`` (REQUIRED): the full VRT taxonomy path — THIS
      determines the priority, looked up against the official Bugcrowd VRT
      (release baked into ``vrt_data.py``, currently 1.19). Use the exact
      ``Category > Subcategory > Variant`` names from the taxonomy and be
      as specific as the evidence supports, because the deepest matching
      node sets the rating. Distinguish variants that change it, e.g.
      ``"Cross-Site Scripting (XSS) > Reflected > Non-Self"`` (P3) vs
      ``"... > Stored > Non-Privileged User to Anyone"`` (P2) vs
      ``"... > Reflected > Self"`` (P5). The taxonomy covers all 37 VRT
      categories including modern ones such as ``"AI Application Security
      > Prompt Injection > System Prompt Leakage"`` (P2) and
      ``"AI Application Security > Model Extraction"`` (P1).
    - ``vrt_priority`` (REQUIRED): one of ``P1``-``P5``. This is your
      proposed rating, but for any RECOGNIZED category the official VRT
      lookup OVERRIDES it — you cannot inflate a reflected XSS to High.
      It is used only when the category is unrecognized.

    Priorities map to severity as P1 Critical / P2 High / P3 Moderate /
    P4 Low / P5 Informational. A less-specific category resolves to its
    most-severe listed variant, so prefer the precise leaf. Resolution
    order: recognized ``vrt_category`` (authoritative) → your
    ``vrt_priority`` → ``cwe`` baseline → default P3.

    Args:
        title: Specific finding title (e.g.
            ``"SQL Injection in /api/users login parameter"``). Don't
            include the CVE number in the title.
        description: How the vuln was discovered + what it is.
        impact: What an attacker achieves; business risk; data at risk.
        target: Affected URL / domain / repository.
        technical_analysis: The mechanism and root cause.
        poc_description: Step-by-step reproduction.
        poc_script_code: Working PoC (Python preferred).
        remediation_steps: Specific, actionable fix.
        vrt_priority: Bugcrowd VRT priority — one of ``P1``-``P5``. This
            sets the report severity. If left empty it is resolved from
            ``cwe`` (VRT baseline), else defaults to ``P3``.
        vrt_category: Bugcrowd VRT taxonomy path for the finding, e.g.
            ``"Server-Side Injection > SQL Injection"``.
        cvss_breakdown: OPTIONAL 8-metric object per the format above.
            Informational only — does not affect severity. Omit if not
            needed.
        endpoint: API path / Git path (e.g. ``/api/login``).
        method: HTTP method when relevant.
        cve: ``CVE-YYYY-NNNNN`` if certain, else omit.
        cwe: ``CWE-NNN`` (most specific child) if certain, else omit.
        code_locations: White-box findings — list of location objects.

            **How ``fix_before`` / ``fix_after`` work**: they're used as
            literal GitHub/GitLab PR suggestion blocks. When a reviewer
            accepts the suggestion, the platform replaces the **exact
            lines from ``start_line`` to ``end_line``** with
            ``fix_after``. Therefore:

            1. ``fix_before`` must be a **VERBATIM** copy of the source
               at those lines — same whitespace, indentation, line
               breaks. If it doesn't match character-for-character, the
               suggestion will corrupt the code when accepted.
            2. ``fix_after`` is the COMPLETE replacement for that
               entire block (may be more or fewer lines).
            3. ``start_line`` / ``end_line`` must precisely cover the
               lines in ``fix_before`` — no more, no less.

            **Multi-part fixes**: many fixes touch multiple
            non-contiguous parts of a file (e.g. add an import at the
            top AND change code lower down). Since each
            ``fix_before`` / ``fix_after`` pair covers ONE contiguous
            block, create **separate location entries** for each
            non-contiguous part. Use ``label`` to describe each part's
            role (``"Add escape helper import"``, ``"Sanitize input
            before SQL"``). Order primary fix first, supporting
            changes (imports, config) after.

            **Informational vs actionable**:
            - With ``fix_before`` / ``fix_after``: actionable fix
              (renders as a PR suggestion block).
            - Without them: informational context (e.g. showing the
              source of tainted data, or a sink that doesn't need
              direct editing).

            **Per-location fields**:
            - ``file`` (REQUIRED): path **relative** to repo root. No
              leading slash, no ``..``, no ``/workspace/`` prefix.
              Right: ``"src/db/queries.ts"``. Wrong:
              ``"/workspace/repo/src/db/queries.ts"``, ``"./src/x.py"``,
              ``"../../etc/passwd"``.
            - ``start_line`` (REQUIRED): 1-based; positive integer.
              Verify against the actual file — do NOT guess.
            - ``end_line`` (REQUIRED): 1-based; ``>= start_line``.
              Only equal to ``start_line`` when the block truly is one
              line.
            - ``snippet`` (optional): verbatim source at this range.
            - ``label`` (optional): short role description; especially
              important for multi-part fixes.
            - ``fix_before`` (optional): verbatim copy of the
              vulnerable code, lines ``start_line``-``end_line``.
            - ``fix_after`` (optional): complete replacement for that
              block; syntactically valid.

            **Common mistakes to avoid**:
            - Guessing line numbers instead of reading the file.
            - Paraphrasing / reformatting code in ``fix_before``.
            - Setting ``start_line == end_line`` when the vulnerable
              code spans multiple lines.
            - Bundling an import addition and a far-away code change
              into one location — split them.
            - Padding ``fix_before`` with surrounding context lines
              that aren't part of the fix.
            - Duplicating the same change across multiple locations.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    raw_agent_id = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) else None
    agent_name = None
    coordinator = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        names = getattr(coordinator, "names", {})
        if isinstance(names, dict):
            raw_agent_name = names.get(agent_id)
            agent_name = raw_agent_name if isinstance(raw_agent_name, str) else None

    result = await _do_create(
        title=title,
        description=description,
        impact=impact,
        target=target,
        technical_analysis=technical_analysis,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
        remediation_steps=remediation_steps,
        cvss_breakdown=cvss_breakdown,
        endpoint=endpoint,
        method=method,
        cve=cve,
        cwe=cwe,
        code_locations=code_locations,
        vrt_category=vrt_category,
        vrt_priority=vrt_priority,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)
