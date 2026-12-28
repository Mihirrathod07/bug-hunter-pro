from pathlib import Path
from datetime import datetime
from typing import List
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from app.config import settings
from app.services.bounty_ops import redact_secrets
import json as _json


SEVERITY_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#6b7280"),
}


def _p(text, style):
    if text is None: text = ""
    text = str(text).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\n","<br/>")
    return Paragraph(text, style)


def generate_scan_report_pdf(scan, project, target, findings) -> str:
    out_dir = Path(settings.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = f"bughunter_scan_{scan.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    path = out_dir / filename

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.5*cm, rightMargin=1.5*cm, topMargin=1.5*cm, bottomMargin=1.5*cm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=9, leading=11, textColor=colors.HexColor("#374151")))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=8.5, leading=10))
    styles.add(ParagraphStyle(name="CellSmall", parent=styles["Normal"], fontSize=8, leading=9))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=11, leading=14, spaceBefore=6, spaceAfter=4))
    title_style = ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=20, leading=24, textColor=colors.HexColor("#111827"), spaceAfter=12)

    story = []
    story.append(Paragraph("BugHunter Pro - VAPT Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", styles["Small"]))
    story.append(Spacer(1, 0.3*cm))

    sev_counts = {"critical":0,"high":0,"medium":0,"low":0,"info":0}
    for f in findings:
        s = (getattr(f, "severity", "info") or "info").lower()
        sev_counts[s] = sev_counts.get(s,0)+1

    meta = [
        ["Project", getattr(project, "name", "-")],
        ["Client", getattr(project, "client_name", "-") or "-"],
        ["Target", getattr(target, "base_url", "-")],
        ["Scan ID", str(scan.id)],
        ["Scan Type", (scan.scan_type or "-").upper()],
        ["Profile", getattr(scan, "profile", "-")],
        ["Status", scan.status],
        ["Started", scan.started_at.strftime('%Y-%m-%d %H:%M:%S UTC') if scan.started_at else "-"],
        ["Finished", scan.finished_at.strftime('%Y-%m-%d %H:%M:%S UTC') if scan.finished_at else "-"],
        ["Pages Scanned", str(getattr(scan, "pages_scanned", 0) or 0)],
        ["Endpoints Found", str(getattr(scan, "endpoints_found", 0) or 0)],
        ["Total Findings", str(len(findings))],
        ["Severity Breakdown", f"Critical: {sev_counts.get('critical',0)} | High: {sev_counts.get('high',0)} | Medium: {sev_counts.get('medium',0)} | Low: {sev_counts.get('low',0)} | Info: {sev_counts.get('info',0)}"],
    ]
    t = Table([[Paragraph("<b>Field</b>", styles["Cell"]), Paragraph("<b>Value</b>", styles["Cell"])]] +
              [[Paragraph(k, styles["Cell"]), Paragraph(str(v), styles["Cell"])] for k,v in meta], colWidths=[4*cm, 12.5*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#111827")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f9fafb")]),
        ("GRID",(0,0),(-1,-1),0.5,colors.HexColor("#d1d5db")),
        ("VALIGN",(0,0),(-1,-1),"TOP"),
        ("PADDING",(0,0),(-1,-1),5),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.4*cm))

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary_text = _safe(scan.summary or "No summary available.")
    story.append(_p(summary_text, styles["Normal"]))
    if scan.error:
        story.append(Spacer(1, 0.2*cm))
        err_text = _safe(scan.error).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        story.append(Paragraph(f"<b>Scan Error:</b> {err_text}", styles["Normal"]))
    story.append(Spacer(1, 0.2*cm))
    val_counts = {"open": 0, "confirmed": 0, "false_positive": 0, "fixed": 0}
    for f in findings:
        st = (getattr(f, "status", "open") or "open").lower()
        val_counts[st] = val_counts.get(st, 0) + 1
    story.append(Paragraph(
        "<i>Note: Automated scanning is assistive. Manual verification is required. No tool can guarantee 100% bug detection.</i>",
        styles["Small"],
    ))
    story.append(Paragraph(
        f"<b>Manual validation status:</b> Open/pending: {val_counts['open']} | Confirmed: {val_counts['confirmed']} | "
        f"False positive: {val_counts['false_positive']} | Fixed: {val_counts['fixed']}",
        styles["Small"],
    ))
    story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("Findings Overview", styles["Heading2"]))
    if not findings:
        story.append(Paragraph("No findings were recorded by the automated checks. Manual testing is still recommended.", styles["Normal"]))
    else:
        overview_rows = [[Paragraph("<b>#</b>", styles["Cell"]), Paragraph("<b>Severity</b>", styles["Cell"]), Paragraph("<b>Title</b>", styles["Cell"]), Paragraph("<b>Category</b>", styles["Cell"]), Paragraph("<b>URL</b>", styles["Cell"])]]
        for i, f in enumerate(findings, start=1):
            sev = (f.severity or "info").lower()
            sev_para = Paragraph(f'<font color="{SEVERITY_COLORS.get(sev, colors.black).hexval()}"><b>{sev.upper()}</b></font>', styles["Cell"])
            overview_rows.append([Paragraph(str(i), styles["CellSmall"]), sev_para, _p(_safe(f.title, 300), styles["CellSmall"]), _p(_safe(getattr(f,'category',None) or "-", 120), styles["CellSmall"]), _p(_safe(f.affected_url or "-", 120), styles["CellSmall"])])
        ov = Table(overview_rows, colWidths=[0.8*cm, 2.0*cm, 5.2*cm, 3.2*cm, 5.3*cm])
        ov.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1f2937")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f9fafb")]),
            ("GRID",(0,0),(-1,-1),0.5,colors.HexColor("#d1d5db")),
            ("VALIGN",(0,0),(-1,-1),"TOP"),
            ("PADDING",(0,0),(-1,-1),4),
        ]))
        story.append(ov)

    for i, f in enumerate(findings, start=1):
        story.append(Spacer(1, 0.3*cm))
        sev = (f.severity or "info").lower()
        color = SEVERITY_COLORS.get(sev, colors.black)
        story.append(_p(f"{i}. {_safe(f.title, 300)}", styles["FindingTitle"]))
        detail_rows = [
            ["Severity", sev.upper()],
            ["CVSS (approx)", str(getattr(f,'cvss',0.0))],
            ["Category", getattr(f,'category',None) or "-"],
            ["OWASP", getattr(f,'owasp_category',None) or "-"],
            ["Affected URL", getattr(f,'affected_url',None) or "-"],
            ["Method", getattr(f,'method',None) or "-"],
            ["Parameter", getattr(f,'parameter',None) or "-"],
            ["Validation Status", (getattr(f, 'status', 'open') or 'open').upper()],
            ["Validation Note", getattr(f, 'validation_note', '') or "(not recorded)"],
            ["Confidence", getattr(f,'confidence',None) or "-"],
            ["Payload / Test", getattr(f,'payload',None) or "-"],
            ["Evidence", getattr(f,'evidence',None) or "-"],
            ["Request Evidence", getattr(f,'request_evidence',None) or "-"],
            ["Response Evidence", getattr(f,'response_evidence',None) or "-"],
            ["Impact", getattr(f,'impact',None) or "-"],
            ["Remediation", getattr(f,'remediation',None) or "-"],
            ["Reproduction", getattr(f,'reproduction',None) or "-"],
        ]
        dt = Table([[Paragraph("<b>Field</b>", styles["Cell"]), Paragraph("<b>Details</b>", styles["Cell"])]] +
                   [[Paragraph(k, styles["Cell"]), _p(_safe(v), styles["CellSmall"])] for k,v in detail_rows], colWidths=[3.5*cm, 13*cm])
        dt.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),color),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#fcfcfc")]),
            ("GRID",(0,0),(-1,-1),0.5,colors.HexColor("#d1d5db")),
            ("VALIGN",(0,0),(-1,-1),"TOP"),
            ("PADDING",(0,0),(-1,-1),4),
        ]))
        story.append(dt)

    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Notes & Disclaimer", styles["Heading2"]))
    notes = (
        "This report is generated from automated checks and should be validated manually. "
        "Run scans only on systems you own or have explicit written authorization to test. "
        "Automated scanning cannot guarantee detection of every vulnerability. "
        "For professional delivery, validate findings, add business-impact proof, and perform retesting after fixes."
    )
    story.append(Paragraph(notes, styles["Small"]))

    doc.build(story)
    return str(path)


def _policy_list(raw, limit: int = 2500) -> List[str]:
    try:
        parsed = _json.loads(raw or "[]")
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _safe(value, limit: int = 2500) -> str:
    """Redact raw secret material before anything enters a downloadable PDF."""
    return redact_secrets(str(value or ""))[0][:limit]


def generate_report_pack_pdf(project, policy, items, findings_by_id, retests_by_finding) -> str:
    """Generate a bounty-ops report pack containing only report-ready/validated items."""
    out_dir = Path(settings.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = f"bughunter_report_pack_project_{project.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    path = out_dir / filename

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.5 * cm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=9, leading=11,
                              textColor=colors.HexColor("#374151")))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=8.5, leading=10))
    styles.add(ParagraphStyle(name="CellSmall", parent=styles["Normal"], fontSize=8, leading=9))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=11, leading=14,
                              spaceBefore=6, spaceAfter=4))
    title_style = ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=18, leading=22,
                                 textColor=colors.HexColor("#111827"), spaceAfter=12)

    story = [
        Paragraph("BugHunter Pro - Bounty-ops Report Pack", title_style),
        Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", styles["Small"]),
        Spacer(1, 0.3 * cm),
    ]

    policy_meta = [["Project", _safe(project.name)], ["Client", _safe(getattr(project, "client_name", "")) or "-"]]
    if policy:
        policy_meta.extend([
            ["Policy Snapshot", f"{_safe(policy.name)} v{policy.version} (ID #{policy.id})"],
            ["Program URL", _safe(policy.program_url) or "-"],
            ["Allowed Hosts", ", ".join(_policy_list(policy.allowed_hosts_json))],
            ["In-scope Paths", ", ".join(_policy_list(policy.in_scope_paths_json)) or "all same-origin paths"],
            ["Out-of-scope Paths", ", ".join(_policy_list(policy.out_of_scope_paths_json)) or "none listed"],
            ["Automated Scanning", "Allowed" if policy.automated_scanning_allowed else "Disallowed (manual only)"],
            ["Rate Limit", f"{policy.max_requests_per_minute} req/min" if policy.max_requests_per_minute else "Not specified"],
            ["Rules of Engagement", _safe(policy.rules_of_engagement) or "-"],
            ["Evidence Requirements", _safe(policy.evidence_requirements) or "-"],
        ])
    else:
        policy_meta.append(["Policy Snapshot", "None attached (confirm program scope manually)"])
    meta_table = Table(
        [[Paragraph("<b>Field</b>", styles["Cell"]), Paragraph("<b>Value</b>", styles["Cell"])]] +
        [[Paragraph(k, styles["Cell"]), _p(_safe(v), styles["Cell"])] for k, v in policy_meta],
        colWidths=[4 * cm, 12.5 * cm],
    )
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([meta_table, Spacer(1, 0.4 * cm), Paragraph("Reportability Summary", styles["Heading2"])])
    story.append(Paragraph(
        f"Reportable items: {len(items)} | "
        f"Quality gate passed: {sum(1 for _, it in items if it.quality_gate_pass)} | "
        f"Retests recorded: {sum(len(retests_by_finding.get(fid, [])) for fid, _ in items)}",
        styles["Small"],
    ))
    story.append(Paragraph(
        "<i>Automated candidates require manual validation. A policy snapshot records program rules; "
        "it is not legal authorization. No tool can guarantee 100% bug detection.</i>", styles["Small"],
    ))
    story.append(Spacer(1, 0.3 * cm))

    if not items:
        story.append(Paragraph("No reportable findings. Confirm candidates manually before submission.", styles["Normal"]))
    else:
        rows = [[Paragraph("<b>#</b>", styles["Cell"]), Paragraph("<b>Classification</b>", styles["Cell"]),
                 Paragraph("<b>Severity</b>", styles["Cell"]), Paragraph("<b>Title</b>", styles["Cell"]),
                 Paragraph("<b>Gate / Retest</b>", styles["Cell"])]]
        for idx, (finding, item) in enumerate(items, start=1):
            rows.append([
                Paragraph(str(idx), styles["CellSmall"]),
                Paragraph(_safe(item.classification), styles["CellSmall"]),
                Paragraph(_safe(finding.severity).upper(), styles["CellSmall"]),
                Paragraph(_safe(item.report_title or finding.title), styles["CellSmall"]),
                Paragraph(f"{'PASS' if item.quality_gate_pass else 'BLOCKED'} / {_safe(item.retest_status)}", styles["CellSmall"]),
            ])
        ov = Table(rows, colWidths=[0.8 * cm, 2.5 * cm, 1.8 * cm, 7.4 * cm, 4.0 * cm])
        ov.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ov)

    for idx, (finding, item) in enumerate(items, start=1):
        gate = _load_gate(item)
        story.append(Spacer(1, 0.35 * cm))
        story.append(Paragraph(f"{idx}. {_safe(item.report_title or finding.title, 300)}", styles["FindingTitle"]))
        detail_rows = [
            ["Classification", item.classification],
            ["Quality Gate", "PASS" if item.quality_gate_pass else "BLOCKED"],
            ["Gate Blocking Issues", "; ".join(gate.get("blocking", [])) or "none"],
            ["Gate Warnings", "; ".join(gate.get("warnings", [])) or "none"],
            ["Bounty Reference", _safe(item.bounty_reference) or "-"],
            ["Severity / CVSS", f"{finding.severity.upper()} / {finding.cvss}"],
            ["Validation Status", finding.status],
            ["Validation Note", _safe(getattr(finding, "validation_note", "")) or "(not recorded)"],
            ["Affected URL", _safe(finding.affected_url)],
            ["Report Summary", _safe(item.report_summary) or "(not recorded)"],
            ["Evidence", _safe(finding.evidence)],
            ["Request Evidence", _safe(finding.request_evidence)],
            ["Response Evidence", _safe(finding.response_evidence)],
            ["Reproduction", _safe(finding.reproduction)],
            ["Impact", _safe(finding.impact)],
            ["Remediation", _safe(finding.remediation)],
            ["Retest Status", item.retest_status],
            ["Retest Note", _safe(item.retest_note) or "-"],
            ["Submission Notes", _safe(item.submission_notes) or "-"],
        ]
        for r in retests_by_finding.get(finding.id, []):
            detail_rows.append([
                f"Retest #{r.id} ({r.created_at.strftime('%Y-%m-%d %H:%M UTC')})",
                f"{r.status} | HTTP {r.http_status or '-'} | {_safe(r.note)} | {_safe(r.current_evidence, 600)}",
            ])
        dt = Table(
            [[Paragraph("<b>Field</b>", styles["Cell"]), Paragraph("<b>Details</b>", styles["Cell"])]] +
            [[Paragraph(k, styles["Cell"]), _p(_safe(v), styles["CellSmall"])] for k, v in detail_rows],
            colWidths=[3.8 * cm, 12.7 * cm],
        )
        dt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SEVERITY_COLORS.get((finding.severity or "info").lower(), colors.black)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fcfcfc")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(dt)

    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph(
        "All exported text is scanned and redacted for tokens, cookies, passwords, keys, and JWTs. "
        "Manually verify business impact, attach screenshots, and retest after fixes before submission.",
        styles["Small"],
    ))
    doc.build(story)
    return str(path)


def _load_gate(item):
    try:
        import json
        parsed = json.loads(item.quality_gate_issues_json or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}
