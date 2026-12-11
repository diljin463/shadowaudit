import io
import json
import zipfile
from pathlib import Path
from typing import Any
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_pdf_court_dossier(
    sealed_record: dict[str, Any],
    legal_notice_text: str,
) -> bytes:
    """Renders a court-ready PDF Forensic Audit & Section 35 Legal Notice Dossier."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    mono = ParagraphStyle("Mono", parent=styles["Normal"], fontName="Courier", fontSize=8, leading=11)

    bundle = sealed_record["evidence_bundle"]
    report = bundle["forensic_report"]
    metrics = report["metrics"]
    stats = report.get("statistical_proof", {})

    story: list[Any] = [
        Paragraph("<b>SHADOWAUDIT FORENSIC DOSSIER &amp; SECTION 35 LEGAL NOTICE</b>", styles["Title"]),
        Spacer(1, 8),
        Paragraph(f"<b>Audit ID:</b> {sealed_record['audit_id']} &nbsp;|&nbsp; <b>Sealed (UTC):</b> {sealed_record['sealed_at']}", styles["Normal"]),
        Paragraph(f"<b>Target Endpoint:</b> {sealed_record['target_url']}", styles["Normal"]),
        Paragraph(f"<b>RFC 8785 SHA-256 Digest:</b> {sealed_record['record_hash']}", mono),
        Paragraph(f"<b>Merkle Transparency Root:</b> {sealed_record['merkle_transparency_proof']['merkle_root']}", mono),
        Spacer(1, 14),
        Paragraph("<b>1. Econometric &amp; Statistical Proof Summary</b>", styles["Heading2"]),
    ]

    summary_table = Table(
        [
            ["Metric", "Value"],
            ["Product / Route Audited", str(metrics["product_or_route"])],
            ["Control Baseline Mean", f"INR {stats.get('control_mean_inr', metrics['control_total_inr'])}"],
            ["Treatment Persona Mean", f"INR {stats.get('treatment_mean_inr', metrics['treatment_total_inr'])}"],
            ["Total Hidden Overcharge", f"INR {metrics['total_hidden_overcharge_inr']}"],
            ["Statistical Test Method", str(stats.get("test_method", "Paired Twin Probe"))],
            ["p-value / EconML CATE", f"p={stats.get('p_value')} | CATE=INR {stats.get('econml_dml_cate_inr')}"],
            ["Forensic Risk Score", f"{report['forensic_risk_score']} / 100 ({report['verdict']})"],
        ],
        colWidths=[200, 310],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 14)])

    story.append(Paragraph("<b>2. Pre-Litigation Legal Notice (Consumer Protection Act, 2019)</b>", styles["Heading2"]))
    for line in legal_notice_text.splitlines():
        safe_line = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        story.append(Paragraph(safe_line or "&nbsp;", styles["Normal"]))

    doc.build(story)
    return buffer.getvalue()


def build_verifiable_evidence_zip(
    sealed_record: dict[str, Any],
    legal_notice_text: str,
) -> bytes:
    """Packages PDF dossier, canonical JSON, Ed25519 signature, ISO WARC, and PNGs into a ZIP."""
    audit_id = sealed_record["audit_id"]
    pdf_bytes = generate_pdf_court_dossier(sealed_record, legal_notice_text)

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{audit_id}_Forensic_Dossier.pdf", pdf_bytes)
        zf.writestr(
            f"{audit_id}_canonical_evidence.json",
            json.dumps(sealed_record["evidence_bundle"], indent=2),
        )
        zf.writestr(
            f"{audit_id}_cryptographic_proofs.json",
            json.dumps(
                {
                    "audit_id": audit_id,
                    "record_hash": sealed_record["record_hash"],
                    "prev_hash": sealed_record["prev_hash"],
                    "ed25519_signature_b64": sealed_record["ed25519_signature_b64"],
                    "merkle_transparency_proof": sealed_record["merkle_transparency_proof"],
                    "rfc3161_timestamp": sealed_record["rfc3161_timestamp"],
                },
                indent=2,
            ),
        )
        zf.writestr("node_ed25519_public_key.pem", sealed_record["public_key_pem"])
        zf.writestr(f"{audit_id}_Section35_Notice.txt", legal_notice_text)

        # Attach ISO 28500 WARC & PNG screenshots if present on disk
        artifact_dir = Path("evidence_artifacts") / audit_id
        if artifact_dir.exists():
            for file_path in artifact_dir.iterdir():
                if file_path.is_file():
                    zf.write(file_path, arcname=f"artifacts/{file_path.name}")

    return zip_buf.getvalue()