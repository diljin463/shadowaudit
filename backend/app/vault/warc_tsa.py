import base64
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import httpx
from rfc3161_client import TimestampRequestBuilder, decode_timestamp_response
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import WARCWriter

ARTIFACTS_DIR = Path("evidence_artifacts")
DEFAULT_TSA_URL = "http://timestamp.identrust.com"


def write_iso_warc_archive(
    audit_id: str,
    target_url: str,
    probe_telemetry: dict[str, Any],
) -> dict[str, Any]:
    """Serializes intercepted Control & Treatment HTTP/WS payloads into ISO 28500 WARC 1.1."""
    audit_folder = ARTIFACTS_DIR / audit_id
    audit_folder.mkdir(parents=True, exist_ok=True)
    warc_path = audit_folder / f"{audit_id}.warc.gz"

    with open(warc_path, "wb") as raw_fh:
        writer = WARCWriter(raw_fh, gzip=True, warc_version="WARC/1.1")

        info_rec = writer.create_warcinfo_record(
            warc_path.name,
            {
                "software": "ShadowAudit Forensic Engine v2.0",
                "audit_id": audit_id,
                "target_url": target_url,
                "standard": "ISO 28500 WARC/1.1",
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        writer.write_record(info_rec)

        for role in ("control_capture", "treatment_capture"):
            cap = probe_telemetry.get(role, {})
            for idx, item in enumerate(cap.get("http_json_intercepts", [])):
                body_bytes = json.dumps(item["payload"], indent=2).encode("utf-8")
                headers_list = [
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("X-ShadowAudit-Role", role),
                    ("X-ShadowAudit-Intercept-Index", str(idx)),
                ]
                http_headers = StatusAndHeaders(
                    f"{item.get('status', 200)} OK", headers_list, protocol="HTTP/1.1"
                )
                rec = writer.create_warc_record(
                    item["url"],
                    "response",
                    payload=io.BytesIO(body_bytes),
                    length=len(body_bytes),
                    http_headers=http_headers,
                )
                writer.write_record(rec)

    warc_sha256 = hashlib.sha256(warc_path.read_bytes()).hexdigest()
    return {
        "warc_standard": "ISO 28500 WARC/1.1",
        "warc_file_path": str(warc_path),
        "warc_sha256": warc_sha256,
        "warc_size_bytes": warc_path.stat().st_size,
    }


def _build_rfc3161_tsq_der(digest_hex: str) -> bytes:
    """Builds an RFC 3161 TimeStampReq DER payload via TimestampRequestBuilder().data(...).build()."""
    ts_req = TimestampRequestBuilder().data(digest_hex.encode("utf-8")).build()
    return ts_req.as_bytes()


async def request_rfc3161_timestamp(
    digest_hex: str,
    tsa_url: str = DEFAULT_TSA_URL,
    enable_network_tsa: bool = False,
) -> dict[str, Any]:
    """Builds an RFC 3161 TimeStampReq and optionally queries an external TSA server."""
    req_der = _build_rfc3161_tsq_der(digest_hex)

    if not enable_network_tsa:
        return {
            "rfc3161_mode": "local_asn1_tsq_prepared",
            "tsa_server": tsa_url,
            "tsq_der_b64": base64.b64encode(req_der).decode("ascii"),
            "tsr_der_b64": None,
            "note": "Set enable_network_tsa=true to fetch live external TSA countersignature.",
        }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                tsa_url,
                content=req_der,
                headers={"Content-Type": "application/timestamp-query"},
            )
            resp.raise_for_status()
            ts_resp = decode_timestamp_response(resp.content)
            return {
                "rfc3161_mode": "external_tsa_countersigned",
                "tsa_server": tsa_url,
                "tsa_status": str(ts_resp.status),
                "tsr_der_b64": base64.b64encode(resp.content).decode("ascii"),
            }
    except Exception as exc:
        return {
            "rfc3161_mode": "tsa_unreachable_local_tsq_retained",
            "tsa_server": tsa_url,
            "error": str(exc),
            "tsq_der_b64": base64.b64encode(req_der).decode("ascii"),
        }