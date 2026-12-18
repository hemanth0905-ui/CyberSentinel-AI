from fastapi import FastAPI, UploadFile, File, HTTPException
from contextlib import asynccontextmanager
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from detection.log_parser import parse_log_file
from detection.detector import detect_threats
from detection.waf_detector import detect_waf_threats

from ai_agent import investigate_with_memory
from memory import retain_incident
from waf_audit import collector as waf_audit_collector


# ==========================================================
# APPLICATION CONFIGURATION
# ==========================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    waf_audit_collector.start()
    try:
        yield
    finally:
        waf_audit_collector.stop()


app = FastAPI(
    lifespan=lifespan,
    title="CyberSentinel AI",
    description=(
        "Memory-Powered AI SOC Incident Response Agent "
        "with Multi-Source Security Log Analysis and WAF Detection"
    ),
    version="2.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_FILE_SIZE = 10 * 1024 * 1024

SUPPORTED_EXTENSIONS = {
    ".csv", ".json", ".jsonl", ".ndjson",
    ".xml", ".log", ".txt"
}


@app.get("/")
def home():
    return {
        "message": "CyberSentinel AI is running!",
        "status": "active",
        "version": "2.1.0",
        "features": [
            "Multi-source log analysis",
            "SOC threat detection",
            "WAF attack detection",
            "SQL injection and XSS detection",
            "Path traversal and command injection detection",
            "HTTP flood heuristic detection",
            "Groq AI investigation",
            "Hindsight incident memory",
            "Analyst verification",
        ],
        "waf_mode": "ModSecurity audit monitoring in DetectionOnly mode; requests are not blocked",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "CyberSentinel AI",
    }


@app.get("/api/waf/status")
def waf_status():
    return {
        "status": "available",
        "engine": "ModSecurity + OWASP CRS audit collector",
        "mode": "DetectionOnly",
        "inline_blocking": False,
        "message": (
            "ModSecurity + OWASP CRS audit events are collected from the Docker container. "
            "DetectionOnly mode records detections but does not block requests."
        ),
        "collector": waf_audit_collector.snapshot()["collector"],
    }


@app.get("/api/waf/events")
def waf_events():
    return waf_audit_collector.snapshot()


@app.post("/api/logs/upload")
async def upload_logs(file: UploadFile = File(...)):
    filename = file.filename or ""

    if not filename:
        raise HTTPException(
            status_code=400,
            detail="Please provide a valid filename"
        )

    extension = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if extension not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=(
                "Unsupported file format. Supported formats: "
                "CSV, JSON, JSONL, NDJSON, XML, LOG and TXT."
            )
        )

    try:
        content = await file.read(MAX_FILE_SIZE + 1)

        if not content:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")

        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="File size exceeds the 10 MB limit")

        try:
            decoded_content = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail="Please upload a UTF-8 encoded log file"
            )

        records = parse_log_file(decoded_content, filename)

        if not records:
            raise HTTPException(status_code=400, detail="No valid log records found")

        # Preserve the existing SOC detector and add WAF analysis.
        soc_alerts = detect_threats(records)
        waf_alerts = detect_waf_threats(records)

        # Avoid returning the same alert twice when both engines
        # identify the same category and source IP.
        alerts = []
        seen = set()
        for alert in soc_alerts + waf_alerts:
            key = (
                alert.get("threat_type"),
                alert.get("source_ip"),
                alert.get("description"),
            )
            if key not in seen:
                seen.add(key)
                alerts.append(alert)

        source_counts = {}
        for record in records:
            source = record.get("log_source", "unknown")
            source_counts[source] = source_counts.get(source, 0) + 1

        return {
            "status": "success",
            "message": "Log analysis completed successfully",
            "filename": filename,
            "log_sources": source_counts,
            "total_logs": len(records),
            "total_alerts": len(alerts),
            "soc_alerts": len(soc_alerts),
            "waf_alerts": len(waf_alerts),
            "logs": records,
            "alerts": alerts,
        }

    except HTTPException:
        raise
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during log analysis"
        )
    finally:
        await file.close()


class InvestigationRequest(BaseModel):
    threat_type: str
    source_ip: str = "Unknown"
    failed_attempts: int = 0
    severity: str = "MEDIUM"
    description: str
    destination_ip: str | None = None
    time_window_minutes: int | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    log_source: str | None = None
    evidence: str | None = None


class AnalystFeedback(BaseModel):
    incident_id: str
    root_cause: str = Field(min_length=5)
    resolution: str = Field(min_length=5)
    analyst_confirmed: bool
    incident_context: dict | None = None


@app.post("/api/ai/investigate")
def investigate(request: InvestigationRequest):
    try:
        result = investigate_with_memory(request.model_dump())
        return {
            "status": "success",
            **result
        }
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="AI investigation service is currently unavailable"
        )


@app.post("/api/incidents/feedback")
def save_feedback(feedback: AnalystFeedback):
    if not feedback.analyst_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Only analyst-confirmed incidents can be retained in Hindsight"
        )

    context = feedback.incident_context or {}
    # Keep only concise incident metadata; never retain secrets or full payloads.
    context_summary = "; ".join(
        f"{key}: {str(context.get(key))[:500]}"
        for key in ("threat_type", "severity", "source_ip", "destination_ip", "description", "request_uri", "request_method", "detection_engine", "rule_ids")
        if context.get(key) is not None
    )
    content = (
        f"Incident ID: {feedback.incident_id}. "
        f"Incident context: {context_summary or 'Not supplied'}. "
        f"Analyst-confirmed root cause: {feedback.root_cause}. "
        f"Verified resolution: {feedback.resolution}."
    )

    try:
        retain_incident(content)
        return {
            "status": "success",
            "message": "Confirmed incident saved to Hindsight",
            "incident_id": feedback.incident_id
        }
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Hindsight memory storage failed"
        )
