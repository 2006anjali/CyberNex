
import ipaddress
from backend.app.scanner.service_detector import detect_service
from backend.app.analysis.vulnerability_analyzer import analyze_vulnerabilities
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

from backend.app.scanner.port_scanner import scan_ports
from backend.app.database.db import (
    initialize_database,
    save_scan,
    get_scan_history
)


app = FastAPI(
    title="CyberNex API",
    description="Advanced Network Security Assessment Platform",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# Initialize SQLite database
initialize_database()


class ScanRequest(BaseModel):
    target: str = "127.0.0.1"
    ports: list[int] = [22, 80, 443, 8000, 8080]


@app.get("/")
def home():
    return {
        "project": "CyberNex",
        "message": "CyberNex API is running successfully!",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberNex Backend"
    }


@app.post("/scan")
def start_scan(request: ScanRequest):

    try:
        target_ip = ipaddress.ip_address(request.target)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )

    if not target_ip.is_loopback or not isinstance(
        target_ip, ipaddress.IPv4Address
    ):
        raise HTTPException(
            status_code=403,
            detail="Only localhost scanning is allowed"
        )

    if not request.ports or len(request.ports) > 100:
        raise HTTPException(
            status_code=400,
            detail="Provide between 1 and 100 ports"
        )

    if any(port < 1 or port > 65535 for port in request.ports):
        raise HTTPException(
            status_code=400,
            detail="Ports must be between 1 and 65535"
        )

    results = scan_ports(
        request.target,
        request.ports
    )

    open_ports = sum(
        1 for item in results if item["status"] == "open"
    )

    # Save completed scan in SQLite database
    scan_id = save_scan(
        request.target,
        len(results),
        open_ports,
        results
    )

    return {
        "scan_id": scan_id,
        "target": request.target,
        "total_ports": len(results),
        "open_ports": open_ports,
        "results": results
    }


@app.get("/history")
def scan_history():
    return {
        "total_scans": len(get_scan_history()),
        "history": get_scan_history()
    }

@app.get("/dashboard-stats")
def dashboard_stats():
    history = get_scan_history()

    total_scans = len(history)
    total_ports = sum(scan["total_ports"] for scan in history)
    open_ports = sum(scan["open_ports"] for scan in history)

    return {
        "total_scans": total_scans,
        "total_ports": total_ports,
        "open_ports": open_ports,
        "latest_scan": history[0] if history else None
    }
    
@app.get("/vulnerabilities")
def get_vulnerabilities():
    history = get_scan_history()

    if not history:
        return {
            "total_findings": 0,
            "severity_counts": {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0
            },
            "findings": []
        }

    latest_scan = history[0]

    findings = analyze_vulnerabilities(
        latest_scan["results"]
    )

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }

    for finding in findings:
        severity = finding["severity"]
        severity_counts[severity] += 1

    return {
        "scan_id": latest_scan["id"],
        "target": latest_scan["target"],
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings
    }
@app.post("/service-detection")
def service_detection(request: ScanRequest):

    try:
        target_ip = ipaddress.ip_address(request.target)

        if not target_ip.is_loopback:
            raise HTTPException(
                status_code=403,
                detail="Only localhost scanning is allowed."
            )

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid IP address."
        )

    if not request.ports:
        raise HTTPException(
            status_code=400,
            detail="At least one port is required."
        )

    if len(request.ports) > 100:
        raise HTTPException(
            status_code=400,
            detail="Maximum 100 ports allowed."
        )

    if any(port < 1 or port > 65535 for port in request.ports):
        raise HTTPException(
            status_code=400,
            detail="Ports must be between 1 and 65535."
        )

    results = []

    for port in request.ports:
        result = detect_service(request.target, port)
        results.append(result)

    return {
        "target": request.target,
        "total_ports_checked": len(results),
        "detected_services": sum(
            1 for item in results
            if item["status"] == "Detected"
        ),
        "results": results
    }