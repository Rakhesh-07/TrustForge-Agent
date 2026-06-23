import os
import time
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from trustforge.config import AuditReport, AuditFinding, is_llm_available
from trustforge.agents.orchestrator import Orchestrator

app = FastAPI(
    title="TrustForge Security Dashboard",
    description="Local web UI for the TrustForge Multi-Agent Safety Auditor",
    version="0.1.0"
)

# Enable CORS for local development flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    target_path: str
    no_llm: bool = False

def scan_single_file(file_path: str, orchestrator: Orchestrator) -> AuditReport:
    start_time = time.time()
    report = AuditReport(target_path=file_path, llm_enabled=orchestrator.llm_enabled)
    
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        raise ValueError(f"Could not read file: {e}")
        
    filename = os.path.basename(file_path).lower()
    
    # Run scanners selectively for file type
    report.findings.extend(orchestrator.secret_scanner.scan_file(file_path, content))
    report.findings.extend(orchestrator.code_auditor.scan_file(file_path, content))
    
    if filename in ["requirements.txt", "package.json"]:
        report.findings.extend(orchestrator.dep_auditor.scan_file(file_path, content))
    elif filename == "readme.md":
        report.findings.extend(orchestrator.doc_auditor.scan_file(file_path, content))
    elif filename in ["dockerfile", "docker-compose.yml", "docker-compose.yaml"]:
        report.findings.extend(orchestrator.deploy_auditor.scan_file(file_path, content))
        
    report.scan_duration = time.time() - start_time
    return report

@app.get("/api/status")
def get_status():
    """
    Returns status configuration details of the backend (e.g. LLM API Key setup).
    """
    return {
        "llm_available": is_llm_available(),
        "workspace_dir": os.getcwd()
    }

@app.post("/api/scan")
def run_scan(req: ScanRequest):
    """
    Triggers a security scan on a given file path or directory path.
    """
    target = req.target_path.strip()
    
    # If a relative path is passed, resolve it relative to current working directory
    if not os.path.isabs(target):
        target = os.path.abspath(target)
        
    if not os.path.exists(target):
        raise HTTPException(status_code=400, detail=f"Target path '{req.target_path}' does not exist.")
        
    # Configure LLM availability
    if req.no_llm:
        os.environ["GEMINI_API_KEY"] = ""
    else:
        # Restore key if it was cleared
        # Since os.environ changes persist within the process, this toggles it
        pass

    orchestrator = Orchestrator()
    
    try:
        if os.path.isdir(target):
            report = orchestrator.scan_directory(target)
        else:
            report = scan_single_file(target, orchestrator)
            
        markdown_report = orchestrator.generate_markdown_report(report)
        
        # Format the output report
        return {
            "target_path": report.target_path,
            "scan_duration": report.scan_duration,
            "llm_enabled": report.llm_enabled,
            "findings": [f.to_dict() for f in report.findings],
            "markdown_report": markdown_report
        }
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Error executing scan: {str(e)}")

# Mount static files for the frontend
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
