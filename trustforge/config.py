import os
from dataclasses import dataclass, asdict, field
from typing import Optional, Dict, Any, List
from dotenv import load_dotenv

load_dotenv()

@dataclass
class AuditFinding:
    file_path: str
    line_number: Optional[int]
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str  # Secrets, Code Injection, SQL Injection, Dependency, Doc, Deploy
    message: str
    remediation: str
    evidence: Optional[str] = None
    agent_verified: bool = False
    details: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class AuditReport:
    target_path: str
    findings: List[AuditFinding] = field(default_factory=list)
    llm_enabled: bool = False
    scan_duration: float = 0.0

def get_api_key() -> Optional[str]:
    """
    Retrieves the GEMINI_API_KEY from the environment.
    """
    return os.getenv("GEMINI_API_KEY")

def is_llm_available() -> bool:
    """
    Checks if Google ADK can be used (requires GEMINI_API_KEY).
    """
    return bool(get_api_key())
