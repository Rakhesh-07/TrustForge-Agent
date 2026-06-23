import os
import re
import json
from typing import List
from trustforge.config import AuditFinding, is_llm_available, get_api_key
from trustforge.utils import redact_secrets

# Regex patterns for secrets
SECRET_PATTERNS = {
    "Gemini API Key": re.compile(r'AIzaSy[A-Za-z0-9-_]{30,40}'),
    "OpenAI API Key": re.compile(r'sk-[A-Za-z0-9]{32,}|sk-proj-[A-Za-z0-9-_]{40,}'),
    "AWS Access Key": re.compile(r'AKIA[0-9A-Z]{16}'),
    "GitHub Token": re.compile(r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{82}'),
    "General Password/Secret Assignment": re.compile(
        r'(?i)(password|secret|passwd|token|key|credential|private_key)\s*=\s*[\'"]([^\'"]+)[\'"]'
    )
}

# Substrings that typically represent placeholders (not real secrets)
PLACEHOLDER_SUBSTRINGS = {
    "your_", "placeholder", "dummy", "testing", "my_api_key", "secret-here", "example",
    "todo", "change_me", "enter_", "xxxx", "1234", "abcd", "abc123"
}

def is_placeholder(secret_val: str) -> bool:
    val_lower = secret_val.lower()
    return any(p in val_lower for p in PLACEHOLDER_SUBSTRINGS) or len(secret_val) < 8

class SecretScanner:
    def __init__(self):
        self.llm_enabled = is_llm_available()
        self.agent = None
        self.runner = None
        
        if self.llm_enabled:
            try:
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                self.agent = Agent(
                    name="secret_scanner_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Secret Scanner Agent. Analyze the suspect text or line of code "
                        "and determine if it is a real hardcoded secret/API key/password, or if it is just a "
                        "placeholder value, mock key, or false positive. Respond in JSON format with fields: "
                        "'is_secret' (boolean), 'explanation' (string), and 'remediation' (string)."
                    )
                )
                self.runner = InMemoryRunner(agent=self.agent)
            except Exception:
                self.llm_enabled = False

    def scan_file(self, file_path: str, content: str) -> List[AuditFinding]:
        findings = []
        lines = content.splitlines()
        
        for idx, line in enumerate(lines, 1):
            for name, pattern in SECRET_PATTERNS.items():
                for match in pattern.finditer(line):
                    # Get the match content
                    secret_val = match.group(0)
                    if name == "General Password/Secret Assignment":
                        secret_val = match.group(2)
                        
                    # Basic static exclusion of placeholders
                    if is_placeholder(secret_val):
                        continue
                        
                    # We found a suspect secret!
                    evidence = redact_secrets(line.strip())
                    redacted_val = redact_secrets(secret_val)
                    
                    severity = "CRITICAL" if name != "General Password/Secret Assignment" else "HIGH"
                    message = f"Potential hardcoded {name} detected: {redacted_val}"
                    remediation = (
                        "Remove hardcoded credentials. Use environment variables or a configuration "
                        "provider (e.g. dotenv, vault) to load secrets dynamically."
                    )
                    
                    finding = AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity=severity,
                        category="Secrets",
                        message=message,
                        remediation=remediation,
                        evidence=evidence,
                        agent_verified=False
                    )
                    
                    if self.llm_enabled and self.runner:
                        try:
                            prompt = f"File: {file_path}\nLine {idx}: {line.strip()}\nSuspect Secret: {secret_val}"
                            response = self.runner.run(prompt)
                            json_match = re.search(r'\{.*\}', response, re.DOTALL)
                            if json_match:
                                data = json.loads(json_match.group(0))
                                if not data.get("is_secret", True):
                                    continue
                                finding.agent_verified = True
                                finding.details = data.get("explanation", "")
                                if data.get("remediation"):
                                    finding.remediation = data.get("remediation")
                        except Exception:
                            pass
                            
                    findings.append(finding)
                    
        return findings
