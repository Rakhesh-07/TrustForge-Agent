import os
import re
import json
from typing import List
from trustforge.config import AuditFinding, is_llm_available

DEPRECATED_OR_HALLUCINATED_PACKAGES = {
    # Obsolete/Insecure python packages
    "pycrypto": ("pycryptodome", "pycrypto is unmaintained and insecure. Use pycryptodome instead."),
    "urllib3": ("urllib3>=1.26.15", "Older versions of urllib3 have multiple vulnerabilities. Pin to a secure version."),
    "requests": ("requests>=2.31.0", "Ensure requests is updated to avoid leak vulnerabilities."),
    # Common AI/GenAI hallucinations or typo-squatting targets
    "google-generativeai-helper": (None, "This package does not exist on PyPI. It is likely an LLM hallucination."),
    "google-generativeai-utils": (None, "Likely an LLM hallucination. Use the official google-generativeai package."),
    "gemini-helper": (None, "Likely an LLM hallucination. Use the official google-generativeai package."),
    "google-adk-helper": (None, "Likely an LLM hallucination. Use the official google-adk package directly."),
    "langchain-helpers": (None, "Likely an LLM hallucination."),
}

class DependencyAuditor:
    def __init__(self):
        self.llm_enabled = is_llm_available()
        self.agent = None
        self.runner = None
        
        if self.llm_enabled:
            try:
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                self.agent = Agent(
                    name="dependency_auditor_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Dependency Auditor Agent. Analyze the package name and version. "
                        "Determine if it is a hallucinated library (a non-existent package that an LLM made up, "
                        "e.g., 'google-generativeai-utils') or a deprecated library with known security issues "
                        "(e.g., 'pycrypto'). Respond in JSON format with fields: "
                        "'is_unsafe' (boolean), 'explanation' (string), and 'remediation' (string)."
                    )
                )
                self.runner = InMemoryRunner(agent=self.agent)
            except Exception:
                self.llm_enabled = False

    def scan_file(self, file_path: str, content: str) -> List[AuditFinding]:
        findings = []
        filename = os.path.basename(file_path)
        
        if filename == "requirements.txt":
            lines = content.splitlines()
            for idx, line in enumerate(lines, 1):
                line_clean = line.strip()
                if not line_clean or line_clean.startswith("#"):
                    continue
                
                # Parse package name (e.g. package==1.0.0 or package>=2.0 or package)
                match = re.match(r'^([a-zA-Z0-9_-]+)', line_clean)
                if not match:
                    continue
                pkg_name = match.group(1).lower()
                
                # 1. Static check
                is_unsafe = False
                message = ""
                remediation = ""
                severity = "HIGH"
                
                if pkg_name in DEPRECATED_OR_HALLUCINATED_PACKAGES:
                    is_unsafe = True
                    alt, desc = DEPRECATED_OR_HALLUCINATED_PACKAGES[pkg_name]
                    message = f"Potentially unsafe or hallucinated dependency '{pkg_name}' detected."
                    remediation = desc if alt is None else f"Replace '{pkg_name}' with '{alt}'. {desc}"
                    if alt is None:
                        severity = "HIGH"
                    else:
                        severity = "MEDIUM"
                
                if is_unsafe:
                    finding = AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity=severity,
                        category="Dependency",
                        message=message,
                        remediation=remediation,
                        evidence=line_clean,
                        agent_verified=False
                    )
                    
                    # 2. LLM Verification if enabled
                    if self.llm_enabled and self.runner:
                        try:
                            prompt = f"Package: {pkg_name}\nLine: {line_clean}"
                            response = self.runner.run(prompt)
                            json_match = re.search(r'\{.*\}', response, re.DOTALL)
                            if json_match:
                                data = json.loads(json_match.group(0))
                                if not data.get("is_unsafe", True):
                                    continue
                                finding.agent_verified = True
                                finding.details = data.get("explanation", "")
                                if data.get("remediation"):
                                    finding.remediation = data.get("remediation")
                        except Exception:
                            pass
                            
                    findings.append(finding)
                    
                # 3. If LLM is enabled, check all packages for hallucinations (not just static list)
                elif self.llm_enabled and self.runner:
                    try:
                        prompt = f"Package: {pkg_name}\nLine: {line_clean}"
                        response = self.runner.run(prompt)
                        json_match = re.search(r'\{.*\}', response, re.DOTALL)
                        if json_match:
                            data = json.loads(json_match.group(0))
                            if data.get("is_unsafe", False):
                                findings.append(AuditFinding(
                                    file_path=file_path,
                                    line_number=idx,
                                    severity="HIGH",
                                    category="Dependency",
                                    message=f"Hallucinated or unsafe dependency '{pkg_name}' flagged by Agent.",
                                    remediation=data.get("remediation", "Verify if the package is published on PyPI or remove it."),
                                    evidence=line_clean,
                                    agent_verified=True,
                                    details=data.get("explanation", "")
                                ))
                    except Exception:
                        pass
                        
        elif filename == "package.json":
            # JS package.json parsing
            try:
                data = json.loads(content)
                dependencies = {}
                dependencies.update(data.get("dependencies", {}))
                dependencies.update(data.get("devDependencies", {}))
                
                # Check for common vulnerable JS libraries (like shelljs or child_process wrappers)
                for pkg_name, version in dependencies.items():
                    # Look for package.json lines containing the dependency
                    # We estimate line number by searching for key in text
                    line_no = None
                    lines = content.splitlines()
                    for idx, line in enumerate(lines, 1):
                        if f'"{pkg_name}"' in line:
                            line_no = idx
                            break
                            
                    is_unsafe = False
                    message = ""
                    remediation = ""
                    severity = "MEDIUM"
                    
                    # Heuristics
                    if pkg_name in ["pycrypto", "request"]:  # request npm is deprecated
                        is_unsafe = True
                        message = f"Deprecated npm dependency '{pkg_name}' detected."
                        remediation = f"Replace '{pkg_name}' with an active library (e.g. axios, node-fetch)."
                    
                    if is_unsafe:
                        finding = AuditFinding(
                            file_path=file_path,
                            line_number=line_no,
                            severity=severity,
                            category="Dependency",
                            message=message,
                            remediation=remediation,
                            evidence=f'"{pkg_name}": "{version}"',
                            agent_verified=False
                        )
                        
                        if self.llm_enabled and self.runner:
                            try:
                                prompt = f"NPM Package: {pkg_name}\nVersion: {version}"
                                response = self.runner.run(prompt)
                                json_match = re.search(r'\{.*\}', response, re.DOTALL)
                                if json_match:
                                    data_res = json.loads(json_match.group(0))
                                    if not data_res.get("is_unsafe", True):
                                        continue
                                    finding.agent_verified = True
                                    finding.details = data_res.get("explanation", "")
                                    if data_res.get("remediation"):
                                        finding.remediation = data_res.get("remediation")
                            except Exception:
                                pass
                        findings.append(finding)
            except Exception:
                pass
                
        return findings
