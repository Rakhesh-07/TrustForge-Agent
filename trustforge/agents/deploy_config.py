import os
import re
import json
from typing import List
from trustforge.config import AuditFinding, is_llm_available

class DeployConfigAuditor:
    def __init__(self):
        self.llm_enabled = is_llm_available()
        self.agent = None
        self.runner = None
        
        if self.llm_enabled:
            try:
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                self.agent = Agent(
                    name="deploy_config_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Deploy Config Agent. Analyze the provided deployment configuration "
                        "(Dockerfile, docker-compose.yml, etc.). Identify security vulnerabilities such as running as root, "
                        "hardcoded secrets, exposing sensitive ports, unpinned base images, or privileged modes. "
                        "Respond in JSON format with fields: "
                        "'is_unsafe' (boolean), 'explanation' (string), and 'remediation' (string)."
                    )
                )
                self.runner = InMemoryRunner(agent=self.agent)
            except Exception:
                self.llm_enabled = False

    def scan_file(self, file_path: str, content: str) -> List[AuditFinding]:
        findings = []
        filename = os.path.basename(file_path).lower()
        
        if filename == "dockerfile":
            lines = content.splitlines()
            has_user = False
            
            for idx, line in enumerate(lines, 1):
                line_clean = line.strip()
                if not line_clean or line_clean.startswith("#"):
                    continue
                
                # Check for FROM image:latest or unpinned tags
                if line_clean.startswith("FROM"):
                    parts = line_clean.split()
                    if len(parts) > 1:
                        base_image = parts[1]
                        if ":" not in base_image or base_image.endswith(":latest"):
                            findings.append(AuditFinding(
                                file_path=file_path,
                                line_number=idx,
                                severity="LOW",
                                category="Deploy Config",
                                message=f"Dockerfile uses unpinned or ':latest' base image '{base_image}'.",
                                remediation="Pin the base image to a specific version or digest (e.g. 'python:3.11-slim' or sha256) to ensure build reproducibility and stability.",
                                evidence=line_clean
                            ))

                # Check for USER directive
                if line_clean.startswith("USER"):
                    has_user = True

                # Check for hardcoded secrets in ENV
                if line_clean.startswith("ENV"):
                    secret_keywords = ["api_key", "secret", "password", "token", "pwd", "auth"]
                    if any(kw in line_clean.lower() for kw in secret_keywords) and "=" in line_clean:
                        # Extract value after =
                        val_parts = line_clean.split("=", 1)
                        val = val_parts[1].strip().strip('"').strip("'")
                        if len(val) > 5 and not any(p in val.lower() for p in ["your_", "placeholder", "dummy"]):
                            findings.append(AuditFinding(
                                file_path=file_path,
                                line_number=idx,
                                severity="HIGH",
                                category="Deploy Config",
                                message="Potential hardcoded secret found in Dockerfile ENV directive.",
                                remediation="Do not hardcode secrets in ENV variables inside Dockerfiles as they are baked into the image. Inject them at container startup.",
                                evidence="ENV ... = *****"
                            ))

                # Check for exposed high-risk ports
                if line_clean.startswith("EXPOSE"):
                    ports = line_clean.split()[1:]
                    for port in ports:
                        port_clean = port.strip()
                        if port_clean in ["22", "3389", "21", "23"]:
                            findings.append(AuditFinding(
                                file_path=file_path,
                                line_number=idx,
                                severity="HIGH",
                                category="Deploy Config",
                                message=f"Dangerous port {port_clean} is exposed in Dockerfile.",
                                remediation="Avoid exposing management ports like SSH (22) or RDP (3389) in application containers.",
                                evidence=line_clean
                            ))

            # If no USER was set, report running as root
            if not has_user:
                findings.append(AuditFinding(
                    file_path=file_path,
                    line_number=None,
                    severity="HIGH",
                    category="Deploy Config",
                    message="Dockerfile runs as 'root' user (no USER directive found).",
                    remediation="Add a non-root USER to the Dockerfile (e.g. 'RUN useradd -m appuser && USER appuser') to follow the principle of least privilege.",
                    evidence=""
                ))

        elif filename in ["docker-compose.yml", "docker-compose.yaml"]:
            # Basic static search for dangerous keys
            lines = content.splitlines()
            for idx, line in enumerate(lines, 1):
                line_clean = line.strip()
                
                # Check for privileged mode
                if "privileged:" in line_clean and "true" in line_clean.lower():
                    findings.append(AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity="HIGH",
                        category="Deploy Config",
                        message="Container running in privileged mode detected.",
                        remediation="Remove 'privileged: true'. Running containers with root host privileges compromises host security.",
                        evidence=line_clean
                    ))
                
                # Check for unsafe host mounts
                if "- /:" in line_clean or "- /var/run/docker.sock:" in line_clean:
                    findings.append(AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity="HIGH",
                        category="Deploy Config",
                        message="Insecure host path volume mount detected.",
                        remediation="Do not mount the root file system or the Docker socket (docker.sock) unless strictly necessary, as they permit container escape.",
                        evidence=line_clean
                    ))

        # 2. LLM Verification if enabled
        if self.llm_enabled and self.runner:
            verified_findings = []
            for finding in findings:
                try:
                    prompt = (
                        f"File: {finding.file_path}\n"
                        f"Line: {finding.line_number}\n"
                        f"Issue: {finding.message}\n"
                        f"Evidence: {finding.evidence}\n"
                        f"File Content Summary:\n{content[:4000]}"
                    )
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
                    verified_findings.append(finding)
                except Exception:
                    verified_findings.append(finding)
            return verified_findings

        return findings
