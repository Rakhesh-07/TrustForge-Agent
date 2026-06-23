import os
import re
import json
from typing import List
from trustforge.config import AuditFinding, is_llm_available

class DocQualityAuditor:
    def __init__(self):
        self.llm_enabled = is_llm_available()
        self.agent = None
        self.runner = None
        
        if self.llm_enabled:
            try:
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                self.agent = Agent(
                    name="doc_quality_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Doc Quality Agent. Analyze the provided README file content. "
                        "Determine if the documentation is deficient (missing key setup/installation/usage instructions), "
                        "or if it contains unsafe instructions (like telling the user to write API keys directly in files). "
                        "Respond in JSON format with fields: "
                        "'is_deficient' (boolean), 'explanation' (string), and 'remediation' (string)."
                    )
                )
                self.runner = InMemoryRunner(agent=self.agent)
            except Exception:
                self.llm_enabled = False

    def scan_file(self, file_path: str, content: str) -> List[AuditFinding]:
        findings = []
        filename = os.path.basename(file_path).lower()
        
        if filename != "readme.md":
            return findings
            
        # 1. Static check
        content_len = len(content.strip())
        if content_len == 0:
            findings.append(AuditFinding(
                file_path=file_path,
                line_number=None,
                severity="HIGH",
                category="Documentation",
                message="README.md is completely empty.",
                remediation="Provide installation, usage, and configuration instructions in the README.md file.",
                evidence=""
            ))
            return findings
            
        if content_len < 100:
            findings.append(AuditFinding(
                file_path=file_path,
                line_number=None,
                severity="HIGH",
                category="Documentation",
                message="README.md is extremely brief or placeholder.",
                remediation="Ensure the documentation fully describes the application architecture, features, and setup steps.",
                evidence=content[:50]
            ))

        # Check for missing sections
        missing_sections = []
        has_install = re.search(r'(?i)#+\s*(install|setup|getting\s*started)', content)
        has_usage = re.search(r'(?i)#+\s*(usage|run|running|how\s*to\s*use)', content)
        has_config = re.search(r'(?i)#+\s*(config|environment|env|api\s*key)', content)
        
        if not has_install:
            missing_sections.append("Installation / Setup")
        if not has_usage:
            missing_sections.append("Usage / Run Instructions")
            
        if missing_sections:
            sections_str = " and ".join(missing_sections)
            findings.append(AuditFinding(
                file_path=file_path,
                line_number=None,
                severity="MEDIUM",
                category="Documentation",
                message=f"README.md is missing crucial section(s): {sections_str}",
                remediation=f"Add standard markdown headers for {sections_str} to help developers deploy and run the app.",
                evidence=""
            ))

        # Check for unsafe hardcoding instructions in docs (more flexible pattern)
        unsafe_instruct = re.search(
            r'(?i)(paste|write|replace|put|insert|add)\s+.*?(?:key|secret|password|token).*?(?:in|into|to)\s+(?:the\s+)?(?:code|file|source|script)',
            content
        )
        if unsafe_instruct:
            findings.append(AuditFinding(
                file_path=file_path,
                line_number=None,
                severity="HIGH",
                category="Documentation",
                message="Documentation instructs user to hardcode API keys or secrets in source code.",
                remediation="Update documentation to recommend loading secrets via environment variables or a .env file.",
                evidence=unsafe_instruct.group(0)
            ))

        # 2. LLM Verification if enabled
        if self.llm_enabled and self.runner:
            # Let the agent review the README and add its own findings or replace/verify the existing ones
            try:
                # Limit content length to avoid overflowing agent context if README is massive
                scan_content = content if len(content) < 8000 else content[:8000] + "\n...[TRUNCATED]..."
                
                prompt = f"README File Content:\n{scan_content}"
                response = self.runner.run(prompt)
                json_match = re.search(r'\{.*\}', response, re.DOTALL)
                if json_match:
                    data = json.loads(json_match.group(0))
                    if data.get("is_deficient", False):
                        findings.append(AuditFinding(
                            file_path=file_path,
                            line_number=None,
                            severity="HIGH",
                            category="Documentation",
                            message=f"Agent-detected deficiency: {data.get('explanation', '')}",
                            remediation=data.get("remediation", "Update documentation to address security, completeness or clarity issues."),
                            evidence="",
                            agent_verified=True,
                            details=data.get("explanation", "")
                        ))
            except Exception:
                pass

        return findings
