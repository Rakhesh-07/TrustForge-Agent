import os
import time
from typing import List, Dict, Any
from trustforge.config import AuditFinding, AuditReport, is_llm_available
from trustforge.agents.secret_scanner import SecretScanner
from trustforge.agents.code_security import CodeSecurityAuditor
from trustforge.agents.dependency_auditor import DependencyAuditor
from trustforge.agents.doc_quality import DocQualityAuditor
from trustforge.agents.deploy_config import DeployConfigAuditor
from trustforge.utils import is_safe_path, redact_secrets

IGNORE_DIRS = {".git", ".github", "__pycache__", "venv", "node_modules", ".agents", ".gemini", "dist", "build"}
IGNORE_FILES = {".env", ".gitignore", "package-lock.json"}

class Orchestrator:
    def __init__(self):
        self.secret_scanner = SecretScanner()
        self.code_auditor = CodeSecurityAuditor()
        self.dep_auditor = DependencyAuditor()
        self.doc_auditor = DocQualityAuditor()
        self.deploy_auditor = DeployConfigAuditor()
        self.llm_enabled = is_llm_available()

    def scan_directory(self, target_dir: str) -> AuditReport:
        start_time = time.time()
        report = AuditReport(target_path=target_dir, llm_enabled=self.llm_enabled)
        
        # Absolute path of the target directory
        abs_target = os.path.abspath(target_dir)
        
        # Walk directory
        for root, dirs, files in os.walk(abs_target):
            # Prune directories we want to ignore in-place
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            
            for file in files:
                if file in IGNORE_FILES:
                    continue
                    
                file_path = os.path.join(root, file)
                
                # Check path safety (prevent path traversal attacks)
                if not is_safe_path(abs_target, file_path):
                    continue
                    
                # Relative path for reporting readability
                rel_path = os.path.relpath(file_path, abs_target)
                
                # Try to read file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except Exception:
                    # Skip binary files or unreadable files
                    continue
                    
                # Run scans
                report.findings.extend(self.secret_scanner.scan_file(rel_path, content))
                report.findings.extend(self.code_auditor.scan_file(rel_path, content))
                report.findings.extend(self.dep_auditor.scan_file(rel_path, content))
                report.findings.extend(self.doc_auditor.scan_file(rel_path, content))
                report.findings.extend(self.deploy_auditor.scan_file(rel_path, content))
                
        report.scan_duration = time.time() - start_time
        return report

    def generate_markdown_report(self, report: AuditReport) -> str:
        findings = report.findings
        total_findings = len(findings)
        
        # Count severities
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            
        # Calculate grade
        score = 100 - (severity_counts["CRITICAL"] * 25 + severity_counts["HIGH"] * 15 + severity_counts["MEDIUM"] * 5)
        score = max(0, score)
        if score >= 90:
            grade = "A (SECURE)"
        elif score >= 75:
            grade = "B (MINOR ISSUES)"
        elif score >= 60:
            grade = "C (WARNING)"
        elif score >= 40:
            grade = "D (VULNERABLE)"
        else:
            grade = "F (HIGHLY RISK)"
            
        md = []
        md.append(f"# 🛡️ TrustForge Safety Audit Report")
        md.append(f"**Target Directory:** `{report.target_path}`  ")
        md.append(f"**Audit Mode:** {'LLM Hybrid (ADK Verified)' if report.llm_enabled else 'Static Analysis Fallback'}  ")
        md.append(f"**Scan Duration:** {report.scan_duration:.2f} seconds  ")
        md.append(f"**Total Findings:** {total_findings}  \n")
        
        md.append("## 📊 Security Dashboard")
        md.append("| Metric | Value |")
        md.append("| :--- | :--- |")
        md.append(f"| **Overall Grade** | **{grade}** ({score}/100) |")
        md.append(f"| 🚨 Critical | **{severity_counts['CRITICAL']}** |")
        md.append(f"| 🔴 High | **{severity_counts['HIGH']}** |")
        md.append(f"| 🟡 Medium | **{severity_counts['MEDIUM']}** |")
        md.append(f"| 🔵 Low | **{severity_counts['LOW']}** |")
        md.append("\n")
        
        if total_findings == 0:
            md.append("> 🎉 **No safety issues detected!** Your vibe-coded application satisfies all TrustForge safety standards.")
            return "\n".join(md)
            
        md.append("## 🔍 Detailed Findings")
        
        # Sort findings by severity priority
        severity_priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_findings = sorted(findings, key=lambda f: (severity_priority.get(f.severity, 4), f.file_path))
        
        for idx, finding in enumerate(sorted_findings, 1):
            sev_icon = "🚨" if finding.severity == "CRITICAL" else "🔴" if finding.severity == "HIGH" else "🟡" if finding.severity == "MEDIUM" else "🔵"
            md.append(f"### {idx}. {sev_icon} [{finding.severity}] {finding.message}")
            md.append(f"- **Category:** {finding.category}")
            md.append(f"- **File:** `{finding.file_path}`" + (f" (Line {finding.line_number})" if finding.line_number else ""))
            md.append(f"- **ADK Verified:** {'Yes ✅' if finding.agent_verified else 'No (Static Rule) ⚠️'}")
            
            if finding.evidence:
                md.append(f"- **Evidence:**\n  ```\n  {finding.evidence}\n  ```")
                
            md.append(f"- **Remediation:** {finding.remediation}")
            
            if finding.details:
                md.append(f"- **Agent Analysis:** *{finding.details}*")
                
            md.append("\n" + "---" + "\n")
            
        # Add a high-level executive summary if LLM is enabled and we have findings
        if report.llm_enabled and total_findings > 0:
            md.append("## 🧠 Executive Summary & Strategic Roadmap")
            try:
                # We can call an Orchestrator ADK Agent to write a summary
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                orchestrator_agent = Agent(
                    name="orchestrator_summary_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Security Orchestrator Agent. You will receive a summary of security "
                        "vulnerabilities found in a project. Draft a short, professional, and actionable 2-3 paragraph "
                        "executive summary explaining the risks of vibe coding and how the developer should prioritize "
                        "fixing these vulnerabilities."
                    )
                )
                runner = InMemoryRunner(agent=orchestrator_agent)
                
                summary_prompt = "Vulnerabilities summary:\n"
                for f in sorted_findings[:15]:  # Limit size to avoid too long prompt
                    summary_prompt += f"- [{f.severity}] {f.category} in {f.file_path}: {f.message}\n"
                    
                summary_response = runner.run(summary_prompt)
                md.append(summary_response)
            except Exception:
                md.append("*LLM-generated executive summary is currently unavailable. Review the detailed findings above to plan remediation.*")
                
        return "\n".join(md)
