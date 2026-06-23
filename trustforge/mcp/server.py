import os
from mcp.server.fastmcp import FastMCP
from trustforge.agents.orchestrator import Orchestrator

# Create FastMCP server instance
mcp = FastMCP("TrustForge")

@mcp.tool()
def audit_codebase(target_path: str) -> str:
    """
    Runs a full multi-agent safety audit on a target directory path.
    Analyzes secrets, code security, dependencies, readme docs, and deploy configurations.
    Returns a comprehensive markdown security report.
    """
    if not os.path.exists(target_path):
        return f"Error: Target path '{target_path}' does not exist."
    if not os.path.isdir(target_path):
        return f"Error: Target path '{target_path}' is not a directory. Use scan_file for single files."
        
    orchestrator = Orchestrator()
    report = orchestrator.scan_directory(target_path)
    return orchestrator.generate_markdown_report(report)

@mcp.tool()
def scan_file(file_path: str, content: str) -> str:
    """
    Runs a security scan on a single file using specialized auditors.
    Useful for checking code blocks or single scripts during active development.
    """
    orchestrator = Orchestrator()
    findings = []
    
    # Identify category by file extension/name
    filename = os.path.basename(file_path).lower()
    
    findings.extend(orchestrator.secret_scanner.scan_file(file_path, content))
    findings.extend(orchestrator.code_auditor.scan_file(file_path, content))
    
    if filename in ["requirements.txt", "package.json"]:
        findings.extend(orchestrator.dep_auditor.scan_file(file_path, content))
    if filename == "readme.md":
        findings.extend(orchestrator.doc_auditor.scan_file(file_path, content))
    if filename in ["dockerfile", "docker-compose.yml", "docker-compose.yaml"]:
        findings.extend(orchestrator.deploy_auditor.scan_file(file_path, content))
        
    if not findings:
        return f"🎉 No safety issues detected in `{file_path}`!"
        
    # Format single file report
    md = [f"### 🔍 Scan Results for `{file_path}`", f"Total Findings: {len(findings)}\n"]
    for idx, f in enumerate(findings, 1):
        sev_icon = "🚨" if f.severity == "CRITICAL" else "🔴" if f.severity == "HIGH" else "🟡" if f.severity == "MEDIUM" else "🔵"
        md.append(f"#### {idx}. {sev_icon} [{f.severity}] {f.message}")
        md.append(f"- **Category:** {f.category}")
        if f.line_number:
            md.append(f"- **Line:** {f.line_number}")
        if f.evidence:
            md.append(f"- **Evidence:** `{f.evidence}`")
        md.append(f"- **Remediation:** {f.remediation}\n")
        
    return "\n".join(md)

def run_server():
    """
    Runs the MCP server over standard input/output (stdio).
    """
    mcp.run()
