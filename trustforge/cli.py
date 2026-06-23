import os
import sys
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from trustforge.agents.orchestrator import Orchestrator
from trustforge.config import is_llm_available
from trustforge.mcp.server import run_server
from trustforge.utils import calculate_severity_color

console = Console()

@click.group()
def main():
    """🛡️ TrustForge: Multi-Agent Safety Auditor for Vibe-Coded Apps."""
    pass

@main.command()
@click.argument("target_path", type=click.Path(exists=True, file_okay=True, dir_okay=True))
@click.option("-o", "--output", default="trustforge_report.md", help="Path to save the markdown report.")
@click.option("--no-llm", is_flag=True, help="Disable LLM-based audit verification (use static rules only).")
def scan(target_path, output, no_llm):
    """Scan a codebase directory or a single file for security vulnerabilities."""
    
    # Check if target is a file or directory
    is_dir = os.path.isdir(target_path)
    
    console.print(Panel.fit(
        "[bold green]🛡️ TrustForge Safety Audit[/bold green]\n"
        f"Scanning: [cyan]{target_path}[/cyan]\n"
        f"Target type: {'Directory' if is_dir else 'File'}",
        title="Start Scan"
    ))
    
    # Override LLM availability if explicitly disabled
    if no_llm:
        os.environ["GEMINI_API_KEY"] = ""
        
    llm_status = "LLM Hybrid (ADK Verified)" if is_llm_available() else "Static Analysis Only (No API Key)"
    console.print(f"[bold]Audit Mode:[/bold] {llm_status}\n")
    
    orchestrator = Orchestrator()
    
    if is_dir:
        with console.status("[bold green]Running specialized agents...") as status:
            report = orchestrator.scan_directory(target_path)
        
        # Display summary dashboard
        findings = report.findings
        total = len(findings)
        
        # Count severities
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            
        table = Table(title="Audit Findings Summary")
        table.add_column("Severity", justify="left", style="bold")
        table.add_column("Count", justify="right")
        table.add_column("Status", justify="left")
        
        table.add_row(Text("🚨 Critical", style="red bold"), str(sev_counts["CRITICAL"]), "Needs Immediate Action")
        table.add_row(Text("🔴 High", style="red"), str(sev_counts["HIGH"]), "Fix before deployment")
        table.add_row(Text("🟡 Medium", style="yellow"), str(sev_counts["MEDIUM"]), "Address in next release")
        table.add_row(Text("🔵 Low", style="blue"), str(sev_counts["LOW"]), "Incorporate best practices")
        
        console.print(table)
        console.print(f"\n[bold]Total Vulnerabilities Found:[/bold] {total}")
        console.print(f"[bold]Scan Duration:[/bold] {report.scan_duration:.2f} seconds\n")
        
        if total > 0:
            # Print detailed table of findings
            detail_table = Table(title="Detailed Findings")
            detail_table.add_column("#", justify="center")
            detail_table.add_column("File", justify="left")
            detail_table.add_column("Category", justify="left")
            detail_table.add_column("Severity", justify="center")
            detail_table.add_column("Message", justify="left")
            detail_table.add_column("Agent Verified", justify="center")
            
            # Sort findings
            severity_priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            sorted_findings = sorted(findings, key=lambda f: (severity_priority.get(f.severity, 4), f.file_path))
            
            for idx, f in enumerate(sorted_findings, 1):
                sev_color = calculate_severity_color(f.severity)
                loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
                verified_str = "[green]Yes ✅[/green]" if f.agent_verified else "[yellow]No (Static) ⚠️[/yellow]"
                detail_table.add_row(
                    str(idx),
                    loc,
                    f.category,
                    Text(f.severity, style=sev_color),
                    f.message,
                    verified_str
                )
            console.print(detail_table)
            
            # Generate markdown report
            report_content = orchestrator.generate_markdown_report(report)
            try:
                with open(output, "w", encoding="utf-8") as f:
                    f.write(report_content)
                console.print(f"\n[bold green]Success:[/bold green] Comprehensive report saved to [cyan]{output}[/cyan]")
            except Exception as e:
                console.print(f"\n[bold red]Error saving report:[/bold red] {e}")
        else:
            console.print("[bold green]🎉 Zero issues found! The codebase matches all safety requirements.[/bold green]")
            
    else:
        # Single file scan
        try:
            with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            console.print(f"[bold red]Error reading file {target_path}:[/bold red] {e}")
            sys.exit(1)
            
        with console.status("[bold green]Scanning file...") as status:
            from trustforge.mcp.server import scan_file
            report_str = scan_file(target_path, content)
            
        console.print("\n" + report_str)

@main.command()
def mcp():
    """Start the TrustForge Model Context Protocol (MCP) server."""
    console.print("[bold green]Starting TrustForge MCP Server over stdio...[/bold green]")
    console.print("This server is ready for connection from Cursor, Cline, Claude Desktop, etc.")
    try:
        run_server()
    except KeyboardInterrupt:
        console.print("\n[yellow]MCP Server stopped by user.[/yellow]")

@main.command()
@click.option("-p", "--port", default=8000, help="Port to run the web server on.")
@click.option("-h", "--host", default="127.0.0.1", help="Host to run the web server on.")
def web(host, port):
    """Start the TrustForge Web Dashboard in your local browser."""
    import uvicorn
    console.print(Panel.fit(
        "[bold green]🛡️ TrustForge Web Dashboard[/bold green]\n"
        f"Server is running at: [cyan]http://{host}:{port}[/cyan]",
        title="Web Server"
    ))
    try:
        uvicorn.run("trustforge.web.app:app", host=host, port=port, reload=False)
    except KeyboardInterrupt:
        console.print("\n[yellow]Web Server stopped by user.[/yellow]")

if __name__ == "__main__":
    main()

