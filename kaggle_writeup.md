# 🛡️ TrustForge: Multi-Agent Safety Auditor for Vibe-Coded Applications

**Subtitle:** Auditing and Securing AI-Generated Codebases Prior to Production Deployments using Google's Agent Development Kit (ADK) and FastMCP.  
**Track:** Freestyle Track

---

## 💡 1. The Pitch: Problem & Solution

### The Problem: The Risks of "Vibe Coding"
The acceleration of software development through AI—often referred to as **Vibe Coding**—allows developers to generate complete codebases and build prototypes in minutes. However, conversational code generation frequently overlooks secure coding principles:
1. **API Key & Secret Leaks**: LLMs regularly insert hardcoded API tokens, encryption keys, and environment passwords directly into generated code files.
2. **Injection Vulnerabilities**: Conversational code generators often use string concatenation for shell commands and SQL queries, leading to Remote Code Execution (RCE) and SQL injection (SQLi).
3. **Hallucinated Package Dependencies**: Models frequently output imports for non-existent dependencies (e.g. `google-generativeai-helper-utils`) or insecure/outdated packages (e.g. `pycrypto`).
4. **Weak Documentation**: Generated README files often instruct users to hardcode secrets or skip safety steps.
5. **Insecure Docker Files**: Generated Dockerfiles default to root-user execution and open unsafe management ports (e.g. port 22 for SSH).

### The Solution: TrustForge Safety Auditor
**TrustForge** is a multi-agent pre-deployment safety auditor built to secure, inspect, and evaluate codebases prior to production. Co-designed with Google's **Agent Development Kit (ADK)**, TrustForge acts as a final gateway. It analyzes directories, flags vulnerabilities, verifies package registries, redacts credentials, and recommends remediations. 

TrustForge runs in three environments:
* **Command Line Interface (CLI)**: For local scripts and developer terminal workflows.
* **Model Context Protocol (MCP) Server**: Allowing IDE agents (like Cursor, Cline, Claude Desktop) to invoke audit scans dynamically.
* **Interactive Web Dashboard**: A visual single-page application built on FastAPI that renders radial grade circles, real-time agent timeline execution logs, and finding-inspection drawers.

---

## ⚙️ 2. Multi-Agent System Architecture

TrustForge distributes safety scans across a team of specialized ADK agents that collaborate under a main orchestrator:

```mermaid
graph TD
    TargetDir[Target Directory / File] --> Orchestrator[Orchestrator Agent]
    Orchestrator --> SecretAgent[SecretScanner Agent]
    Orchestrator --> CodeAgent[CodeSecurity Agent]
    Orchestrator --> DepAgent[DependencyAuditor Agent]
    Orchestrator --> DocAgent[DocQuality Agent]
    Orchestrator --> DeployAgent[DeployConfig Agent]
    
    SecretAgent --> Aggregator[Aggregator / Report compiler]
    CodeAgent --> Aggregator
    DepAgent --> Aggregator
    DocAgent --> Aggregator
    DeployAgent --> Aggregator
    
    Aggregator --> Output[Visual Dashboard / Markdown Report]
```

### The Specialized Agent Team

| Agent Name | Core Method | Target & Responsibility |
| :--- | :--- | :--- |
| **OrchestratorAgent** | Graph Orchestration | Walks codebase directories safely, routes contents to specific agents, aggregates findings, and calls Gemini to write strategic roadmaps. |
| **SecretScannerAgent** | Entropy + Regex + LLM | Analyzes code and documentation for hardcoded passwords, tokens, or cloud service keys, and redacts all secrets. |
| **CodeSecurityAgent** | AST Walk + LLM Check | Inspects code files (Python, Javascript) for shell executions, command injections, and unsafe functions like `eval`. |
| **DependencyAuditorAgent** | Package Registry + LLM | Verifies packages listed in `requirements.txt` against PyPI/NPM registries to catch hallucinated helpers. |
| **DocQualityAgent** | Structural Layout + LLM | Checks README files for required setup/installation guides and filters out instructions suggesting unsafe key placement. |
| **DeployConfigAgent** | Parser + LLM Review | Audits Dockerfiles, compose setups, and configurations for root execution and dangerous open ports. |

---

## 🎓 3. Demonstration of Course Concepts

TrustForge implements **six core concepts** covered during the *5-Day AI Agents Course*:

### 1. Agent / Multi-Agent System (ADK)
The agents are built using Google’s **Agent Development Kit (ADK)**. Scans combine static patterns (for fast, deterministic checks) with Gemini-powered agent validation (leveraging `gemini-2.5-flash` or `gemini-1.5-flash` to evaluate context and reduce false positives).

### 2. Model Context Protocol (MCP) Server
TrustForge implements the Model Context Protocol (MCP) using `FastMCP`. Connecting the server to IDE hosts allows user-facing coding assistants to run safety audits dynamically:
```json
"trustforge": {
  "command": "python",
  "args": ["-m", "trustforge.cli", "mcp"],
  "env": { "GEMINI_API_KEY": "..." }
}
```

### 3. Antigravity IDE Pair Programming
The interactive FastAPI Web Dashboard was co-created, styled, and debugged in collaboration with **Antigravity** (Google DeepMind's agentic AI coding assistant). Antigravity assisted in writing backend routes, designing layout styles, and adding robust state transitions.

### 4. Built-in Security Features
TrustForge ensures scan safety via:
* **Directory Traversal Protection**: Ensures canonical paths map strictly inside the target path.
* **Secret Redaction Pipeline**: Finds and redacts AWS, Gemini, OpenAI keys, and passwords before logging or saving findings.

### 5. Deployability
TrustForge is fully containerized. Its `Dockerfile` follows security best practices: it demotes container privileges to a non-root system user (`trustforge`) and prevents arbitrary root actions.

### 6. Agent Skills & Local Web Dashboard
The CLI defines the `trustforge scan` skill. To expand user accessibility, we built a visual local web dashboard (`trustforge web`) featuring:
* **Real-time timeline tracker**: Animates individual agent execution nodes (Orchestrator ➔ SecretScanner ➔ CodeSecurity ➔ DependencyAuditor ➔ DocQuality ➔ DeployConfig).
* **Concentric Grade Card**: Displays a letter grade (A to F) based on computed deduplications (Critical = 25 pts, High = 15 pts, Medium = 5 pts).
* **Details Inspection Drawer**: Slides open to reveal code evidence and step-by-step remediation plans.

---

## 🛠️ 4. Quickstart: Installation & Run Guide

### Prerequisites
* Python 3.10 or higher
* Gemini API Key (optional, for LLM-based verification)

### Local Setup
1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd AI-Agent-Capstone-Porject
   ```
2. Activate your virtual environment and install dependencies:
   ```bash
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   pip install -e .
   ```
3. Set your API key in a `.env` file:
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   ```

### Running the App
* **Start Web Dashboard (Local Browser)**:
  ```powershell
  # Start the web server (runs default on port 8000)
  python -X utf8 -m trustforge.cli web
  ```
  Open `http://127.0.0.1:8000` in your web browser.
* **Run CLI Audits**:
  ```bash
  trustforge scan ./test_vulnerable_app
  ```
* **Run MCP Server**:
  ```bash
  trustforge mcp
  ```

---

## 📈 5. Project Journey & Key Lessons

1. **Static vs. Agent Hybrid Power**: Relying purely on static rules (regex/AST) flags syntax but misses context. Adding Gemini-based ADK agents reduced false-positive warnings (e.g. identifying actual command injections vs. safe configuration settings).
2. **Secure Containers**: Building a containerized version of TrustForge highlighted the necessity of non-root execution. Demoting privileges inside our Dockerfile ensures that scanning a workspace cannot compromise the host system.
3. **Bringing CLI Tools to the Web**: Transitioning from a plain terminal output to a glassmorphic dashboard taught us the value of state visualization. Watching the agent timeline light up node-by-node gives developers immediate, visual feedback on what their agentic audit is doing.
