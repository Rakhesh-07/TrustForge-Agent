import os
import ast
import re
import json
from typing import List
from trustforge.config import AuditFinding, is_llm_available
from trustforge.utils import redact_secrets

class PythonASTVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.findings = []

    def _is_dynamic_string(self, node: ast.AST) -> bool:
        """
        Helper to check if a node represents a string concatenation or formatting.
        """
        # String concatenation (e.g. var + "string")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return True
        # F-string (e.g. f"hello {var}")
        if isinstance(node, ast.JoinedStr):
            return True
        # String format (e.g. "hello {}".format(var))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "format":
                return True
        # Percent formatting (e.g. "hello %s" % var)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                return True
        return False

    def visit_Call(self, node: ast.Call):
        # 1. Check for eval and exec
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name in ["eval", "exec"]:
                self.findings.append(AuditFinding(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    severity="HIGH",
                    category="Code Security",
                    message=f"Use of unsafe built-in function '{func_name}' detected.",
                    remediation=f"Avoid using '{func_name}' with user-controlled input as it leads to arbitrary code execution.",
                    evidence=f"{func_name}(...)"
                ))

        # 2. Check for os.system or subprocess calls with dynamic string (Command Injection)
        is_subprocess = False
        func_name = ""
        
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "os" and node.func.attr == "system":
                is_subprocess = True
                func_name = "os.system"
            elif node.func.value.id == "subprocess" and node.func.attr in ["run", "Popen", "call", "check_output", "check_call"]:
                is_subprocess = True
                func_name = f"subprocess.{node.func.attr}"
        elif isinstance(node.func, ast.Name) and node.func.id in ["system", "Popen", "run", "call", "check_output"]:
            is_subprocess = True
            func_name = node.func.id

        if is_subprocess and node.args:
            first_arg = node.args[0]
            # Check if shell=True is passed as a keyword argument (for subprocess)
            has_shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    has_shell_true = True
            
            # If it's os.system, shell is implicitly True. If subprocess has shell=True, dynamic string is highly dangerous.
            if func_name == "os.system" or has_shell_true:
                if self._is_dynamic_string(first_arg):
                    self.findings.append(AuditFinding(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        severity="CRITICAL",
                        category="Code Security",
                        message=f"Potential command injection vulnerability in '{func_name}' call.",
                        remediation="Do not run commands with shell=True or os.system using dynamic string formatting. Pass arguments as a list to subprocess without shell=True.",
                        evidence=f"{func_name}(...)"
                    ))

        # 3. Check for SQL Injection (DB-API cursor.execute)
        if isinstance(node.func, ast.Attribute) and node.func.attr in ["execute", "executemany"]:
            if node.args:
                sql_arg = node.args[0]
                if self._is_dynamic_string(sql_arg):
                    # Check if the string contains SQL keywords (basic heuristic)
                    is_sql = False
                    if isinstance(sql_arg, ast.BinOp) or isinstance(sql_arg, ast.JoinedStr):
                        is_sql = True  # Conservative assumption for execute calls
                    
                    if is_sql:
                        self.findings.append(AuditFinding(
                            file_path=self.file_path,
                            line_number=node.lineno,
                            severity="HIGH",
                            category="Code Security",
                            message="Potential SQL injection detected via dynamic SQL query formatting.",
                            remediation="Use parameterized queries (e.g. 'execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\') instead of string formatting.",
                            evidence="cursor.execute(...)"
                        ))

        # 4. Check for insecure CORS configuration
        for kw in node.keywords:
            if kw.arg == "origins" and isinstance(kw.value, ast.Constant) and kw.value.value == "*":
                self.findings.append(AuditFinding(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    severity="MEDIUM",
                    category="Code Security",
                    message="Wildcard CORS origins '*' detected in resource config.",
                    remediation="Restrict CORS origins to trusted domains only. Avoid using '*' in production environments.",
                    evidence="origins='*'"
                ))
            # Flask CORS wildcard check
            if kw.arg == "resources":
                # e.g., CORS(app, resources={r"/*": {"origins": "*"}})
                # If there's a dictionary containing origins: *
                if isinstance(kw.value, ast.Dict):
                    for val in kw.value.values:
                        if isinstance(val, ast.Dict):
                            for k, v in zip(val.keys, val.values):
                                if isinstance(k, ast.Constant) and k.value == "origins":
                                    if isinstance(v, ast.Constant) and v.value == "*":
                                        self.findings.append(AuditFinding(
                                            file_path=self.file_path,
                                            line_number=node.lineno,
                                            severity="MEDIUM",
                                            category="Code Security",
                                            message="Wildcard CORS origins '*' detected in Flask CORS config.",
                                            remediation="Restrict CORS origins to trusted domains only. Avoid using '*' in production environments.",
                                            evidence="origins: '*'"
                                        ))

        # 5. Check for debug=True in app.run
        if isinstance(node.func, ast.Attribute) and node.func.attr == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.findings.append(AuditFinding(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        severity="MEDIUM",
                        category="Code Security",
                        message="Flask/FastAPI debug mode enabled in app.run().",
                        remediation="Disable debug mode (`debug=False`) in production environments.",
                        evidence="debug=True"
                    ))

        self.generic_visit(node)

class CodeSecurityAuditor:
    def __init__(self):
        self.llm_enabled = is_llm_available()
        self.agent = None
        self.runner = None
        
        if self.llm_enabled:
            try:
                from google.adk.agents import Agent
                from google.adk.runners import InMemoryRunner
                
                self.agent = Agent(
                    name="code_security_agent",
                    model="gemini-2.5-flash",
                    instruction=(
                        "You are the TrustForge Code Security Agent. Analyze the provided line of code, "
                        "context, and suspect vulnerability description. Determine if it represents a "
                        "valid security risk (command injection, SQL injection, RCE, insecure defaults) "
                        "or a false positive. Respond in JSON format with fields: "
                        "'is_vulnerability' (boolean), 'explanation' (string), and 'remediation' (string)."
                    )
                )
                self.runner = InMemoryRunner(agent=self.agent)
            except Exception:
                self.llm_enabled = False

    def scan_file(self, file_path: str, content: str) -> List[AuditFinding]:
        findings = []
        
        # 1. Parse AST for python files
        if file_path.endswith(".py"):
            try:
                tree = ast.parse(content, filename=file_path)
                visitor = PythonASTVisitor(file_path)
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except SyntaxError:
                # If there's a syntax error, we fallback to basic regex scans or skip AST
                pass

        # 2. Basic regex/text checks for python and js/ts files (e.g. hardcoded paths, dangerous commands)
        if file_path.endswith((".py", ".js", ".ts", ".html")):
            lines = content.splitlines()
            for idx, line in enumerate(lines, 1):
                # Search for direct shell execution or script inclusion in web templates
                if "innerHTML" in line and ("+" in line or "`" in line) and "user" in line:
                    findings.append(AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity="HIGH",
                        category="Code Security",
                        message="Potential Cross-Site Scripting (XSS) via dynamic innerHTML assignment.",
                        remediation="Use textContent or innerText instead of innerHTML to prevent execution of injected scripts.",
                        evidence=line.strip(),
                        agent_verified=False
                    ))
                
                # Check for temp file creation in unsafe directories
                if "/tmp/" in line and ("open(" in line or "write" in line):
                    findings.append(AuditFinding(
                        file_path=file_path,
                        line_number=idx,
                        severity="LOW",
                        category="Code Security",
                        message="Use of hardcoded temp directory '/tmp/' detected.",
                        remediation="Use Python's tempfile module to create secure, platform-independent temporary files.",
                        evidence=line.strip(),
                        agent_verified=False
                    ))

        # 3. If LLM is enabled, let the agent verify each finding
        if self.llm_enabled and self.runner:
            lines = content.splitlines()
            verified_findings = []
            for finding in findings:
                try:
                    # Provide context lines around the vulnerability line
                    line_idx = finding.line_number
                    context_start = max(1, line_idx - 3)
                    context_end = min(len(lines), line_idx + 3)
                    context_lines = []
                    for i in range(context_start, context_end + 1):
                        prefix = "-> " if i == line_idx else "   "
                        context_lines.append(f"{prefix}Line {i}: {lines[i-1]}")
                    
                    context_text = "\n".join(context_lines)
                    
                    prompt = (
                        f"File: {finding.file_path}\n"
                        f"Vulnerability Type: {finding.message}\n"
                        f"Target Line: {finding.line_number}\n"
                        f"Code Context:\n{context_text}\n"
                    )
                    
                    response = self.runner.run(prompt)
                    json_match = re.search(r'\{.*\}', response, re.DOTALL)
                    if json_match:
                        data = json.loads(json_match.group(0))
                        if not data.get("is_vulnerability", True):
                            # False positive, discard
                            continue
                        finding.agent_verified = True
                        finding.details = data.get("explanation", "")
                        if data.get("remediation"):
                            finding.remediation = data.get("remediation")
                    verified_findings.append(finding)
                except Exception:
                    # Keep static finding on LLM error
                    verified_findings.append(finding)
            return verified_findings
        
        return findings
