import pytest
from trustforge.agents.secret_scanner import SecretScanner
from trustforge.agents.code_security import CodeSecurityAuditor
from trustforge.agents.dependency_auditor import DependencyAuditor
from trustforge.agents.doc_quality import DocQualityAuditor
from trustforge.agents.deploy_config import DeployConfigAuditor
from trustforge.utils import redact_secrets, is_safe_path

def test_secret_redaction():
    text = "API Key is AIzaSyD_RealGeminiKeyNonEmptyValue987"
    redacted = redact_secrets(text)
    assert "AIzaSy*******************************" in redacted
    assert "RealGeminiKey" not in redacted

def test_path_safety():
    assert is_safe_path("d:/Projects", "d:/Projects/AI-Agent-Capstone-Porject") is True
    # Test path traversal prevention
    assert is_safe_path("d:/Projects/AI-Agent-Capstone-Porject", "d:/Projects/AI-Agent-Capstone-Porject/../other") is False

def test_secret_scanner():
    scanner = SecretScanner()
    scanner.llm_enabled = False  # Disable LLM for unit tests
    
    code = "API_KEY = \"AIzaSyD_RealGeminiKeyNonEmptyValue987\""
    findings = scanner.scan_file("test.py", code)
    
    assert len(findings) >= 1
    assert any(f.category == "Secrets" for f in findings)
    assert findings[0].category == "Secrets"
    assert findings[0].severity == "CRITICAL"
    assert "AIzaSy*******************************" in findings[0].message

def test_code_security_auditor():
    auditor = CodeSecurityAuditor()
    auditor.llm_enabled = False
    
    # 1. Command Injection
    code_cmd = "import os\nos.system('ping ' + user_input)"
    findings = auditor.scan_file("test.py", code_cmd)
    assert any(f.severity == "CRITICAL" and "command injection" in f.message.lower() for f in findings)
    
    # 2. Eval
    code_eval = "eval(user_data)"
    findings = auditor.scan_file("test.py", code_eval)
    assert any(f.severity == "HIGH" and "eval" in f.message.lower() for f in findings)

    # 3. SQL Injection
    code_sql = "cursor.execute('SELECT * FROM users WHERE name = ' + name)"
    findings = auditor.scan_file("test.py", code_sql)
    assert any(f.severity == "HIGH" and "sql injection" in f.message.lower() for f in findings)

def test_dependency_auditor():
    auditor = DependencyAuditor()
    auditor.llm_enabled = False
    
    reqs = "pycrypto==2.6.1\ngoogle-generativeai-helper-utils==0.1.0\nrequests==2.31.0"
    findings = auditor.scan_file("requirements.txt", reqs)
    
    assert len(findings) >= 2
    categories = [f.category for f in findings]
    assert all(c == "Dependency" for c in categories)
    messages = [f.message.lower() for f in findings]
    assert any("pycrypto" in m for m in messages)
    assert any("hallucinated" in m for m in messages)

def test_doc_quality_auditor():
    auditor = DocQualityAuditor()
    auditor.llm_enabled = False
    
    readme = "# Test App\nPaste your key: `AIzaSy...` in code."
    findings = auditor.scan_file("README.md", readme)
    
    assert len(findings) >= 1
    assert any("hardcode" in f.message.lower() for f in findings)

def test_deploy_config_auditor():
    auditor = DeployConfigAuditor()
    auditor.llm_enabled = False
    
    dockerfile = "FROM python\nEXPOSE 22\nCMD ['python', 'main.py']"
    findings = auditor.scan_file("Dockerfile", dockerfile)
    
    assert len(findings) >= 3
    messages = [f.message.lower() for f in findings]
    assert any("unpinned" in m for m in messages)
    assert any("port 22" in m for m in messages)
    assert any("root" in m for m in messages)
