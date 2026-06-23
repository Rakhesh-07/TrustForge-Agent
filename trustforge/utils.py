import os
import re

def is_safe_path(base_dir: str, path: str, follow_symlinks: bool = True) -> bool:
    """
    Prevents path traversal by ensuring the target path is strictly within base_dir.
    """
    if follow_symlinks:
        matchpath = os.path.realpath(path)
        base = os.path.realpath(base_dir)
    else:
        matchpath = os.path.abspath(path)
        base = os.path.abspath(base_dir)
    return base == matchpath or matchpath.startswith(base + os.sep)

def redact_secrets(text: str) -> str:
    """
    Redacts commonly found API keys and secrets from output logs and reports.
    """
    # Gemini API key: AIzaSy...
    text = re.sub(r'AIzaSy[A-Za-z0-9-_]{30,40}', 'AIzaSy*******************************', text)
    # OpenAI API key: sk-proj-... or sk-...
    text = re.sub(r'sk-[A-Za-z0-9]{32,}', 'sk-**********************************', text)
    text = re.sub(r'sk-proj-[A-Za-z0-9-_]{40,}', 'sk-proj-**********************************', text)
    # Generic password assignments or client secrets
    text = re.sub(r'(?i)(password|secret|passwd|token|key)\s*=\s*[\'"][^\'"]+[\'"]', r'\1 = "********"', text)
    return text

def calculate_severity_color(severity: str) -> str:
    """
    Returns the rich style color for a severity level.
    """
    severity = severity.upper()
    if severity == "CRITICAL":
        return "red bold"
    elif severity == "HIGH":
        return "red"
    elif severity == "MEDIUM":
        return "yellow"
    elif severity == "LOW":
        return "blue"
    else:
        return "white"
