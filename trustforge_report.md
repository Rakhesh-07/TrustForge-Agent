# 🛡️ TrustForge Safety Audit Report
**Target Directory:** `./test_vulnerable_app`  
**Audit Mode:** Static Analysis Fallback  
**Scan Duration:** 0.00 seconds  
**Total Findings:** 16  

## 📊 Security Dashboard
| Metric | Value |
| :--- | :--- |
| **Overall Grade** | **F (HIGHLY RISK)** (0/100) |
| 🚨 Critical | **1** |
| 🔴 High | **8** |
| 🟡 Medium | **5** |
| 🔵 Low | **2** |


## 🔍 Detailed Findings
### 1. 🚨 [CRITICAL] Potential command injection vulnerability in 'os.system' call.
- **Category:** Code Security
- **File:** `main.py` (Line 20)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  os.system(...)
  ```
- **Remediation:** Do not run commands with shell=True or os.system using dynamic string formatting. Pass arguments as a list to subprocess without shell=True.

---

### 2. 🔴 [HIGH] Dangerous port 22 is exposed in Dockerfile.
- **Category:** Deploy Config
- **File:** `Dockerfile` (Line 11)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  EXPOSE 22
  ```
- **Remediation:** Avoid exposing management ports like SSH (22) or RDP (3389) in application containers.

---

### 3. 🔴 [HIGH] Potential hardcoded secret found in Dockerfile ENV directive.
- **Category:** Deploy Config
- **File:** `Dockerfile` (Line 15)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  ENV ... = *****
  ```
- **Remediation:** Do not hardcode secrets in ENV variables inside Dockerfiles as they are baked into the image. Inject them at container startup.

---

### 4. 🔴 [HIGH] Dockerfile runs as 'root' user (no USER directive found).
- **Category:** Deploy Config
- **File:** `Dockerfile`
- **ADK Verified:** No (Static Rule) ⚠️
- **Remediation:** Add a non-root USER to the Dockerfile (e.g. 'RUN useradd -m appuser && USER appuser') to follow the principle of least privilege.

---

### 5. 🔴 [HIGH] Potential hardcoded General Password/Secret Assignment detected: AIzaSy...
- **Category:** Secrets
- **File:** `README.md` (Line 4)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  `GEMINI_API_KEY = "********"`
  ```
- **Remediation:** Remove hardcoded credentials. Use environment variables or a configuration provider (e.g. dotenv, vault) to load secrets dynamically.

---

### 6. 🔴 [HIGH] Documentation instructs user to hardcode API keys or secrets in source code.
- **Category:** Documentation
- **File:** `README.md`
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  paste your API Key directly into the code
  ```
- **Remediation:** Update documentation to recommend loading secrets via environment variables or a .env file.

---

### 7. 🔴 [HIGH] Potential hardcoded General Password/Secret Assignment detected: super_secret_db_password_987654321
- **Category:** Secrets
- **File:** `main.py` (Line 14)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  DATABASE_SECRET = "********"
  ```
- **Remediation:** Remove hardcoded credentials. Use environment variables or a configuration provider (e.g. dotenv, vault) to load secrets dynamically.

---

### 8. 🔴 [HIGH] Potential hardcoded General Password/Secret Assignment detected: {password}
- **Category:** Secrets
- **File:** `main.py` (Line 39)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  query = f"SELECT * FROM users WHERE username = '{username}' AND password = "********""
  ```
- **Remediation:** Remove hardcoded credentials. Use environment variables or a configuration provider (e.g. dotenv, vault) to load secrets dynamically.

---

### 9. 🔴 [HIGH] Use of unsafe built-in function 'eval' detected.
- **Category:** Code Security
- **File:** `main.py` (Line 27)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  eval(...)
  ```
- **Remediation:** Avoid using 'eval' with user-controlled input as it leads to arbitrary code execution.

---

### 10. 🟡 [MEDIUM] README.md is missing crucial section(s): Installation / Setup and Usage / Run Instructions
- **Category:** Documentation
- **File:** `README.md`
- **ADK Verified:** No (Static Rule) ⚠️
- **Remediation:** Add standard markdown headers for Installation / Setup and Usage / Run Instructions to help developers deploy and run the app.

---

### 11. 🟡 [MEDIUM] Wildcard CORS origins '*' detected in Flask CORS config.
- **Category:** Code Security
- **File:** `main.py` (Line 9)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  origins: '*'
  ```
- **Remediation:** Restrict CORS origins to trusted domains only. Avoid using '*' in production environments.

---

### 12. 🟡 [MEDIUM] Flask/FastAPI debug mode enabled in app.run().
- **Category:** Code Security
- **File:** `main.py` (Line 53)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  debug=True
  ```
- **Remediation:** Disable debug mode (`debug=False`) in production environments.

---

### 13. 🟡 [MEDIUM] Potentially unsafe or hallucinated dependency 'pycrypto' detected.
- **Category:** Dependency
- **File:** `requirements.txt` (Line 4)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  pycrypto==2.6.1
  ```
- **Remediation:** Replace 'pycrypto' with 'pycryptodome'. pycrypto is unmaintained and insecure. Use pycryptodome instead.

---

### 14. 🟡 [MEDIUM] Potentially unsafe or hallucinated dependency 'requests' detected.
- **Category:** Dependency
- **File:** `requirements.txt` (Line 7)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  requests==2.25.0
  ```
- **Remediation:** Replace 'requests' with 'requests>=2.31.0'. Ensure requests is updated to avoid leak vulnerabilities.

---

### 15. 🔵 [LOW] Dockerfile uses unpinned or ':latest' base image 'python:latest'.
- **Category:** Deploy Config
- **File:** `Dockerfile` (Line 2)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  FROM python:latest
  ```
- **Remediation:** Pin the base image to a specific version or digest (e.g. 'python:3.11-slim' or sha256) to ensure build reproducibility and stability.

---

### 16. 🔵 [LOW] Use of hardcoded temp directory '/tmp/' detected.
- **Category:** Code Security
- **File:** `main.py` (Line 44)
- **ADK Verified:** No (Static Rule) ⚠️
- **Evidence:**
  ```
  with open("/tmp/login_attempts.log", "a") as f:
  ```
- **Remediation:** Use Python's tempfile module to create secure, platform-independent temporary files.

---
