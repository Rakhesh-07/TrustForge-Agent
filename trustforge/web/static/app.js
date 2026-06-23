// ==========================================================================
// TrustForge Web Dashboard JavaScript logic
// ==========================================================================

document.addEventListener("DOMContentLoaded", () => {
    // State Variables
    let currentFindings = [];
    let currentReport = "";
    let activeFilter = "ALL";
    let searchQuery = "";
    let animationInterval = null;

    // Elements
    const scanForm = document.getElementById("scan-form");
    const targetPathInput = document.getElementById("target-path");
    const useLlmCheckbox = document.getElementById("use-llm");
    const startScanBtn = document.getElementById("start-scan-btn");
    const btnLoader = startScanBtn.querySelector(".btn-loader");
    const btnText = startScanBtn.querySelector(".btn-text");

    const welcomeState = document.getElementById("welcome-state");
    const scanningState = document.getElementById("scanning-state");
    const resultsState = document.getElementById("results-state");
    const scanningProgressMsg = document.getElementById("scanning-progress-msg");

    // Timeline nodes
    const agentNodes = {
        orchestrator: document.getElementById("agent-orchestrator"),
        secret: document.getElementById("agent-secret"),
        code: document.getElementById("agent-code"),
        dep: document.getElementById("agent-dep"),
        doc: document.getElementById("agent-doc"),
        deploy: document.getElementById("agent-deploy")
    };

    // Dashboard elements
    const gradeCircle = document.getElementById("grade-circle");
    const gradeLetter = document.getElementById("grade-letter");
    const gradeScore = document.getElementById("grade-score");
    const gradeDesc = document.getElementById("grade-desc");
    const statTime = document.getElementById("stat-time");
    const statVulnerabilities = document.getElementById("stat-vulnerabilities");
    const statMode = document.getElementById("stat-mode");

    const countCritical = document.getElementById("count-critical");
    const countHigh = document.getElementById("count-high");
    const countMedium = document.getElementById("count-medium");
    const countLow = document.getElementById("count-low");

    // Tabs
    const tabBtns = document.querySelectorAll(".tab-btn");
    const tabContents = document.querySelectorAll(".tab-content");

    // Findings and Filters
    const findingsListWrapper = document.getElementById("findings-list-wrapper");
    const findingsEmptyMsg = document.getElementById("findings-empty-msg");
    const findingSearch = document.getElementById("finding-search");
    const filterBtns = document.querySelectorAll(".filter-btn");

    // Markdown Report
    const rawMarkdownContent = document.getElementById("raw-markdown-content");
    const copyReportBtn = document.getElementById("copy-report-btn");

    // Drawer
    const drawerOverlay = document.getElementById("drawer-overlay");
    const detailsDrawer = document.getElementById("details-drawer");
    const drawerContentBody = document.getElementById("drawer-content-body");
    const closeDrawerBtn = document.getElementById("close-drawer-btn");

    // History & Quick Access
    const historyList = document.getElementById("history-list");
    const quickScanBtns = document.querySelectorAll(".quick-link-btn");
    const workspacePathVal = document.getElementById("workspace-path");
    const llmStatusVal = document.getElementById("llm-status");
    const statusDot = document.getElementById("status-dot");

    // --- Initialize ---
    loadSystemStatus();
    loadScanHistory();

    // --- System Status Hook ---
    async function loadSystemStatus() {
        try {
            const res = await fetch("/api/status");
            if (!res.ok) throw new Error("Status check failed");
            const data = await res.json();
            
            workspacePathVal.textContent = data.workspace_dir || "Unknown";
            workspacePathVal.title = data.workspace_dir;
            
            if (data.llm_available) {
                llmStatusVal.textContent = "Enabled (Gemini Active)";
                statusDot.className = "status-dot green";
            } else {
                llmStatusVal.textContent = "Disabled (Static-only)";
                statusDot.className = "status-dot yellow";
            }
        } catch (err) {
            console.error("Error fetching status:", err);
            workspacePathVal.textContent = "Connection Error";
            llmStatusVal.textContent = "Offline";
            statusDot.className = "status-dot yellow";
        }
    }

    // --- History & Bookmarks ---
    function loadScanHistory() {
        try {
            const history = JSON.parse(localStorage.getItem("trustforge_history") || "[]");
            historyList.innerHTML = "";
            
            if (history.length === 0) {
                historyList.innerHTML = '<li class="history-empty">No recent scans found</li>';
                return;
            }

            history.forEach(path => {
                const li = document.createElement("li");
                li.className = "history-item";
                li.innerHTML = `
                    <span class="history-item-path" title="${path}">${path}</span>
                    <span class="history-item-arrow">→</span>
                `;
                li.addEventListener("click", () => {
                    targetPathInput.value = path;
                });
                historyList.appendChild(li);
            });
        } catch (e) {
            console.error("Failed to load scan history:", e);
            historyList.innerHTML = '<li class="history-empty">No recent scans found</li>';
        }
    }

    function saveToHistory(path) {
        try {
            let history = JSON.parse(localStorage.getItem("trustforge_history") || "[]");
            // Remove duplicate if exists
            history = history.filter(p => p !== path);
            // Add to front
            history.unshift(path);
            // Limit to 5 items
            if (history.length > 5) history.pop();
            
            localStorage.setItem("trustforge_history", JSON.stringify(history));
            loadScanHistory();
        } catch (e) {
            console.error("Failed to save to history:", e);
        }
    }

    // Handle Quick Scan links
    quickScanBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            const path = btn.getAttribute("data-path");
            targetPathInput.value = path;
        });
    });

    // --- Tab Switching ---
    tabBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            tabBtns.forEach(b => b.classList.remove("active"));
            tabContents.forEach(c => c.classList.remove("active"));

            btn.classList.add("active");
            const tabId = btn.getAttribute("data-tab");
            document.getElementById(tabId).classList.add("active");
        });
    });

    // --- Simulated Agent Timeline Animation ---
    function startTimelineAnimation() {
        // Reset all nodes
        Object.keys(agentNodes).forEach(key => {
            const node = agentNodes[key];
            node.className = "agent-node";
            node.querySelector(".pulse-indicator").className = "pulse-indicator pending";
        });

        const sequence = [
            { key: "orchestrator", msg: "🤖 Orchestrator coordinating file scanners...", delay: 0 },
            { key: "secret", msg: "🔑 SecretScanner looking for hardcoded API keys & secrets...", delay: 800 },
            { key: "code", msg: "💻 CodeSecurity auditing code for AST injections...", delay: 1800 },
            { key: "dep", msg: "📦 DependencyAuditor checking package registries...", delay: 2800 },
            { key: "doc", msg: "📝 DocQuality inspecting README setup steps...", delay: 3800 },
            { key: "deploy", msg: "🐳 DeployConfig scanning container configs & ports...", delay: 4800 }
        ];

        let currentIndex = 0;

        function runStep() {
            if (currentIndex >= sequence.length) return;
            
            const step = sequence[currentIndex];
            scanningProgressMsg.textContent = step.msg;
            
            // Set current node to active/running
            const activeNode = agentNodes[step.key];
            activeNode.classList.add("active");
            activeNode.querySelector(".pulse-indicator").className = "pulse-indicator running";

            // Mark previous node as completed
            if (currentIndex > 0) {
                const prevStep = sequence[currentIndex - 1];
                const prevNode = agentNodes[prevStep.key];
                prevNode.classList.remove("active");
                prevNode.classList.add("completed");
                prevNode.querySelector(".pulse-indicator").className = "pulse-indicator success";
            }

            currentIndex++;
        }

        runStep();
        
        // Schedule next steps
        const timers = [];
        for (let i = 1; i < sequence.length; i++) {
            const t = setTimeout(() => {
                runStep();
            }, sequence[i].delay);
            timers.push(t);
        }

        // Store clean up function
        animationInterval = {
            stop: () => {
                timers.forEach(clearTimeout);
                // Mark all as completed
                Object.keys(agentNodes).forEach(key => {
                    const node = agentNodes[key];
                    node.className = "agent-node completed";
                    node.querySelector(".pulse-indicator").className = "pulse-indicator success";
                });
            }
        };
    }

    // --- Audit Scan Submission ---
    scanForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        
        const targetPath = targetPathInput.value.trim();
        const useLlm = useLlmCheckbox.checked;

        if (!targetPath) return;

        // Button Loading State
        startScanBtn.disabled = true;
        btnLoader.classList.remove("hidden");
        btnText.textContent = "Auditing...";

        // View Transition
        welcomeState.classList.add("hidden");
        resultsState.classList.add("hidden");
        scanningState.classList.remove("hidden");

        // Start animation
        startTimelineAnimation();

        try {
            const res = await fetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    target_path: targetPath,
                    no_llm: !useLlm
                })
            });

            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || "Scan request failed");
            }

            const data = await res.json();
            
            // Success: Clean up animation and save path
            if (animationInterval) animationInterval.stop();
            saveToHistory(targetPath);

            // Wait a small moment to let the user see the agents complete
            setTimeout(() => {
                try {
                    currentFindings = data.findings || [];
                    currentReport = data.markdown_report || "";
                    
                    renderResults(data);
                    
                    scanningState.classList.add("hidden");
                    resultsState.classList.remove("hidden");
                } catch (renderErr) {
                    console.error("Error rendering scan results:", renderErr);
                    alert(`Error displaying results: ${renderErr.message}`);
                    scanningState.classList.add("hidden");
                    welcomeState.classList.remove("hidden");
                } finally {
                    // Reset button
                    startScanBtn.disabled = false;
                    btnLoader.classList.add("hidden");
                    btnText.textContent = "Initiate Security Audit";
                }
            }, 800);

        } catch (err) {
            console.error("Scan Error:", err);
            alert(`Scan Error: ${err.message}`);
            
            // Fallback back to welcome screen
            scanningState.classList.add("hidden");
            welcomeState.classList.remove("hidden");
            
            startScanBtn.disabled = false;
            btnLoader.classList.add("hidden");
            btnText.textContent = "Initiate Security Audit";
        }
    });

    // --- Render Findings & Metrics ---
    function renderResults(data) {
        // 1. Calculate Grade and Score
        const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
        data.findings.forEach(f => {
            const sev = f.severity.toUpperCase();
            if (counts.hasOwnProperty(sev)) {
                counts[sev]++;
            }
        });

        // Score formula from orchestrator.py
        let score = 100 - (counts.CRITICAL * 25 + counts.HIGH * 15 + counts.MEDIUM * 5);
        score = Math.max(0, score);
        
        let grade = "A";
        let gradeClass = "grade-a";
        let desc = "SECURE";

        if (score >= 90) {
            grade = "A"; gradeClass = "grade-a"; desc = "SECURE";
        } else if (score >= 75) {
            grade = "B"; gradeClass = "grade-b"; desc = "MINOR ISSUES";
        } else if (score >= 60) {
            grade = "C"; gradeClass = "grade-c"; desc = "WARNING";
        } else if (score >= 40) {
            grade = "D"; gradeClass = "grade-d"; desc = "VULNERABLE";
        } else {
            grade = "F"; gradeClass = "grade-f"; desc = "HIGHLY RISK";
        }

        // 2. Populate Grade Card
        gradeCircle.className = `grade-circle ${gradeClass}`;
        gradeLetter.textContent = grade;
        gradeScore.textContent = `${score}/100`;
        gradeDesc.textContent = desc;

        // 3. Populate Performance Stats
        statTime.textContent = `${data.scan_duration.toFixed(2)}s`;
        statVulnerabilities.textContent = data.findings.length;
        statMode.textContent = data.llm_enabled ? "ADK Hybrid" : "Static Only";

        // 4. Populate Severity Counts
        countCritical.textContent = counts.CRITICAL;
        countHigh.textContent = counts.HIGH;
        countMedium.textContent = counts.MEDIUM;
        countLow.textContent = counts.LOW;

        // 5. Populate Markdown Report Tab
        rawMarkdownContent.textContent = data.markdown_report;

        // 6. Populate Table
        applyFiltersAndSearch();
    }

    // --- Filter & Search Logic ---
    function applyFiltersAndSearch() {
        findingsListWrapper.innerHTML = "";
        
        // Filter
        let filtered = currentFindings;
        if (activeFilter !== "ALL") {
            filtered = filtered.filter(f => f.severity.toUpperCase() === activeFilter);
        }

        // Search
        if (searchQuery) {
            const query = searchQuery.toLowerCase();
            filtered = filtered.filter(f => 
                f.file_path.toLowerCase().includes(query) ||
                f.category.toLowerCase().includes(query) ||
                f.message.toLowerCase().includes(query)
            );
        }

        if (filtered.length === 0) {
            findingsEmptyMsg.classList.remove("hidden");
            return;
        }

        findingsEmptyMsg.classList.add("hidden");

        // Sort by severity priority: CRITICAL > HIGH > MEDIUM > LOW
        const priority = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
        filtered.sort((a, b) => {
            const sevA = (a.severity || "LOW").toUpperCase();
            const sevB = (b.severity || "LOW").toUpperCase();
            return (priority[sevA] ?? 4) - (priority[sevB] ?? 4);
        });

        filtered.forEach(finding => {
            const row = document.createElement("div");
            row.className = "finding-row";
            
            const sev = finding.severity.toUpperCase();
            const badgeClass = sev.toLowerCase();
            const adkBadgeClass = finding.agent_verified ? "badge-adk verified" : "badge-adk";
            const adkText = finding.agent_verified ? "Yes ✅" : "No (Static) ⚠️";
            const fileLocation = finding.line_number ? `${finding.file_path}:${finding.line_number}` : finding.file_path;

            row.innerHTML = `
                <div class="col-file" title="${fileLocation}">${fileLocation}</div>
                <div class="col-category">${finding.category}</div>
                <div class="col-severity"><span class="badge ${badgeClass}">${finding.severity}</span></div>
                <div class="col-msg" title="${finding.message}">${finding.message}</div>
                <div class="col-adk"><span class="badge ${adkBadgeClass}">${adkText}</span></div>
            `;

            row.addEventListener("click", () => {
                openDetailDrawer(finding);
            });

            findingsListWrapper.appendChild(row);
        });
    }

    // Hook search input
    findingSearch.addEventListener("input", (e) => {
        searchQuery = e.target.value;
        applyFiltersAndSearch();
    });

    // Hook filter buttons
    filterBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            filterBtns.forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            
            activeFilter = btn.getAttribute("data-severity").toUpperCase();
            applyFiltersAndSearch();
        });
    });

    // Hook severity box clicking (triggers filter)
    const severityCountBoxes = document.querySelectorAll(".sev-count-box");
    severityCountBoxes.forEach(box => {
        box.addEventListener("click", () => {
            const targetSev = box.getAttribute("data-severity");
            
            // Update active filter button
            filterBtns.forEach(btn => {
                if (btn.getAttribute("data-severity") === targetSev) {
                    btn.click();
                }
            });
        });
    });

    // --- Detail Drawer Operations ---
    function openDetailDrawer(finding) {
        const adkText = finding.agent_verified 
            ? '<span class="badge badge-adk verified">Verified by LLM Agent (ADK)</span>' 
            : '<span class="badge badge-adk">Static Expression Matcher</span>';

        const fileLocation = finding.line_number 
            ? `${finding.file_path} (Line ${finding.line_number})` 
            : finding.file_path;

        let evidenceHtml = "";
        if (finding.evidence) {
            // Escape HTML characters
            const escapedEvidence = finding.evidence
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;");
            evidenceHtml = `
                <div class="drawer-section">
                    <h4>Evidence Snippet</h4>
                    <pre class="evidence-block"><code>${escapedEvidence}</code></pre>
                </div>
            `;
        }

        let agentDetailsHtml = "";
        if (finding.details) {
            agentDetailsHtml = `
                <div class="drawer-section">
                    <h4>Agent Evaluation Log</h4>
                    <div class="drawer-desc-box" style="font-style: italic; color: #cbd5e1;">
                        "${finding.details}"
                    </div>
                </div>
            `;
        }

        drawerContentBody.innerHTML = `
            <div class="drawer-meta-section">
                <span class="badge ${finding.severity.toLowerCase()}">${finding.severity} Severity</span>
                <span class="badge" style="background: rgba(255,255,255,0.05); color: #ffffff;">${finding.category}</span>
                ${adkText}
            </div>

            <div class="drawer-section">
                <h4>Vulnerability Message</h4>
                <div class="drawer-desc-box" style="font-weight: 500;">
                    ${finding.message}
                </div>
            </div>

            <div class="drawer-section">
                <h4>Target File</h4>
                <div class="drawer-desc-box" style="font-family: 'Fira Code', monospace; font-size: 12px;">
                    ${fileLocation}
                </div>
            </div>

            ${evidenceHtml}

            <div class="drawer-section">
                <h4>Remediation Action</h4>
                <div class="remediation-box">
                    ${finding.remediation}
                </div>
            </div>

            ${agentDetailsHtml}
        `;

        drawerOverlay.classList.remove("hidden");
        detailsDrawer.classList.remove("hidden");
        detailsDrawer.classList.remove("slide-out");
    }

    function closeDetailDrawer() {
        detailsDrawer.classList.add("slide-out");
        setTimeout(() => {
            detailsDrawer.classList.add("hidden");
            drawerOverlay.classList.add("hidden");
        }, 200);
    }

    closeDrawerBtn.addEventListener("click", closeDetailDrawer);
    drawerOverlay.addEventListener("click", closeDetailDrawer);

    // Escape closes drawer
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && !detailsDrawer.classList.contains("hidden")) {
            closeDetailDrawer();
        }
    });

    // --- Clipboard Utility ---
    copyReportBtn.addEventListener("click", () => {
        navigator.clipboard.writeText(currentReport)
            .then(() => {
                copyReportBtn.textContent = "Copied! ✓";
                copyReportBtn.classList.remove("btn-secondary");
                copyReportBtn.classList.add("btn-primary");
                
                setTimeout(() => {
                    copyReportBtn.textContent = "Copy to Clipboard";
                    copyReportBtn.classList.remove("btn-primary");
                    copyReportBtn.classList.add("btn-secondary");
                }, 2000);
            })
            .catch(err => {
                console.error("Failed to copy report:", err);
                alert("Failed to copy report to clipboard.");
            });
    });
});
