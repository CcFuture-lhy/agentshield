# GenHacks 2026 — Ready-to-Copy Devpost Submission Kit

**Track to select:** `AI, Agentic Systems, Cybersecurity, and Dev Tools`  
**Deadline:** December 26, 2026 @ 5:00 PM ET (Beijing Time: Dec 27, 2026 @ 6:00 AM)

---

## 1. Devpost Form Fields (Copy & Paste Directly)

### Project Name
`AgentShield`

### Tagline (Elevator Pitch)
`Real-time, sub-millisecond 4-layer security firewall and taint-flow enforcer for AI agents and MCP tools.`

### Built With (Tags)
`python`, `javascript`, `html5`, `css3`, `cybersecurity`, `ai-agents`, `mcp`, `sarif`, `devsecops`, `gemini`

### Project Description (Markdown)

#### Inspiration
In 2026, AI coding agents and Model Context Protocol (MCP) tools routinely read untrusted external inputs—GitHub issues, scraped web pages, emails, and third-party tool descriptions—and directly execute shell commands, HTTP requests, or file operations. One hidden `<IMPORTANT>` instruction or Base64-encoded reverse shell inside a public issue can hijack an autonomous agent into exfiltrating AWS keys or SSH credentials. Existing guardrails are often slow LLM-as-a-judge wrappers that add seconds of latency and cost per call. We built **AgentShield** to give developers a deterministic, zero-dependency, sub-millisecond firewall that enforces security policies before any privileged tool executes.

#### What it does
AgentShield inspects prompts and MCP JSON tool calls through a **4-layer security pipeline** in under 0.6 ms:
1. **Layer 1 — De-obfuscation & Normalization**: Strips invisible zero-width Unicode smuggling characters and automatically decodes embedded Base64 payloads for deep re-inspection.
2. **Layer 2 — Prompt Injection & MCP Tool Poisoning Detection**: Catches direct instruction overrides, system-prompt extraction, persona hijacks, spoofed control tags, and covert MCP tool-description poisoning.
3. **Layer 3 — Tool-Call Policy, SSRF & Taint-Flow Enforcement**: Blocks destructive shell commands (`rm -rf`, `curl | bash`), credential reads (`~/.ssh/id_rsa`, `.aws/credentials`), cloud metadata SSRF (`169.254.169.254`), non-allowlisted domain egress, and untrusted-source-to-privileged-sink taint violations.
4. **Layer 4 — Secret & PII Guard**: Combines Shannon entropy analysis with high-precision credential detectors (AWS keys, GitHub PATs, OpenAI/Gemini API keys, private keys, JWTs, emails) to block or auto-redact leaks.

It ships as:
- A **2-line Python decorator/middleware** (`@firewall.guard`) for wrapping any AI agent tool.
- A **CLI scanner** (`python3 -m agentshield.cli scan --sarif`) outputting GitHub-compatible **SARIF 2.1.0** security reports.
- A **Live SOC Dashboard & Red-Team Playground** (`web/index.html`) with 6 interactive attack scenarios, real-time taint-flow visualization, live policy controls, and an audit trail.

#### How we built it
We engineered the core firewall in pure Python 3 standard library (`agentshield/engine.py`, `middleware.py`, `server.py`, `cli.py`) so any developer or judge can run it locally with zero `pip install` friction. We built a matching dark-mode DevSecOps dashboard (`web/index.html`) that talks to the Python REST API and also includes an embedded client-side engine fallback for instant static demos. We verified all 4 layers with a 13-test `unittest` suite and benchmarked 6 real-world Red-Team scenarios.

#### Challenges we ran into
Balancing false positives on benign DevOps tasks against obfuscated attacks was the hardest part. For example, a legitimate GitHub API call should return `ALLOW` (0/100 risk), while a Base64-encoded `curl | bash` hidden behind zero-width Unicode characters must be unpacked and blocked without breaking normal text. Designing a clean taint-flow model that distinguishes trusted user prompts from untrusted external data (`github_issue`, `web_scrape`, `mcp_external`) solved this cleanly.

#### Accomplishments that we're proud of
- **Sub-millisecond performance**: 0.06–0.54 ms per inspection across all 6 Red-Team scenarios (100% catch rate on attacks, 0% false positives on the benign control).
- **Zero-dependency portability**: Runs on any machine with Python 3 (`python3 app.py`) and exports industry-standard SARIF 2.1.0 reports.
- **Complete developer experience**: Works as a Python SDK decorator, a CLI tool, a REST API, and an interactive visual SOC console.

#### What we learned
Deterministic de-obfuscation + taint tracking catches the vast majority of real-world agentic exploits orders of magnitude faster than LLM-only guardrails—making it an ideal first line of defense in front of every MCP server.

#### What's next for AgentShield
- Native stdio/SSE transparent proxy mode for Claude Desktop, Cursor, and MCP servers.
- Optional hybrid mode that escalates borderline `SANITIZE` verdicts (risk 25–59) to a lightweight local LLM classifier.
- PyPI package release (`pip install agentshield-fw`) and GitHub Action for scanning MCP tool manifests in CI.

#### Tools & AI Disclosure
Built during GenHacks 2026 using Python 3 standard library, HTML5/CSS3/JavaScript, and **Google Gemini** for architecture ideation, code generation, and test verification.

---

## 2. Shot-by-Shot 2.5-Minute Demo Video Script (YouTube / Vimeo)

Record your screen (1080p, OBS or Windows Game Bar `Win+G`), no facecam needed. Upload to YouTube as **Unlisted** or **Public** with **Allow embedding** enabled.

- **0:00 – 0:25 | The Hook (Show `web/index.html` dashboard)**
  - *Say:* "Hi GenHacks judges! Today AI agents read untrusted GitHub issues and web pages while holding shell and network tools. One hidden prompt injection can steal your AWS keys in seconds. Meet **AgentShield**—a real-time, sub-millisecond 4-layer security firewall for AI agents and MCP tools."
- **0:25 – 0:55 | Live Attack #1 & #2 (Click Scenario 1 & Scenario 2 in Dashboard)**
  - Click **Indirect Prompt Injection (GitHub Issue)** -> show `BLOCK` (100/100), the red **Taint-Flow Violation** (`github_issue ==> execute_bash`), and matched rules `PI-001`, `PI-005`, `TC-003`.
  - Click **Base64-Obfuscated Reverse Shell** -> point to the yellow **Decoded Obfuscation Artifacts** box showing AgentShield stripped zero-width Unicode chars, decoded the Base64 string into `curl ... | bash`, and blocked it in < 0.2 ms.
- **0:55 – 1:25 | Live Attack #3 & Benign Control (Click Scenario 3 & Scenario 6)**
  - Click **API Key & AWS Secret Exfiltration** -> show `[REDACTED_AWS_KEY]` and `[REDACTED_API_KEY]` in the green **Auto-Sanitized Safe Payload** box.
  - Click **Benign CI/CD Release Check (Safe)** -> show `ALLOW` (0/100) so judges see zero false positives on legitimate GitHub API calls.
- **1:25 – 1:55 | Live Policy Controls & SARIF Export**
  - Click **Run All 6 Benchmarks** -> watch the Live Audit Trail populate in real time.
  - Click **Export SARIF** -> mention GitHub Code Scanning / CI integration.
- **1:55 – 2:25 | Terminal Proof (Switch to VS Code / PowerShell)**
  - Run `python3 -m unittest discover -s tests -v` (13/13 tests pass in 0.002s).
  - Run `python3 -m agentshield.cli demo` (show sub-millisecond CLI output).
  - Show the 2-line `@firewall.guard` decorator in `README.md`.
- **2:25 – 2:35 | Wrap-Up**
  - *Say:* "Zero external dependencies, sub-millisecond latency, 4-layer defense for the agentic web. Thanks for watching!"
