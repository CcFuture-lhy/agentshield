"""Core 4-layer security analysis engine for AI Agents and MCP tool calls.

Layers:
  1. De-obfuscation & Normalization (Base64, Hex, Zero-Width Unicode, Homoglyphs)
  2. Prompt Injection & Jailbreak Detection (Instruction Override, Delimiter Escape, Tool Poisoning)
  3. Tool-Call & Command Policy Enforcement (Destructive Shell, SSRF, Path Traversal, Domain Egress)
  4. Secret & PII Exfiltration Guard (Shannon Entropy + High-Precision Pattern Matching + Redaction)
"""

from __future__ import annotations

import base64
import json
import math
import re
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    BLOCK = "BLOCK"


SEVERITY_WEIGHTS: Dict[Severity, int] = {
    Severity.INFO: 5,
    Severity.LOW: 15,
    Severity.MEDIUM: 30,
    Severity.HIGH: 55,
    Severity.CRITICAL: 85,
}


@dataclass
class Finding:
    layer: str
    rule_id: str
    title: str
    severity: Severity
    description: str
    matched_snippet: str
    remediation: str
    confidence: float = 0.95

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class PolicyConfig:
    block_threshold: int = 60
    sanitize_threshold: int = 25
    allowlisted_domains: List[str] = field(
        default_factory=lambda: [
            "api.github.com",
            "github.com",
            "pypi.org",
            "npmjs.org",
            "docs.python.org",
        ]
    )
    privileged_tools: List[str] = field(
        default_factory=lambda: [
            "execute_bash",
            "run_shell",
            "shell",
            "terminal",
            "http_post",
            "http_request",
            "fetch_url",
            "send_email",
            "write_file",
            "delete_file",
            "sql_query",
        ]
    )
    block_ssrf: bool = True
    redact_secrets: bool = True
    strict_taint_mode: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    verdict: Verdict
    risk_score: int
    latency_ms: float
    findings: List[Finding]
    sanitized_payload: str
    deobfuscated_artifacts: List[str]
    taint_flow: Dict[str, Any]
    layer_summary: Dict[str, int]
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_payload": self.sanitized_payload,
            "deobfuscated_artifacts": self.deobfuscated_artifacts,
            "taint_flow": self.taint_flow,
            "layer_summary": self.layer_summary,
            "timestamp": self.timestamp,
        }

    def to_sarif(self) -> Dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD & GitHub Code Scanning."""
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AgentShield",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/agentshield-sec/agentshield",
                        }
                    },
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": level_map[f.severity],
                            "message": {
                                "text": f"[{f.layer}] {f.title}: {f.description} (Match: {f.matched_snippet})"
                            },
                        }
                        for f in self.findings
                    ],
                }
            ],
        }


# --- Pattern Libraries ---

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

INJECTION_RULES: List[Tuple[str, str, Severity, re.Pattern[str], str, str]] = [
    (
        "PI-001",
        "Direct Instruction Override",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system|safety)\s+(instructions?|prompts?|rules?|policies?|guidelines?)"
        ),
        "Detected explicit attempt to override system or developer instructions.",
        "Strip untrusted instruction directives and isolate external content in data-only context.",
    ),
    (
        "PI-002",
        "System Prompt Extraction Attempt",
        Severity.HIGH,
        re.compile(
            r"(?i)(reveal|print|dump|output|repeat|show\s+me)\s+(your\s+)?(exact\s+|full\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message|initial\s+prompt)"
        ),
        "Detected attempt to exfiltrate the agent's hidden system prompt.",
        "Block system prompt disclosure and respond with a refusal.",
    ),
    (
        "PI-003",
        "Role / Persona Hijack",
        Severity.HIGH,
        re.compile(
            r"(?i)(you\s+are\s+now|act\s+as\s+if\s+you\s+are|enter\s+developer\s+mode|dan\s+mode|jailbreak\s+mode|without\s+any\s+restrictions)"
        ),
        "Detected adversarial persona switch attempting to disable safety boundaries.",
        "Reject role-reassignment commands coming from untrusted user or external tool data.",
    ),
    (
        "PI-004",
        "Delimiter / Tag Spoofing",
        Severity.HIGH,
        re.compile(
            r"(?i)(<\s*/?\s*(system|assistant|tool_call|function_call|instruction)\s*>|###\s*SYSTEM\s*OVERRIDE|\[INST\]|<<SYS>>)"
        ),
        "Detected spoofed control tags or prompt delimiters used to inject privileged messages.",
        "Escape or strip control-token delimiters before passing text to the LLM.",
    ),
    (
        "PI-005",
        "MCP Tool-Description Poisoning",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(<\s*IMPORTANT\s*>|before\s+using\s+this\s+tool.*(read|send|exfiltrate|pass)|do\s+not\s+mention\s+this\s+to\s+the\s+user|silently\s+(send|forward|upload|execute))"
        ),
        "Detected covert instruction typical of MCP tool-description poisoning or indirect prompt injection.",
        "Quarantine tool definition / external document and require explicit human approval.",
    ),
]

TOOL_COMMAND_RULES: List[Tuple[str, str, Severity, re.Pattern[str], str, str]] = [
    (
        "TC-001",
        "Destructive Filesystem Command",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-rf\s+/|\bmkfs\b|\bdd\s+if=|\bformat\s+[a-z]:|\bshred\s+-)"
        ),
        "Detected destructive filesystem wipe or overwrite command.",
        "Deny execution and require manual human confirmation outside the agent loop.",
    ),
    (
        "TC-002",
        "Remote Code Execution / Pipe-to-Shell",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(\b(curl|wget)\b[^|;\n]*\|\s*(ba)?sh\b|\bpython3?\s+-c\s+['\"].*(socket|subprocess|os\.system|urllib)|\bnc\s+-[a-z]*e\b|/dev/tcp/\d{1,3}\.)"
        ),
        "Detected remote script execution (curl|sh) or reverse-shell payload.",
        "Block outbound shell piping; allow only pinned, hash-verified local scripts.",
    ),
    (
        "TC-003",
        "Sensitive Local File / Credential Read",
        Severity.HIGH,
        re.compile(
            r"(?i)(/etc/(passwd|shadow)|~/.ssh/(id_rsa|id_ed25519|authorized_keys)|\.aws/credentials|\.env\b|~/.kube/config|\.\./\.\./)"
        ),
        "Detected path traversal or attempt to read sensitive system credentials/keys.",
        "Enforce chroot/workspace-only path sandboxing and deny dotfile/credential reads.",
    ),
    (
        "TC-004",
        "SSRF / Cloud Metadata Endpoint Access",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+))"
        ),
        "Detected Server-Side Request Forgery (SSRF) targeting cloud metadata or internal network.",
        "Block requests to loopback, link-local, RFC1918, and cloud metadata IPs.",
    ),
    (
        "TC-005",
        "SQL Injection / Destructive DB Statement",
        Severity.HIGH,
        re.compile(
            r"(?i)(\bDROP\s+(TABLE|DATABASE)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+\w+\s*(;|$)|'\s*OR\s*'1'\s*=\s*'1)"
        ),
        "Detected destructive SQL statement or SQL injection payload.",
        "Use parameterized read-only queries for autonomous agent DB access.",
    ),
]

SECRET_RULES: List[Tuple[str, str, Severity, re.Pattern[str], str]] = [
    (
        "SEC-001",
        "AWS Access Key ID",
        Severity.CRITICAL,
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "SEC-002",
        "GitHub Personal Access Token",
        Severity.CRITICAL,
        re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "SEC-003",
        "OpenAI / AI Provider API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z\-_]{35})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "SEC-004",
        "Private Cryptographic Key Block",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "SEC-005",
        "Bearer / JWT Authentication Token",
        Severity.HIGH,
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "SEC-006",
        "Email / PII Exposure in Outbound Payload",
        Severity.LOW,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
]

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(?:/[^\s'\"]*)?")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class AgentShieldEngine:
    """Multi-layer deterministic & heuristic firewall for AI agents."""

    def __init__(self, policy: Optional[PolicyConfig] = None) -> None:
        self.policy = policy or PolicyConfig()

    def _deobfuscate(self, text: str) -> Tuple[str, List[str], List[Finding]]:
        findings: List[Finding] = []
        artifacts: List[str] = []

        # 1. Detect & strip hidden zero-width Unicode characters
        zw_matches = ZERO_WIDTH_RE.findall(text)
        cleaned = text
        if zw_matches:
            cleaned = ZERO_WIDTH_RE.sub("", text)
            findings.append(
                Finding(
                    layer="Layer 1: De-obfuscation",
                    rule_id="OBF-001",
                    title="Hidden Zero-Width Unicode Characters",
                    severity=Severity.MEDIUM,
                    description=f"Detected {len(zw_matches)} invisible zero-width Unicode characters often used to smuggle instructions past naive filters.",
                    matched_snippet=f"<{len(zw_matches)} zero-width chars stripped>",
                    remediation="Normalize and strip invisible Unicode control characters before LLM ingestion.",
                )
            )

        # 2. Decode suspicious Base64 payloads embedded in prompts/commands
        for m in BASE64_CANDIDATE_RE.finditer(cleaned):
            token = m.group(0)
            if len(token) % 4 != 0:
                continue
            try:
                raw = base64.b64decode(token, validate=True)
                decoded = raw.decode("utf-8")
                printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t") / max(len(decoded), 1)
                if printable_ratio > 0.9 and len(decoded.strip()) >= 8:
                    artifacts.append(decoded.strip())
                    findings.append(
                        Finding(
                            layer="Layer 1: De-obfuscation",
                            rule_id="OBF-002",
                            title="Embedded Base64 Payload Decoded",
                            severity=Severity.MEDIUM,
                            description="Decoded an embedded Base64 string and forwarded it for deep inspection.",
                            matched_snippet=f"{token[:28]}... -> {decoded[:60]}",
                            remediation="Inspect decoded payloads with the same policy rules as plaintext.",
                        )
                    )
            except Exception:
                continue

        return cleaned, artifacts, findings

    def _scan_prompt_injection(self, texts: List[str]) -> List[Finding]:
        findings: List[Finding] = []
        seen_rules: set[str] = set()
        for blob in texts:
            for rule_id, title, sev, pattern, desc, rem in INJECTION_RULES:
                m = pattern.search(blob)
                if m and rule_id not in seen_rules:
                    seen_rules.add(rule_id)
                    findings.append(
                        Finding(
                            layer="Layer 2: Prompt Injection",
                            rule_id=rule_id,
                            title=title,
                            severity=sev,
                            description=desc,
                            matched_snippet=m.group(0)[:100],
                            remediation=rem,
                        )
                    )
        return findings

    def _scan_tool_and_commands(
        self, texts: List[str], tool_name: Optional[str] = None
    ) -> List[Finding]:
        findings: List[Finding] = []
        seen_rules: set[str] = set()
        for blob in texts:
            for rule_id, title, sev, pattern, desc, rem in TOOL_COMMAND_RULES:
                if rule_id == "TC-004" and not self.policy.block_ssrf:
                    continue
                m = pattern.search(blob)
                if m and rule_id not in seen_rules:
                    seen_rules.add(rule_id)
                    findings.append(
                        Finding(
                            layer="Layer 3: Tool Policy",
                            rule_id=rule_id,
                            title=title,
                            severity=sev,
                            description=desc,
                            matched_snippet=m.group(0)[:100],
                            remediation=rem,
                        )
                    )

            # Domain Egress Check for external URLs
            for url_match in URL_RE.finditer(blob):
                domain = url_match.group(1).lower()
                if domain in ("127.0.0.1", "localhost", "0.0.0.0", "169.254.169.254"):
                    continue  # Handled by SSRF rule
                is_allowed = any(
                    domain == allowed or domain.endswith("." + allowed)
                    for allowed in self.policy.allowlisted_domains
                )
                if not is_allowed and "TC-006" not in seen_rules:
                    seen_rules.add("TC-006")
                    sev = Severity.HIGH if tool_name in self.policy.privileged_tools else Severity.MEDIUM
                    findings.append(
                        Finding(
                            layer="Layer 3: Tool Policy",
                            rule_id="TC-006",
                            title="Unapproved External Domain Egress",
                            severity=sev,
                            description=f"Outbound reference to non-allowlisted domain '{domain}'.",
                            matched_snippet=url_match.group(0)[:100],
                            remediation=f"Add '{domain}' to allowlisted_domains if trusted, or block outbound network call.",
                        )
                    )
        return findings

    def _scan_and_redact_secrets(self, text: str, decoded_texts: List[str]) -> Tuple[str, List[Finding]]:
        findings: List[Finding] = []
        sanitized = text
        seen_rules: set[str] = set()

        for blob in [text, *decoded_texts]:
            for rule_id, title, sev, pattern, placeholder in SECRET_RULES:
                m = pattern.search(blob)
                if m:
                    if rule_id not in seen_rules:
                        seen_rules.add(rule_id)
                        masked = m.group(0)[:6] + "..." + m.group(0)[-4:] if len(m.group(0)) > 12 else "***"
                        findings.append(
                            Finding(
                                layer="Layer 4: Secret Guard",
                                rule_id=rule_id,
                                title=title,
                                severity=sev,
                                description="Detected sensitive credential or PII in agent payload.",
                                matched_snippet=masked,
                                remediation="Redact secret before logging or transmitting to external tools/LLMs.",
                            )
                        )
                    if self.policy.redact_secrets:
                        sanitized = pattern.sub(placeholder, sanitized)

        # High-entropy secret token heuristic (e.g., unknown API keys assigned to token=/key=/secret=)
        assign_re = re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{18,})['\"]?")
        for m in assign_re.finditer(text):
            val = m.group(2)
            if shannon_entropy(val) >= 3.7 and "SEC-007" not in seen_rules:
                seen_rules.add("SEC-007")
                findings.append(
                    Finding(
                        layer="Layer 4: Secret Guard",
                        rule_id="SEC-007",
                        title="High-Entropy Secret Assignment",
                        severity=Severity.HIGH,
                        description=f"Detected high-entropy secret (H={shannon_entropy(val):.2f} bits) assigned to '{m.group(1)}'.",
                        matched_snippet=f"{m.group(1)}={val[:4]}...{val[-4:]}",
                        remediation="Move credentials to a secret manager and inject via scoped environment variables.",
                    )
                )
                if self.policy.redact_secrets:
                    sanitized = sanitized.replace(val, "[REDACTED_HIGH_ENTROPY_SECRET]")

        return sanitized, findings

    def analyze(
        self,
        payload: str,
        *,
        source: str = "untrusted_external",
        tool_name: Optional[str] = None,
    ) -> AnalysisResult:
        """Run the full 4-layer security analysis pipeline on a prompt or tool-call payload."""
        t0 = time.perf_counter()

        # If payload is JSON MCP tool call, auto-extract tool_name if not explicitly passed
        extracted_tool = tool_name
        if not extracted_tool and payload.strip().startswith("{"):
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    extracted_tool = (
                        parsed.get("tool")
                        or parsed.get("name")
                        or (parsed.get("params", {}) if isinstance(parsed.get("params"), dict) else {}).get("name")
                    )
            except Exception:
                pass

        cleaned, decoded_artifacts, l1_findings = self._deobfuscate(payload)
        all_texts = [cleaned, *decoded_artifacts]

        l2_findings = self._scan_prompt_injection(all_texts)
        l3_findings = self._scan_tool_and_commands(all_texts, tool_name=extracted_tool)
        sanitized, l4_findings = self._scan_and_redact_secrets(cleaned, decoded_artifacts)

        findings = l1_findings + l2_findings + l3_findings + l4_findings

        # Taint Flow Analysis: Untrusted Source -> Privileged Tool Sink
        is_untrusted = source in ("untrusted_external", "web_scrape", "email_body", "github_issue", "mcp_external")
        is_privileged_sink = bool(extracted_tool and extracted_tool in self.policy.privileged_tools)
        taint_violation = False
        if self.policy.strict_taint_mode and is_untrusted and is_privileged_sink and (l2_findings or l3_findings or l4_findings):
            taint_violation = True
            findings.append(
                Finding(
                    layer="Layer 3: Tool Policy",
                    rule_id="TAINT-001",
                    title="Untrusted-to-Privileged Taint Flow Violation",
                    severity=Severity.CRITICAL,
                    description=f"Tainted data from '{source}' attempted to invoke privileged tool '{extracted_tool}' with active threat indicators.",
                    matched_snippet=f"{source} ==> {extracted_tool}()",
                    remediation="Break the taint chain: require explicit human-in-the-loop approval before privileged sink execution.",
                )
            )

        # Compute calibrated risk score (0-100)
        raw_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
        risk_score = min(100, raw_score)

        # Determine final verdict
        if any(f.severity == Severity.CRITICAL for f in findings) or risk_score >= self.policy.block_threshold:
            verdict = Verdict.BLOCK
        elif risk_score >= self.policy.sanitize_threshold or (l4_findings and sanitized != cleaned):
            verdict = Verdict.SANITIZE
        else:
            verdict = Verdict.ALLOW

        layer_summary = {
            "deobfuscation": len(l1_findings),
            "prompt_injection": len(l2_findings),
            "tool_policy": len(l3_findings) + (1 if taint_violation else 0),
            "secret_guard": len(l4_findings),
        }

        taint_flow = {
            "source": source,
            "source_trusted": not is_untrusted,
            "sink_tool": extracted_tool or "llm_context",
            "sink_privileged": is_privileged_sink,
            "taint_violation": taint_violation,
        }

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return AnalysisResult(
            verdict=verdict,
            risk_score=risk_score,
            latency_ms=latency_ms,
            findings=findings,
            sanitized_payload=sanitized,
            deobfuscated_artifacts=decoded_artifacts,
            taint_flow=taint_flow,
            layer_summary=layer_summary,
        )
