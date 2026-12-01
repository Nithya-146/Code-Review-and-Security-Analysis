# AI Code Review & Security Analysis Agent

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.65.0-FF4B4B.svg)](https://streamlit.io/)
[![Pydantic](https://img.shields.io/badge/Pydantic-2.14.0-E92063.svg)](https://docs.pydantic.dev/)
[![ChromaDB](https://img.shields.io/badge/ChromaDB-1.5.9-orange.svg)](https://www.trychroma.com/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%3A2025-green.svg)](https://owasp.org/)
[![ReportLab](https://img.shields.io/badge/ReportLab-5.1.0-1D4ED8.svg)](https://www.reportlab.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](../../LICENSE)

An offline-capable, deterministic **multi-agent static code review, security auditing, automated remediation, and RAG-grounded conversational assistance platform** for **Python** and **Java** source code.

Grounded in **OWASP Top 10:2025**, **MITRE CWE**, **CVSS v3.1-style severity scoring**, and **Clean Code / Refactoring principles**, the system combines Abstract Syntax Tree (AST) inspection with a local hybrid **ChromaDB** Retrieval-Augmented Generation (RAG) knowledge base so every analysis run is fast, reproducible, privacy-preserving, and free of LLM hallucinations on clean code.

---

## Table of Contents

- [Project Overview & Problem Statement](#project-overview--problem-statement)
- [System Architecture & Workflow](#system-architecture--workflow)
- [Multi-Agent Pipeline & Core Modules](#multi-agent-pipeline--core-modules)
- [OWASP Top 10:2025 & CWE Security Coverage (22 Rules)](#owasp-top-102025--cwe-security-coverage-22-rules)
- [Code Quality Rules & AST Thresholds](#code-quality-rules--ast-thresholds)
- [Deterministic Scoring, Enterprise Dimensions & Quality Gate](#deterministic-scoring-enterprise-dimensions--quality-gate)
- [Developer Portal, Hybrid RAG Assistant & Report Exports](#developer-portal-hybrid-rag-assistant--report-exports)
- [Empirical Evaluation & Benchmark Results](#empirical-evaluation--benchmark-results)
- [Project Milestones (Milestones 1–4)](#project-milestones-milestones-14)
- [Technology Stack & Pinned Dependencies](#technology-stack--pinned-dependencies)
- [Installation & Usage](#installation--usage)
- [Testing & Evaluation Suite](#testing--evaluation-suite)
- [Repository Structure](#repository-structure)
- [Security Note on Synthetic Test Fixtures](#security-note-on-synthetic-test-fixtures)
- [Known Limitations & Planned Future Work](#known-limitations--planned-future-work)
- [License](#license)

---

## Project Overview & Problem Statement

Modern engineering teams ship code rapidly across polyglot backends that frequently pair **Python** services (APIs, data pipelines, automation) with **Java** enterprise services. Two systemic bottlenecks undermine code quality and security in this workflow:

1. **Limitations of Manual Review & Standalone SAST:** Manual peer reviews are labor-intensive, inconsistent across reviewers, and prone to missing subtle security defects such as tainted SQL construction, command injection, hardcoded secrets, or anonymous TLS bypasses. Meanwhile, conventional static analyzers emit raw alerts without verified replacement patches, PR-level prioritization, or interactive guidance.
2. **Risks of Purely Generative LLM Reviewers:** Pure LLM code review introduces non-deterministic severity ratings, inconsistent findings across repeated runs, cloud source-code exfiltration risk, fabricated OWASP/CWE citations, and syntactically invalid or unsafe fix suggestions.

### How This Project Solves It

This platform pairs **deterministic AST static analysis** with **local hybrid RAG grounding** and **Pydantic v2 schema enforcement** (`app/schemas.py`):

- **Zero-Hallucination Static Detection:** Pre-validates syntax (`ast.parse` for Python, `javalang.parse.parse` for Java) and detects security and maintainability defects at exact `1`-indexed line spans with source-to-sink taint tracking and Shannon entropy secret scanning.
- **Fault-Isolated Parallel Execution:** Runs `CodeAnalysisAgent` and `SecurityAgent` concurrently inside a `ThreadPoolExecutor` (`timeout=30.0s`), isolating failures and deduplicating overlapping findings cleanly.
- **Two-Tier Self-Verified Remediation:** Generates language-specific Before/After replacement code (`RemediationAgent`) and validates every patch via AST syntax compilation (Tier 1) and detector regression re-scanning (Tier 2).
- **Deterministic Scoring & Enterprise Dimensions:** Computes a capped `0–100` Code Health Score (`A`–`F`), plus a **5-dimension Multi-Dimensional Code Health Bar Chart** (`Security`, `Maintainability`, `Performance`, `Complexity`, `Reliability`) and dynamic **Quality Gate Status** (`Passing`, `Warning`, `Failing`).
- **Offline Hybrid RAG Assistant:** Answers developer questions (`ChatAssistant`) over a **113-chunk** local ChromaDB vector store built from **13 OWASP 2025 & Clean Code documents**, enforcing a `0.25` relevance grounding guard and declining out-of-scope prompts.
- **Publication-Ready Reports:** Exports a **7-section ReportLab + Matplotlib PDF**, standalone **HTML**, **Markdown**, and **JSON** artifacts.

---

## System Architecture & Workflow

```mermaid
flowchart TD
    SUB["Developer / CI Input<br/>(Python .py or Java .java)"] --> PARSE["Syntax Pre-Validation<br/>(app/python_parser.py & app/java_parser.py)"]
    PARSE -->|"Valid AST / Parse Tree"| PAR_START["Parallel Orchestrator<br/>(agents/orchestrator.py — ThreadPoolExecutor, 30s timeout)"]

    subgraph MultiAgentPipeline ["Multi-Agent Analysis & Synthesis Pipeline"]
        PAR_START --> CA["Code Analysis Agent<br/>(agents/code_analysis.py)<br/>Complexity, Smells, Nesting, Duplication"]
        PAR_START --> SEC["Security Vulnerability Agent<br/>(agents/security.py)<br/>22 OWASP/CWE Rules, Taint & Shannon Entropy"]
        CA --> MERGE["Span Deduplication & Severity Sort<br/>(-severity_score, line_start, line_end)"]
        SEC --> MERGE
        MERGE --> REM["Remediation Agent<br/>(agents/remediation_agent.py)<br/>Patch Templates + Two-Tier Verification"]
        REM --> PRS["PR Summary Agent<br/>(agents/pr_summary_agent.py)<br/>Capped Health Score, Priority Plan, Diffs"]
    end

    subgraph RAGPipeline ["Offline Knowledge Base & Hybrid RAG (kb/)"]
        KBDOCS["13 Curated Documents (kb/docs/)<br/>OWASP A01–A10:2025 & Clean Code"] --> CHUNK["Text Splitter<br/>(chunk_size=800, overlap=100)"]
        CHUNK --> EMB["all-MiniLM-L6-v2 Embeddings<br/>(384-dim, HF_HUB_OFFLINE=1)"]
        EMB --> CHROMA[("ChromaDB Persistent Store<br/>owasp_security_rules — 113 Chunks")]
        CHROMA --> HYB["Hybrid Retriever (kb/retriever.py)<br/>0.72 Dense + 0.28 Lexical Reranking"]
        HYB --> CHAT["Conversational Code Assistant<br/>(agents/chat_assistant.py — Grounding >= 0.25)"]
    end

    HYB -.->|"Rule Evidence (k=1)"| SEC
    HYB -.->|"Remediation Citations (k=2)"| REM
    PRS -.->|"AnalysisResult Context"| CHAT

    subgraph Outputs ["Streamlit Developer Portal & Export Deliverables"]
        PRS --> PORTAL["4-Tab Dark-Theme Streamlit UI (app/app.py)<br/>Overview | Findings | PR Summary | Ask the Assistant"]
        PORTAL --> BAR["5-Dimension Health Bar Chart & Quality Gate<br/>(app/ui_components.py)"]
        PORTAL --> PDF["7-Section ReportLab + Matplotlib PDF<br/>(app/report_generator.py)"]
        PORTAL --> EXPORTS["Markdown / Standalone HTML / JSON Exports<br/>(app/report.py & app/ui_components.py)"]
        CHAT <--> PORTAL
    end
```

---

## Multi-Agent Pipeline & Core Modules

Every component communicates strictly through typed Pydantic v2 contracts (`Finding`, `RemediationResult`, `CodeHealthScore`, `PrioritizedFix`, `PRSummary`, `AnalysisResult`, `ChatMessage`, `Citation`, `ChatResponse`) defined in `app/schemas.py`.

| Component | Module(s) | Core Responsibilities |
| :--- | :--- | :--- |
| **Syntax Pre-Validation** | `app/python_parser.py`, `app/java_parser.py` | Rejects syntactically broken `.py` (`ast.parse`) and `.java` (`javalang.parse.parse`) inputs before downstream analysis; extracts AST metadata (functions, classes, imports, line counts). |
| **Base Agent Contract** | `agents/base.py` | Defines the shared `BaseAgent` abstract interface and defensive error-boundary logging so individual agent failures never crash the pipeline. |
| **Code Analysis Agent** | `agents/code_analysis.py` | Traverses Python ASTs and Java token/AST trees to identify structural complexity, maintainability anti-patterns, duplicated blocks, broad exceptions, magic numbers, unused imports/variables, naming violations, and missing docstrings/Javadocs (`CODE-NNN`). |
| **Security Agent** | `agents/security.py` | Executes 22 deterministic security detectors (11 Python + 11 Java), intraprocedural source-to-sink taint analysis, Shannon entropy + known token matching (`AKIA...`, `sk_live_...`, `ghp_...`, PEM keys), line-preserving Java comment stripping, CVSS-style scoring, and cached KB evidence enrichment (`SEC-NNN`). |
| **Orchestrator** | `agents/orchestrator.py` | Runs `CodeAnalysisAgent` and `SecurityAgent` concurrently (`ThreadPoolExecutor`, 30s timeout), collapses overlapping same-type findings (`deduplicate_findings`), sorts deterministically, invokes `RemediationAgent` and `PRSummaryAgent`, and provides `create_chat_assistant()`. |
| **Remediation Agent** | `agents/remediation_agent.py` | Generates targeted Before/After patches (up to `50` findings per run), attaches top-2 KB references, and executes Two-Tier Verification (Tier 1: syntax check on patched file; Tier 2: detector re-scan confirming target finding removal without introducing new `CRITICAL` issues). |
| **PR Summary Agent** | `agents/pr_summary_agent.py` | Synthesizes deterministic Code Health Score (`0–100`, Grade `A`–`F`), extracts top `1–3` high/critical risks, orders fixes by `(severity desc, effort asc)`, and builds unified-diff PR Markdown reports. |
| **Conversational Assistant** | `agents/chat_assistant.py` | Routes queries across 6 intents (`finding_explanation`, `fix_request`, `concept_question`, `best_practice`, `summary_request`, `out_of_scope`), resolves finding references by ID/`#N`/line/title/conversation history, enforces `MIN_RELEVANCE_THRESHOLD = 0.25`, and suggests 2–3 follow-up prompts. |
| **Hybrid KB & Retriever** | `kb/ingest.py`, `kb/retriever.py`, `kb/docs/` | Indexes 13 documents into `113` cosine ChromaDB chunks (`chunk_size=800`, `chunk_overlap=100`, deterministic SHA-256 IDs) using offline `all-MiniLM-L6-v2` embeddings; over-fetches `min(max(k*3, 10), total_chunks)` and reranks via `0.72 * dense + 0.28 * lexical_score`. |
| **UI & Report Exports** | `app/app.py`, `app/ui_components.py`, `app/report_generator.py`, `app/report.py` | Renders the 4-tab dark-themed Streamlit workspace (`Overview`, `Findings`, `PR Summary`, `Ask the Assistant`), SVG health gauge, severity donut, 5-dimension bar chart, floating bottom-left chatbot shortcut, and 7-section ReportLab/Matplotlib PDF + MD/HTML/JSON downloads. |

---

## OWASP Top 10:2025 & CWE Security Coverage (22 Rules)

The `RULES_REGISTRY` in `agents/security.py` implements **22 deterministic rules** (`11` Python + `11` Java) mapped directly to `OWASPCategory` (`A01:2025` through `A10:2025`) and MITRE CWE identifiers:

| Security Category | Python Rule ID | Java Rule ID | OWASP 2025 Category | CWE | Default Severity | Key Detection Capabilities |
| :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **SQL Injection** | `SEC-PY-SQLI` | `SEC-JV-SQLI` | `A05:2025` Injection | `CWE-89` | `CRITICAL` | f-strings, `%`, `.format()`, `+` concat, and Java `StringBuilder`/`StringBuffer.append()` chains flowing to DB sinks |
| **Command Injection** | `SEC-PY-CMDI` | `SEC-JV-CMDI` | `A05:2025` Injection | `CWE-78` | `CRITICAL` | `os.system`, `os.popen`, `subprocess.*(..., shell=True)`, `eval`/`exec`, `Runtime.exec` / shell `ProcessBuilder` |
| **Cross-Site Scripting (XSS)** | `SEC-PY-XSS` | `SEC-JV-XSS` | `A05:2025` Injection | `CWE-79` | `HIGH` | Unescaped HTML reflection, `autoescape=False`, Flask/Django unsafe markup, raw Java `PrintWriter` responses |
| **Hardcoded Secrets** | `SEC-PY-SECRET` | `SEC-JV-SECRET` | `A07:2025` Authentication Failures | `CWE-798` | `HIGH` | Shannon entropy + secret keyword assignments (including `self.<attr>`) + `AKIA*`, `sk_live_*`, `ghp_*`, `xoxb-*`, PEM keys |
| **Weak Cryptography & RNG** | `SEC-PY-CRYPTO` | `SEC-JV-CRYPTO` | `A04:2025` Cryptographic Failures | `CWE-327` | `HIGH` | Deprecated digests (`MD5`, `SHA1`), `AES/ECB`, non-cryptographic `random`/`java.util.Random` for security tokens |
| **Insecure Deserialization** | `SEC-PY-DESERIAL` | `SEC-JV-DESERIAL` | `A08:2025` Software/Data Integrity | `CWE-502` | `CRITICAL` | Python `pickle`/`cPickle`/`marshal`, `yaml.load` (`Loader`/`FullLoader`/`UnsafeLoader`), Java `ObjectInputStream` |
| **Path Traversal** | `SEC-PY-TRAVERSAL` | `SEC-JV-TRAVERSAL` | `A01:2025` Broken Access Control | `CWE-22` | `HIGH` | Dynamic filesystem paths constructed from untrusted variables without normalization/containment checks |
| **SSRF & Insecure TLS** | `SEC-PY-SSRF-TLS` | `SEC-JV-SSRF-TLS` | `A02:2025` Security Misconfiguration | `CWE-295` | `HIGH` | `requests.*(verify=False)`, unvalidated URL targets, Java blind `X509TrustManager` / anonymous `HostnameVerifier` |
| **Debug / Auth Misconfig** | `SEC-PY-AUTH-CONFIG` | — | `A02:2025` Security Misconfiguration | `CWE-209` | `HIGH` | Production `DEBUG=True` and unprotected administrative routes |
| **CSRF Disabled** | `SEC-PY-CSRF` | `SEC-JV-AUTH-CONFIG` | `A01:2025` Broken Access Control | `CWE-352` | `HIGH` | `WTF_CSRF_ENABLED = False` in Python; Spring `.csrf().disable()` in Java (with comment-stripping pre-pass) |
| **Plaintext Password Auth** | `SEC-PY-INSECURE-AUTH` | `SEC-JV-INSECURE-AUTH` | `A07:2025` Authentication Failures | `CWE-287` | `HIGH` | Direct `==` or Java `String.equals()` credential comparisons instead of adaptive hashing & constant-time checks |
| **Broken Access Control** | — | `SEC-JV-BAC` | `A01:2025` Broken Access Control | `CWE-862` | `HIGH` | Administrative Spring endpoints missing `@PreAuthorize`, `@Secured`, or `@RolesAllowed` |

> *Note: OWASP `A03:2025` (Software Supply Chain Failures), `A06:2025` (Insecure Design), `A09:2025` (Security Logging & Alerting Failures), and `A10:2025` (Mishandling of Exceptional Conditions) are comprehensively documented in `kb/docs/` for RAG retrieval and developer education.*

---

## Code Quality Rules & AST Thresholds

`CodeAnalysisAgent` (`agents/code_analysis.py`) enforces clean-code and refactoring thresholds without false-positive bloat:

| Rule / Metric Constant | Threshold | Language(s) | Behavior & False-Positive Safeguards |
| :--- | :---: | :---: | :--- |
| **`MAX_COMPLEXITY`** | `10` | Python & Java | Computes cyclomatic complexity per function/method; escalates to `HIGH` when complexity `> 15`. |
| **`MAX_NESTING_DEPTH`** | `4` | Python & Java | Flags deeply nested `if`/`for`/`while`/`try` control-flow blocks. |
| **`MAX_FUNCTION_LINES`** | `50` | Python & Java | Flags overly long functions/methods requiring decomposition. |
| **`MAX_FILE_LINES`** | `300` | Python & Java | Flags monolithic source files. |
| **`MAX_PARAMETERS`** | `5` | Python & Java | Counts parameters excluding Python `self`/`cls`. |
| **`MAX_CLASS_METHODS` / `MAX_CLASS_LINES`** | `10` / `200` | Python & Java | Detects God Classes (excluding Python dunder methods). |
| **`MIN_DUPLICATE_LINES`** | `6` | Python & Java | Identifies repeated normalized statement sequences and merges overlapping spans. |
| **`ALLOWED_MAGIC_NUMBERS`** | `{0, 1, 2, -1, 100, 0.0, 1.0}` | Python & Java | Exempts keyword arguments, `UPPER_CASE` constants, and `secrets.token_*` / `os.urandom` byte-length arguments. |
| **Exception, Hygiene & Docs** | Rule-based | Python & Java | Flags bare/broad `except`/`catch` blocks, unused imports/variables, non-PEP8 / non-camelCase naming, and missing docstrings/Javadocs (exempts overridden methods inside Java anonymous inner classes). |

---

## Deterministic Scoring, Enterprise Dimensions & Quality Gate

### 1. Security & Quality Severity Scoring
- **Security Findings (`calculate_severity_score`):** Anchored to CWE CVSS v3.1 base values (`CWE-89/78/502: 9.8`, `CWE-22/918: 8.6`, `CWE-798: 8.5`, `CWE-352: 8.1`, `CWE-79/327/328/295/209: 7.5`, `CWE-330: 6.5`; fallback defaults: `CRITICAL=9.5`, `HIGH=8.0`, `MEDIUM=5.5`, `LOW=3.0`, `INFO=1.0`). Findings without confirmed taint flow receive a `-1.0` discount (floored at `4.0`).
- **Quality Findings (`calculate_quality_score`):** `god_class=8.0`, `cyclomatic_complexity=7.5`, `llm_design_smell=6.5`, `deep_nesting=6.0`, `long_function=5.5`, `duplicate_code=5.5`, `too_many_parameters=5.0`, `broad_exception=5.0`, `long_file=4.5`, `unused_import/variable=3.0`, `missing_docstring=2.5`, `poor_naming/magic_number=2.0`.

### 2. Capped Code Health Score (`0–100`)
Starting from `100`, `PRSummaryAgent` deducts severity penalties with diminishing-returns caps so numerous minor smells cannot hide critical security vulnerabilities:

| Severity Tier | Penalty Weight (`w`) | Diminishing-Returns Cap | Findings to Reach Cap |
| :--- | :---: | :---: | :---: |
| **CRITICAL** | `15` pts | `45` pts | `3` |
| **HIGH** | `8` pts | `32` pts | `4` |
| **MEDIUM** | `4` pts | `20` pts | `5` |
| **LOW** | `1` pt | `10` pts | `10` |
| **INFO** | `0` pts | `0` pts | — |

$$\text{Health Score} = \max\left(0,\; 100 - \sum_{\text{tier}} \min\big(n_{\text{tier}} \times w_{\text{tier}},\; \text{Cap}_{\text{tier}}\big)\right)$$

**Grade Scale:** `A` (`90–100`), `B` (`80–89`), `C` (`70–79`), `D` (`60–69`), `F` (`< 60`).

### 3. Multi-Dimensional Code Health Bar Chart & Quality Gate (`app/ui_components.py`, `app/app.py`)
In addition to the composite health score, `calculate_code_health_dimensions()` computes real-time `0–100` scores across **5 enterprise dimensions** rendered as a color-coded SVG horizontal bar chart (`build_dimension_bar_chart_svg`):
- 🛡️ **Security:** Penalized by OWASP/CWE findings weighted by severity.
- 🛠️ **Maintainability:** Penalized by code smells, God classes, long functions, duplication, and naming issues.
- ⚡ **Performance:** Penalized by nested-loop, regex, string-concatenation, and I/O efficiency findings.
- 🧩 **Complexity:** Penalized by high cyclomatic complexity, deep nesting, and excessive parameter counts.
- 🎯 **Reliability:** Penalized by broad exception catches, empty `catch` blocks, resource leaks, and null/None risks.
- **Quality Gate Status:** Automatically evaluates release readiness as **🔴 Failing** (any `CRITICAL`/`HIGH` issue), **🟡 Warning** (`score < 75` or `>= 3` `MEDIUM` issues), or **🟢 Passing** (clean/low-risk build).

---

## Developer Portal, Hybrid RAG Assistant & Report Exports

### 4-Tab Streamlit Workspace (`app/app.py`)
Configured with a high-contrast black / deep-navy / bright-blue developer theme (`.streamlit/config.toml`), file upload/paste intake (`.py` / `.java`), quick sample loaders, progress indicators, and `st.session_state` caching:
1. **📊 Overview:** 5-Dimension Enterprise Health Bar Chart, Quality Gate Status pill, Circular Health Gauge (`0–100` & Grade), Verified Fix Counter, Executive Summary & Top Risks, Severity Metric Cards, Donut & Bar Visualizations.
2. **🔍 Findings:** Multi-criteria filtering (severity, agent, category, text search), deterministic sorting, expandable finding cards with OWASP/CWE badges, side-by-side **Before / After** remediation code patches, **Verified Fix** badges, and an HTML-escaped line-highlighted code viewer.
3. **📋 PR Summary:** Prioritized Fix Roadmap ordered by impact and developer effort (`Order`, `Finding`, `Severity`, `Effort`, `Why First`), unified diff preview, and one-click downloads for **PDF**, **Markdown**, **HTML**, and **JSON**.
4. **💬 Ask the Assistant:** Context-aware conversational RAG Q&A with starter prompts, dynamic follow-up buttons, expandable KB source citations, grounding verification badges (`grounded=True/False`), and **Clear chat**.
- **Floating Bottom-Left Chatbot Shortcut Dock:** Pinned interactive `"💬 Ask AI Chatbot"` button in the bottom-left corner with a live indicator dot that jumps straight to Tab 4 from anywhere in the portal.

### 7-Section PDF Report Generator (`app/report_generator.py`)
Compiles multi-page, letter-sized audit PDFs via **ReportLab** + **Matplotlib** (`Agg` backend), handling zero findings, `100+` findings with automatic pagination, missing remediations, long wrapped code lines, and Unicode transliteration:
1. **Cover Page** (title, filename, language, timestamp, Health Score & Grade badge)
2. **Executive Overview**
3. **Severity Breakdown** (summary table + embedded Matplotlib bar/pie chart)
4. **Findings Summary Table** (ID, Type, Severity, Line, Category)
5. **Detailed Findings** (wrapped code snippet, explanation, OWASP/CWE mapping, verified Before/After patch)
6. **Prioritized Remediation Roadmap** (**Fix Now / Fix Next / Fix Later**)
7. **Overall Code Quality Assessment** (Strengths, Weaknesses, Health Score reasoning)

Sample generated PDFs are committed in `docs/demo_outputs/` (`review_py_small.pdf`, `review_py_medium.pdf`, `review_JavaComplex.pdf`).

---

## Empirical Evaluation & Benchmark Results

To prevent optimistic bias from rule tuning, evaluation metrics in `tests/eval/results/` are strictly separated into three distinct regimes:

### 1. Summary Across Evaluation Regimes

| Evaluation Dimension | Blind Held-Out Validation *(Primary Generalization, `heldout_report.md`)* | Dev Eval Baseline → Optimized *(7 Dev Samples, `eval_report.md`)* | Post-Fix Held-Out Re-Eval *(No Longer Blind, `heldout_after_fixes.md`)* |
| :--- | :---: | :---: | :---: |
| **Samples Evaluated** | `6` unseen files (`22` planted + `2` clean) | `7` files (`49` planted + `1` clean) | Same `6` files *(post-Step 2c fixes)* |
| **Overall Precision / Recall / F1** | **`0.8500` / `0.7727` / `0.8095`** (`17 TP, 3 FP, 5 FN`) | `0.8444 / 0.7755 / 0.8085` → **`1.0000 / 1.0000 / 1.0000`** | **`1.0000` / `1.0000` / `1.0000`** (`22 TP, 0 FP, 0 FN`) |
| **Security P / R / F1** | `0.9091` / `0.6667` / `0.7692` | `0.8571 / 0.6207 / 0.7200` → **`1.0000 / 1.0000 / 1.0000`** | **`1.0000` / `1.0000` / `1.0000`** (`15 TP`) |
| **Code Quality P / R / F1** | `0.7778` / `1.0000` / `0.8750` | `0.8333 / 1.0000 / 0.9091` → **`1.0000 / 1.0000 / 1.0000`** | **`1.0000` / `1.0000` / `1.0000`** (`7 TP`) |
| **Clean Sample False Positives** | `1` (`clean_scheduler.py`: Magic Number) / `0` (Java) | `0` (`py_clean.py`) | **`0` / `0`** |
| **Severity Accuracy / 3-Run Consistency** | **`100.0%`** (`17/17`) / **`100.0%`** (`20/20`) | **`100.0%`** (`49/49`) / **`100.0%`** (`49/49`) | **`100.0%`** (`22/22`) / **`100.0%`** (`22/22`) |
| **Remediation Specific / Pattern-Removed** | **`80.0%`** (`16/20`) | `55.6% / 53.3%` → **`75.5% / 75.5%`** (`37/49`) | **`77.3%`** (`17/22`) |
| **Remediation Syntax-Valid Rate** | **`100.0%`** (`20/20`) | `97.8%` → **`100.0%`** (`49/49`) | `95.5%` (`21/22` — untemplated `yaml.UnsafeLoader`) |
| **Two-Tier Verified Remediation Rate** | **`60.0%`** (`12/20`) | `22.2%` → **`69.4%`** (`34/49`) | **`68.2%`** (`15/22`) |
| **PDF Report Completeness** | **`100.0%`** (`6/6`) | **`100.0%`** (`7/7`) | **`100.0%`** (`6/6`) |

### 2. RAG Retrieval & Milestone 2 Benchmark Metrics
- **RAG Retrieval (`tests/eval/results/eval_report.md`, `20` in-scope + `3` out-of-scope prompts):**
  - **Hit@1:** `95.0%` (`19/20`) | **Hit@3:** `100.0%` (`20/20`) | **Precision@3:** `80.0%` *(up from `71.7%` baseline)*
  - **Assistant Grounded Citation Rate:** `100.0%` (`20/20`, up from `65.0%`) | **Expected-Source Citation Rate:** `95.0%` (`19/20`, up from `55.0%`)
  - **Out-of-Scope Refusal Accuracy:** `100.0%` (`3/3` cleanly declined)
- **Milestone 2 Planted Benchmark (`docs/milestone2_results.md`, `tests/evaluate.py`):** `26 TP / 0 FP / 0 FN`, **`F1 = 1.000`** across Python and Java vulnerable/safe modules (`tricky_safe.py`, `clean_module.py`, `TrickySafe.java`, `CleanService.java`).

---

## Project Milestones (Milestones 1–4)

| Milestone | Scope & Key Deliverables | Verification / Docs |
| :---: | :--- | :--- |
| **Milestone 1** | Python (`ast`) & Java (`javalang`) syntax pre-validators, Pydantic v2 schemas (`app/schemas.py`), 13-document OWASP Top 10:2025 & Clean Code KB (`kb/docs/`), idempotent ChromaDB ingestion (`113` chunks), local vector retriever. | `tests/test_parsers.py`, `tests/test_retriever.py` |
| **Milestone 2** | `BaseAgent`, `CodeAnalysisAgent`, `SecurityAgent` (22 rules, taint tracking, Shannon entropy, CVSS scoring, cached RAG evidence), parallel `Orchestrator`, dark-blue Streamlit UI, Markdown/HTML report (`app/report.py`), M2 benchmark (`26 TP, F1=1.000`). | `tests/test_code_analysis.py`, `tests/test_security.py`, `tests/test_orchestrator.py`, `tests/evaluate.py` |
| **Milestone 3** | `RemediationAgent` (two-tier verification), `PRSummaryAgent` (capped Code Health Score), offline RAG `ChatAssistant` (6-intent router & grounding guard), `ui_components.py`, 4-tab Streamlit developer portal & `AppTest` smoke suite. | `tests/test_remediation_and_pr_summary.py`, `tests/test_chat_assistant.py`, `tests/test_ui_components.py` |
| **Milestone 4** | ReportLab/Matplotlib 7-section PDF generator, dev & blind held-out evaluation harnesses, Step 2c general AST/security detector fixes, automated regression gates, multi-dimensional health bar chart & floating chatbot shortcut, final report (`docs/project_report.md`), demo script (`docs/demo_script.md`), and Agile/QA trackers (`docs/progress/`). | `tests/test_report_generator.py`, `tests/test_eval_regression.py`, `docs/evaluation_criteria_mapping.md` |

---

## Technology Stack & Pinned Dependencies

Core pinned packages in `requirements.txt` (tested on Python `3.10+` / local `venv` Python `3.14` on Windows):

| Category | Package / Library | Pinned Version | Role in System |
| :--- | :--- | :---: | :--- |
| **Web Portal** | `streamlit` | `1.65.0` | 4-tab dark-themed developer interface & downloads |
| **Data Contracts** | `pydantic` | `2.14.0` | Schema validation across orchestrator, agents & UI |
| **Parsers** | Python `ast` + `javalang` | stdlib / `0.13.0` | Deterministic Python AST & Java 8 lexical/AST parsing |
| **Vector Store & RAG** | `chromadb`, `sentence-transformers`, `langchain-text-splitters` | `1.5.9` / `6.1.0` / `1.1.3` | Offline `all-MiniLM-L6-v2` embeddings, `800/100` chunking & local HNSW cosine index |
| **PDF & Charts** | `reportlab`, `matplotlib`, `pypdf` | `5.1.0` / `3.11.2` / `6.20.0` | 7-section audit PDF compilation, embedded charts & structural PDF test parsing |
| **Testing & Config** | `pytest`, `pyyaml` | `9.1.1` / `6.0.3` | Automated test suites & evaluation validation |

---

## Installation & Usage

### 1. Clone the Repository
```bash
git clone https://github.com/Nithya-146/Code-Review-and-Security-Analysis.git
cd "Code Review and Security Analysis"
```

### 2. Create & Activate a Virtual Environment
```powershell
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1
```
```bash
# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Build / Refresh the Local Vector Knowledge Base *(Optional — idempotent)*
```bash
python kb/ingest.py
```
This chunks the `13` Markdown/text guides under `kb/docs/` into `113` cosine-indexed chunks inside `kb/chroma_db/`.

### 5. Launch the Streamlit Developer Portal
```bash
streamlit run app/app.py
```
Open **`http://localhost:8501`** in your browser. Use the sample buttons (*Load vulnerable Python sample*, *Load vulnerable Java sample*) or paste/upload any `.py` or `.java` file and click **🔍 Analyze code**.

### 6. Regenerate Demo PDF Reports *(Optional)*
```bash
python scripts/generate_demo_reports.py
```

---

## Testing & Evaluation Suite

The `tests/` directory contains **128 automated tests across 11 pytest modules** plus dedicated Milestone 2 and Milestone 4 evaluation harnesses:

```powershell
# Run the complete pytest test suite (128 tests across 11 modules)
pytest tests -q

# Run evaluation regression threshold gates only
pytest tests/test_eval_regression.py -v

# Run UI helper & Streamlit AppTest smoke suite
pytest tests/test_ui_components.py -v

# Run Milestone 4 full evaluation harness (dev samples + 20/3 RAG + 7 PDFs)
python tests/eval/run_eval.py

# Run Milestone 2 planted benchmark (10 Python & Java files)
python tests/evaluate.py
```

<details>
<summary><strong>Test Module Inventory (11 Modules, 128 Test Functions)</strong></summary>

| Test Module | Test Functions | Coverage Area |
| :--- | :---: | :--- |
| `tests/test_security.py` | `31` | OWASP Top 10:2025 detectors, taint tracking, Shannon entropy & Step 2c fixes |
| `tests/test_code_analysis.py` | `23` | Python AST & Java smells, complexity thresholds, scoring & clean-code exemptions |
| `tests/test_remediation_and_pr_summary.py` | `15` | Two-tier remediation verification, health score caps & prioritized fixes |
| `tests/test_chat_assistant.py` | `15` | 6-class intent routing, finding resolution, RAG grounding & out-of-scope refusal |
| `tests/test_report.py` | `10` | Risk tier calculation & standalone Markdown/HTML report exports |
| `tests/test_ui_components.py` | `9` | Filters, sorting, gauges, 5-dimension bar/radar charts & Streamlit `AppTest` smoke test |
| `tests/test_report_generator.py` | `6` | 7-section ReportLab PDF integrity (`pypdf`), `100+` pagination, Unicode & edge cases |
| `tests/test_orchestrator.py` | `5` | Concurrent `ThreadPoolExecutor` execution, agent timeouts & deduplication |
| `tests/test_retriever.py` | `5` | ChromaDB singleton initialization, semantic queries & hybrid reranking |
| `tests/test_eval_regression.py` | `5` | Threshold assertions protecting dev, held-out, RAG & PDF quality gates |
| `tests/test_parsers.py` | `4` | Python (`ast`) & Java (`javalang`) syntax pre-validation and metadata extraction |

</details>

---

## Repository Structure

```text
Code Review and Security Analysis/
├── .streamlit/
│   └── config.toml                     # Dark navy/blue Streamlit theme configuration
├── agents/                             # Multi-agent core implementations
│   ├── base.py                         # BaseAgent contract and fault-tolerant logging
│   ├── code_analysis.py                # Python AST & Java quality/complexity analyzer
│   ├── security.py                     # 22-rule OWASP/CWE scanner, taint & entropy engine
│   ├── remediation_agent.py            # Rule-based patch templates + two-tier verification
│   ├── pr_summary_agent.py             # Deterministic Code Health Score & PR summary synthesis
│   ├── chat_assistant.py               # Grounded RAG conversational assistant
│   └── orchestrator.py                 # Parallel ThreadPoolExecutor pipeline & dedup
├── app/                                # Application layer, parsers, UI & PDF generation
│   ├── app.py                          # 4-tab Streamlit portal + floating chatbot dock
│   ├── ui_components.py                # Pure UI helpers, SVG gauges/bar/radar charts & exports
│   ├── report_generator.py             # 7-section ReportLab + Matplotlib PDF generator
│   ├── report.py                       # Markdown & standalone HTML report generator
│   ├── python_parser.py                # Python AST pre-validator
│   ├── java_parser.py                  # Java javalang pre-validator
│   └── schemas.py                      # Pydantic v2 models & OWASPCategory enum
├── kb/                                 # Offline secure coding knowledge base & RAG store
│   ├── docs/                           # 13 OWASP Top 10:2025, SQLi, Secrets & Clean Code guides
│   ├── ingest.py                       # Text splitting & ChromaDB upsert pipeline (113 chunks)
│   ├── retriever.py                    # Cached Retriever singleton + hybrid dense-lexical reranker
│   └── chroma_db/                      # Local persistent ChromaDB storage
├── scripts/
│   └── generate_demo_reports.py        # Generates demo PDFs into docs/demo_outputs/
├── docs/                               # Architecture, academic reports, demo & QA trackers
│   ├── architecture.md                 # System design & workflow stages
│   ├── technical_documentation.md      # Component specs, formulas & RAG parameters
│   ├── project_report.md               # Comprehensive M1–M4 design & empirical evaluation report
│   ├── evaluation_criteria_mapping.md  # Official criteria, outcomes, modules & milestones map
│   ├── demo_script.md                  # Structured live presentation script
│   ├── milestone2_results.md           # Milestone 2 benchmark report
│   ├── notes.md                        # OWASP Top 10:2025 & security engineering handbook
│   ├── demo_outputs/                   # Generated demo PDFs (py_small, py_medium, JavaComplex)
│   └── progress/                       # Agile_Template, Defect_Tracker & Unit_Test_Plan spreadsheets
├── tests/                              # 128 pytest tests, benchmarks & sample fixtures
│   ├── eval/                           # run_eval.py + empirical results markdown/JSON reports
│   └── samples/                        # M2 planted, M4 dev & M4 blind held-out Python/Java files
├── LICENSE                             # MIT License
└── requirements.txt                    # Pinned Python dependencies
```

---

## Security Note on Synthetic Test Fixtures

> **Important:** All API keys, secret tokens, and credential strings located inside `tests/samples/` (including `tests/samples/heldout/`), `tests/test_security.py`, `tests/test_report_generator.py`, `tests/test_chat_assistant.py`, and `tests/test_remediation_and_pr_summary.py`—such as `AKIAIOSFODNN7EXAMPLE*`, `sk_live_*`, `ghp_*`, and `xoxb-*`—are **intentionally fabricated, non-functional synthetic test fixtures** used solely to validate `CWE-798` hardcoded-secret detection. No live secrets or `.env` files are stored in this repository.

---

## Known Limitations & Planned Future Work

### Current Constraints
- **Single-File Intraprocedural Scope:** Taint tracking runs per submitted file and does not trace call graphs across multiple files or framework dependency injection containers.
- **Java 8 Parser Coverage:** `javalang==0.13.0` reliably parses Java 8 syntax, while newer Java 17–21 features (`record`, text blocks, `switch` expressions) require upgrading to a modern parser backend.
- **Remediation Template Boundaries:** Structural smells (`God Class`, `Long Method`, `Deep Control Flow Nesting`, `Duplicate Code Block`, `Too Many Parameters`) intentionally provide advisory refactoring guidance rather than automated multi-block rewrites, and two idioms caught in Step 2c (`yaml.UnsafeLoader` and anonymous `HostnameVerifier`) still need dedicated automated patch templates (`95.5%` post-fix held-out syntax-valid rate).
- **Rule-Based Chat Composition:** `ChatAssistant` prioritizes deterministic citations and `100.0%` out-of-scope refusal without external LLM keys, trading free-form generative phrasing for strict grounding.

### Planned Roadmap
1. **Expand Remediation Templates:** Add verified templates for `yaml.UnsafeLoader` -> `yaml.safe_load`, Java anonymous `HostnameVerifier` / `X509TrustManager` remediation, and arbitrary SQL local variable names.
2. **Tree-Sitter AST Backend:** Support Java 17–21 syntax alongside additional languages (TypeScript/JavaScript, Go).
3. **Repository-Wide CI/CD Integration:** Cross-file taint propagation and automated GitHub Actions Pull Request annotations.
4. **Opt-In Hybrid LLM Synthesis:** Optional local or enterprise LLM explanation layer strictly gated behind verified AST findings and ChromaDB grounding checks.

---

## License

This project is licensed under the [MIT License](../../LICENSE) — see the [LICENSE](../../LICENSE) file for full details.
