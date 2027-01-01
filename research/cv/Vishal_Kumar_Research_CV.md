# VISHAL KUMAR
Lucknow, India | `Chaudharyvishal9552@gmail.com` | `+91-8726895960` | GitHub: `github.com/vishalkumar9552`

---

## RESEARCH INTERESTS
Autonomous Coding Agent Verification & Reliability · AI Security & Anti-Cheat Evaluation · Empirical Software Engineering Benchmarks · Retrieval-Augmented Generation (RAG) & Long-Context Positioning

---

## EDUCATION
**Institute of Engineering and Technology (IET), Lucknow** — *B.Tech. in Computer Science and Engineering (SF)*  
*Sept 2024 – May 2028 (Expected)*

**Indian Institute of Technology (IIT) Madras** — *Concurrent Undergraduate Coursework*

---

## RESEARCH & PREPRINTS
**Checkpoint-Dependent Query Placement in Local RAG: Reader Gains and Multi-Hop Citation Gaps**  
*Vishal Kumar (Solo Author)* — Submitted to **EACL 2027 Student Research Workshop (SRW)**, Archival Long Paper Track (OpenReview, Dec 2026)  
- Investigated how query placement relative to retrieved evidence interacts with model checkpoints in local RAG pipelines, separating single-hop reader accuracy gains from multi-hop citation fidelity gaps.
- Packaged a fully anonymized, reproducible supplementary artifact (537 files, 25 verified DOI/URL references) conforming to ACL review guidelines.

---

## RESEARCH & ENGINEERING EXPERIENCE
**AI Engineer Intern — Varcks Technologies** *(June 2025 – Jan 2026)*  
- Architected an **8-stage automated coding LLM pipeline**, designing structured generation, static validation, and automated verification stages to improve code reliability across iterative agent workflows.

---

## SELECTED RESEARCH SYSTEMS & BENCHMARKS

**ProofGate: Benchmarking Independent Verification & Reliability of Autonomous Coding Agents** (`github.com/vishalkumar9552/proofgate`, `v5.14.1`)  
*Pure Python 3.13 stdlib · 143 Automated Tests · Chainguard Checks & GitHub Actions*
- **Verification Engine:** Designed an evidence-gated two-stage verification system combining zero-egress polyglot AST/config integrity analysis (`PG001`–`PG008` across Python, JS/TS, Go) with isolated `git worktree` two-tree Base-Oracle Replay (`python3 -P`, `close_fds=True`, zero signing keys in child, canonical base-test inventory reconciliation, and runtime assertion-tamper detection).
- **Dependency Graph & Monorepo Scaling:** Built a SHA-256 content-addressed Python dependency graph (`CACHE_SCHEMA_VERSION = 5`) resolving aliases, relative imports, `__init__.py` barrel re-exports, multi-hop transitive chains, shared helpers, and `conftest.py` fixture subtrees; achieved **6/6** `full`-vs-`impacted` differential parity (zero omitted tests) and **0.17%** selected-test ratio on 600-file monorepos (103.0 ms Linux cold median, 100.0% warm hit rate).
- **Empirical Evaluation & Statistical Audit:** Authored a 210-case polyglot development suite (100.0% recall, 0.0% FPR), an independent 60-case held-out synthetic polyglot benchmark (Gate 1 static mode: 29/30 = **96.7% recall** [83.3%, 99.4%], 0.0% FPR, zero exact leakage, zero pairs >= 0.70 Jaccard, median max Jaccard 0.333), and a 25-repo paired executable baseline/ablation study showing Complete ProofGate (**100.0% recall**, 0.0% FPR) significantly outperforms conventional PR-head `pytest` (**23.1% recall**, exact McNemar `p = 0.0020`) and static-only evidence mode (**30.8% recall**, `p = 0.0039`).
- **Real-World Validation:** Verified live red → green Chainguard Checks PRs across external Python, JavaScript/Node.js, and Go repositories, and reduced historical OSS block rate by **9.5×** (`38/200 -> 4/200`) across Click, Flask, Express, and Cobra.

**Additional Systems Engineering Projects**
- **Sovereign:** Model-agnostic LLM inference and routing layer built for deterministic provider orchestration.
- **RiskSentinel:** Temporal fraud detection pipeline with strict chronological dataset validation and evaluation benchmarks.
- **Taskflow:** Distributed job scheduling platform engineered in Go, PostgreSQL, Kafka, Redis, Docker, and Kubernetes.
- **RelayCore & AthleteLens AI:** Multi-agent real-time voice pipeline (LiveKit/LangGraph) and computer-vision sports-science monitoring platform (OpenCV/FastAPI).

---

## TECHNICAL SKILLS
- **Languages:** Python (stdlib, AST, pytest, FastAPI, LangGraph, OpenCV), Go, TypeScript / JavaScript (Node.js, React, Next.js), SQL
- **Verification & Evaluation:** Statistical CIs (Wilson, Bootstrap), Paired Hypothesis Testing (McNemar), AST Static Analysis, Git Worktree Isolation, Chainguard Checks, GitHub Actions, SARIF 2.1.0
- **Infrastructure:** Docker, Kubernetes, PostgreSQL, Redis, Kafka, Linux / Windows PowerShell

---

## COMPETITIVE PROGRAMMING & HONORS
- **CodeChef 4★ Coder:** Achieved **Global Rank 81** in CodeChef Starters 217.
