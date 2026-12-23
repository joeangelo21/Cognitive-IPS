

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB.svg)](https://www.python.org/)
[![Data Plane: nftables](https://img.shields.io/badge/Enforcement-nftables%20(inet)-22C55E.svg)](firewall.py)
[![Capture: Scapy + BPF](https://img.shields.io/badge/Telemetry-Scapy%20%2B%20BPF-F59E0B.svg)](sentinel.py)

**Cognitive-IPS** is a modular, privacy-preserving host/edge Intrusion Prevention System (IPS) prototype written in Python. It couples kernel-assisted packet filtering (BPF) and stateful `nftables` enforcement with multi-scale behavioral risk scoring, bounded-memory source tracking, IPv6 `/64` prefix aggregation, persistent ban recovery, and optional local LLM triage via Ollama.

> **Scope & Maturity Note:** This repository is an experimental security engineering prototype validated primarily through deterministic scenario tests (`test_scenarios.py`). In this codebase, *"cognitive"* refers to stateful multi-signal scoring, temporal correlation, and bounded adaptation—not production deep-learning inference on the packet path.

---

## Architecture Overview

The control plane and data plane are decoupled into explicit modules to keep packet ingestion fast, state bounded, and enforcement auditable:

```text
+-----------------------------------------------------------------------+
|                           Network Interface                           |
+-----------------------------------+-----------------------------------+
                                    | Raw L2/L3 frames (IPv4/IPv6)
                                    v
                     +------------------------------+
                     |  sentinel.py (Capture Layer) |
                     |  Scapy + BPF pre-filter      |
                     |  RotatingFileHandler logs    |
                     +--------------+---------------+
                                    | Structured telemetry stream
                                    v
+-------------------+  +------------------------------+  +--------------+
|     config.py     |->|  audit.py (Decision Engine)  |<-|   audit log  |
| Thresholds, caps, |  |  Multi-window scoring        |  |  Persistence |
| /64 agg, allowlist|  |  False-positive guards       |  |  & restore   |
+-------------------+  |  Optional Ollama triage      |  +--------------+
                       |  rich TUI dashboard          |
                       +--------------+---------------+
                                      | Dry-run / Enforce decision
                                      v
                     +------------------------------+
                     | firewall.py (nftables Plane) |
                     | inet cognitive_ips           |
                     | blocklist4 / blocklist6      |
                     | Kernel element timeouts      |
                     +--------------+---------------+
                                    |
                                    v
                     +------------------------------+
                     | Linux Kernel (prerouting)    |
                     | High-priority drop (-300)    |
                     +------------------------------+
Core Modules & ResponsibilitiesModuleRoleKey Engineering Controlssentinel.pyTelemetry & Capture LayerIPv4/IPv6 capture via scapy; kernel-level BPF filters to drop trusted/local traffic early; compact structured logs rotated with RotatingFileHandler.config.pyPerimeter & Policy ConfigSingle source of truth for risk weights, windows, allowlists, protected prefixes, host IP auto-detection (hostname -I), memory caps, and IPv6 /64 normalization.audit.pyCorrelation & Decision EngineTails Sentinel logs; evaluates multi-scale behavioral signals (fast/polite/stealth scans, lateral_slow_445, beacon_4444); manages ban persistence/restoration; renders rich UI; optional Ollama (qwen2.5-coder:3b) triage with prompt-injection boundaries.firewall.pyEnforcement BackendManages inet cognitive_ips and timeout-backed blocklist4 / blocklist6 sets; supports dry-run inspection, atomic add/delete/flush operations, and live enforcement.test_scenarios.pyVerification HarnessDeterministic regression suite covering scan cadences, benign high-throughput traffic, IPv6 /64 aggregation, bounded state caps, nft command synthesis, and ban restoration.Threat Model & Detection DesignBehavioral SignalsMulti-Scale Port & Probe Correlation: Tracks aggressive bursts as well as low-and-slow reconnaissance (e.g., -T2/-T1-style pacing) and anomalous TCP flag probes (NULL, FIN, Xmas).Lateral Movement & C2 Cadence: Incorporates service-aware and periodicity signals validated against SMB (:445) burst scenarios (lateral_slow_445) and recurring callback intervals (beacon_4444).IPv6 Evasion Mitigation: Aggregates rotating Interface Identifiers (IIDs) into /64 keys for non-protected ranges while honoring explicit protected prefixes and discarding malformed addresses.False-Positive & Resource-Exhaustion GuardsBenign Traffic Differentiation: Explicitly tested against multi-port legitimate clients, high-rate CDN downloads (e.g., 3,000 pkt/s), and SYN bursts to :443 to reduce self-inflicted DoS risk.Bounded State: Enforces hard cardinality ceilings (e.g., tracked sources and per-source port sets) so noisy or spoofed traffic cannot trigger unbounded user-space memory growth.Ephemeral Kernel Containment: Uses nftables set element timeouts (e.g., 3600s) so expirations happen in the kernel without Python sweep loops, paired with audit log hydration on restart.Explicit Limitations (Non-Goals in Current State)No Line-Rate Kernel Benchmarks: Passing test_scenarios.py verifies state transitions and command generation, not packet-drop behavior under NIC ring saturation or nft atomic failure modes.Shared-Prefix Collateral Risk: /64 aggregation counters IID rotation but can increase blast radius on networks where multiple benign hosts share a prefix.Adversarial Jitter & Eviction: Fixed tracking caps and heuristic thresholds remain vulnerable to coordinated distributed noise or heavily randomized beacon jitter.LLM Triage Isolation: Local model triage is optional and non-authoritative; it must never bypass deterministic allowlists or be treated as a cryptographic/formal verifier.Prerequisites & InstallationOS: Linux with nftables and iproute2 (tested across Kali, WSL, and native Linux lab setups)Runtime: Python 3.8+Python Dependencies: scapy, requests, richBashsudo apt update && sudo apt install -y nftables iproute2
pip install scapy requests rich
Operational UsageRaw socket capture and nftables mutations require elevated privileges (CAP_NET_RAW / CAP_NET_ADMIN or root).Start packet telemetry (sentinel.py)Bashsudo python3 sentinel.py --iface eth0
Run decision & audit engine (audit.py)Bash# Dry-run mode (default): scores events and renders dashboard without mutating nftables
sudo python3 audit.py

# Enforce mode: applies live timeout bans to inet cognitive_ips sets
sudo python3 audit.py --enforce

# Deterministic behavioral mode: disables local Ollama triage
sudo python3 audit.py --no-llm
Verification & Quality GatesBashpython3 test_scenarios.py
Validates:Fast (t=1s), polite (-T2), stealth (-T1), and NULL/FIN/Xmas scan detection.Non-blocking behavior on legitimate clients, CDN transfers, and :443 SYN traffic.IPv6 /64 aggregation, protected prefix handling, and malformed IP rejection.Source/port tracking caps and nft add/delete/flush/enforce command synthesis.Ban audit log formatting, state restoration, lateral_slow_445, and beacon_4444.Repository Hygiene & ContributingKeep generated artifacts (.env, __pycache__/, local logs/dumps) out of version control via .gitignore.Run python3 test_scenarios.py and inspect git diff --stat prior to opening a PR or pushing to main.Treat README.md claims as a contract: update the threat model and limitations sections whenever detection windows, caps, or enforcement hooks change.LicenseLicensed under the MIT License.

ModulesComponentResponsibilityKey Controlssentinel.pyPacket telemetryScapy capture, BPF early drop, rotated structured logsconfig.pyPolicy & boundsThresholds, allowlists, hostname -I self-protection, /64 aggregation, capsaudit.pyScoring & TUIMulti-scale scans, lateral_slow_445, beacon_4444, restore, rich UI, Ollama triagefirewall.pyData-plane enforcementinet cognitive_ips, blocklist4/blocklist6, timeout elements, dry-run/enforcetest_scenarios.pyRegression harnessCadences, benign traffic, IPv6 /64, memory caps, nft output, log recoveryDetection & ContainmentMulti-scale correlation: Covers fast bursts, low-and-slow scans (-T2/-T1 profiles), anomalous TCP flags (NULL, FIN, Xmas), SMB :445 bursts (lateral_slow_445), and periodic callbacks (beacon_4444).IPv6 normalization: Aggregates rotating IIDs into /64 keys outside protected prefixes and drops malformed addresses.False-positive & DoS guards: Checked against legitimate multi-port clients, high-rate CDN traffic, and :443 SYN bursts; enforces hard caps on tracked sources and per-source ports.Kernel-managed TTLs: Delegates ban expiration to nftables set timeouts (e.g., 3600s) and hydrates active state from audit logs on restart.Known LimitationsSimulation vs. line rate: test_scenarios.py validates logic and command synthesis, not NIC ring saturation, packet loss, or atomic nft failure modes.Prefix collateral: /64 aggregation mitigates IID rotation at the cost of wider blast radius on shared prefixes.Adversarial drift: Fixed caps and heuristic weights can degrade under distributed noise or heavy beacon jitter.Non-authoritative LLM path: Optional Ollama triage (qwen2.5-coder:3b) never overrides deterministic allowlists or acts as a formal verifier.Setup & UsageRequires Linux (nftables, iproute2), Python 3.8+, and CAP_NET_RAW / CAP_NET_ADMIN (or root) for live capture and enforcement.Bashsudo apt update && sudo apt install -y nftables iproute2
pip install scapy requests rich
Bash# 1. Capture
sudo python3 sentinel.py --iface eth0

# 2. Audit (dry-run default)
sudo python3 audit.py

# 3. Live enforcement
sudo python3 audit.py --enforce

# 4. Disable local LLM triage
sudo python3 audit.py --no-llm

# 5. Run regression suite
python3 test_scenarios.py
Contributing & HygieneExclude .env, __pycache__/, and local logs/dumps via .gitignore. Run python3 test_scenarios.py and check git diff --stat before pushing to main; keep this document aligned with any changes to windows, caps, or hooks.LicenseMIT License. See LICENSE.
