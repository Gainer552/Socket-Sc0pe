Socket Sc0pe

Overview
Socket Sc0pe is a host-based socket inspection and exposure analysis tool designed
to answer one core defensive-security question:

    "Why is this listening?"

Rather than simply listing open ports, Socket Sc0pe attributes every listening
socket to its owning process, execution context, and risk profile. The tool
classifies each socket as Normal, Anomaly, or Threat using strict, security-first
heuristics suitable for blue-team and defensive use.

Socket Sc0pe is intentionally conservative and visibility-focused. It is not a
network IDS, packet sniffer, or malware scanner. It is a listener attribution
and exposure analysis utility.

Primary Use Cases
- Detect unauthorized TCP listeners and bind shells.
- Identify backdoors exposed via listening sockets.
- Attribute listeners to processes, binaries, and execution paths.
- Detect volatile execution (e.g., /tmp, /dev/shm).
- Highlight kernel-level and user-space exposure.
- Validate system hardening and attack surface reduction.
- Support incident response and forensic triage.

Key Features
- Enumerates TCP LISTEN and UDP UNCONN sockets.
- Supports IPv4 and IPv6 (including interface-scoped addresses).
- Attributes listeners to:
  - Process name.
  - PID
  - Executable path.
  - Kernel vs user-space.

- Detects:
  - Volatile-path execution (/tmp, /dev/shm).
  - Deleted executables (fileless-style execution).
  - Environment-based injection (LD_PRELOAD, LD_LIBRARY_PATH).
  - Kernel-owned wildcard listeners.

- Strict classification:
  - Normal (expected, allow-listed behavior).
  - Anomaly (legitimate but security-relevant exposure).
  - Threat (high-confidence malicious or dangerous exposure).

- Color-coded terminal output
- Structured table output.
- Logs full results to a timestamped .txt file.
- Log file is made immutable (chattr +i) when supported.

Classification Philosophy
Socket Sc0pe treats listening sockets as exposure, not just configuration.

A TCP LISTEN socket is considered inherently higher risk than a passive UDP
socket. Any listener that exhibits attacker tradecraft (volatile execution,
deleted binaries, injection indicators, or hidden processes) is escalated to
Threat immediately.

The goal is to:
- Minimize false negatives for exposed backdoors.
- Avoid false positives from normal desktop and system services.
- Clearly separate "interesting" from "dangerous".

What Socket Sc0pe Can Detect
- Bind shells and backdoor listeners.
- Implants exposing TCP services.
- Fileless or transient execution listening on the network.
- Kernel-level listeners requiring review.
- Unexpected services bound to all interfaces.

What Socket Sc0pe Does NOT Do
- Packet inspection or deep network analysis.
- Outbound C2 detection.
- Memory-only implants without listeners.
- Persistence detection outside of sockets.
- Automated remediation (by design).

Usage
Run with root privileges for full visibility: sudo ./socketsc0pe.sh

Results will:
- Print to the terminal in a structured table.
- Be written to a timestamped log file in the current directory.
- Have the log file marked immutable when possible.

Security Model
Socket Sc0pe assumes:
- The host may already be compromised.
- Attackers may hide under legitimate-looking processes.
- Exposure itself is a security event.

The tool is designed to surface risk, not to decide intent with absolute certainty.

Project Status
Socket Sc0pe is a defensive security tool intended for:
- Security practitioners.
- System administrators.
- Incident responders.
- Advanced users performing host hardening.

It is suitable for workstation and server environments where understanding
listening exposure is critical.

Legal Disclaimer
Socket Sc0pe is provided "as is", without warranty of any kind, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose, and noninfringement.

This tool is intended for defensive and lawful security purposes only.
You are solely responsible for ensuring that your use of this software
complies with all applicable laws, regulations, and organizational policies.

The authors and contributors of Socket Sc0pe shall not be held liable for any
damages, losses, or legal consequences arising from the use, misuse, or
interpretation of the information provided by this tool.

Use of Socket Sc0pe constitutes acceptance of this disclaimer.