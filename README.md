# security-analysis-toolkit

Python implementations of four security analysis tools,
built for UQ's CYBR3000 Information Security course

## Features
- **Attack-tree analysis**: computes attack paths, minimum cost and minimum steps for AND/OR trees
- **Risk assessment**: ranks risks with a likelihood × consequence matrix
- **Vulnerability prioritisation**: assigns severity and remediation actions based on a configurable policy
- **Network attack detection**: parses TCP capture logs, detects vertical port scans and SYN floods, and generates simulated firewall rules

## Tech
Python 3.12, standard library only

Note: These tools use simplified models for learning purposes and are not production-ready security tools.
