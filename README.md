# [GUARD] Rev-IAM-Guard: Automated Least-Privilege Audit

## Project Overview
This PoC demonstrates an **Automated IAM Governance Workflow** designed for the high-security and high-scale requirements of the Revolut "Financial Super App."

The utility provides an intelligent audit engine that scans IAM roles for "Over-Privileged" configurations (e.g., AdministratorAccess or wildcard permissions) and automatically generates least-privilege remediation policies.

## [FEATURE] The Edge: Why This Matters for Revolut
*   **Built In-House Logic:** Specifically designed as a custom security tool, matching the Revolut philosophy of building core infrastructure in-house.
*   **Automated Compliance:** Reduces the manual toil for the Security Operations team by providing automated remediation suggestions.
*   **Shift-Left Hardening:** Can be integrated into CI/CD pipelines to prevent over-privileged roles from reaching production environments.

## [STACK] Technical Stack
*   **Language:** Python 3.x
*   **Library:** Boto3 (AWS SDK)
*   **Domain:** Cloud Security / IAM Governance / FinSec
*   **Verification:** Unittest / Pytest

## [START] How It Works
1.  **Ingest:** The engine ingest current IAM policy documents for a target role.
2.  **Audit:** The logic scans for dangerous patterns, specifically focusing on `Action: *` and `Resource: *` combinations.
3.  **Harden:** If violations are found, the engine generates a restrictive, least-privilege JSON policy.
4.  **Report:** A professional security report is generated with a timestamped audit trail.

## [SETUP] Local Verification
You can simulate the IAM audit locally:
```bash
# Run the automated audit simulation
make audit
```

---
**Built for the Revolut Cloud Security & Platform Engineering Teams.**
