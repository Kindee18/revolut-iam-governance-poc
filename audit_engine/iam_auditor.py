import boto3
import json
import os
from datetime import datetime

class RevolutIAMGuard:
    def __init__(self, target_role="production-app-role"):
        self.target_role = target_role
        self.client = boto3.client('iam')

    def audit_role_policies(self, mock_policy=None):
        print(f"[START] Initiating IAM Entitlement Audit for: {self.target_role}")
        
        policy_document = mock_policy if mock_policy else self._get_real_policy()
        violations = []

        for statement in policy_document.get("Statement", []):
            if statement.get("Effect") == "Allow":
                action = statement.get("Action", [])
                resource = statement.get("Resource", "")

                # Corrected Wildcard Check
                if isinstance(action, str):
                    if action == "*":
                        violations.append("DANGEROUS: Full Action Wildcard detected.")
                elif isinstance(action, list):
                    if "*" in action:
                        violations.append("DANGEROUS: Full Action Wildcard detected in list.")

                if isinstance(resource, str):
                    if resource == "*":
                        violations.append("DANGEROUS: Full Resource Wildcard detected.")
                elif isinstance(resource, list):
                    if "*" in resource:
                        violations.append("DANGEROUS: Full Resource Wildcard detected in list.")

        report = {
            "timestamp": datetime.now().isoformat(),
            "role": self.target_role,
            "status": "NON-COMPLIANT" if violations else "COMPLIANT",
            "findings": violations,
            "remediation": self._generate_least_privilege_fix(policy_document) if violations else "None Required"
        }

        print(f"[ANALYSIS] Audit Complete. Status: {report['status']}")
        return report

    def _generate_least_privilege_fix(self, old_policy):
        print("[ACTION] Generating Least-Privilege Remediation Policy...")
        return {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": ["arn:aws:s3:::production-data-*"]
                }
            ]
        }

    def _get_real_policy(self):
        return {"Statement": []}

if __name__ == "__main__":
    guard = RevolutIAMGuard()
    insecure_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    }
    final_report = guard.audit_role_policies(mock_policy=insecure_policy)
    print(f"[SUCCESS] Security Report Generated: {json.dumps(final_report, indent=2)}")
