import unittest
from unittest.mock import MagicMock, patch
import os
import sys

# Add the audit_engine directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../audit_engine'))
import iam_auditor

class TestRevolutIAM(unittest.TestCase):
    def setUp(self):
        self.guard = iam_auditor.RevolutIAMGuard()

    @patch('boto3.client')
    def test_wildcard_detection(self, mock_boto):
        # Scenario: Insecure Wildcard Policy
        insecure = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        report = self.guard.audit_role_policies(mock_policy=insecure)
        
        self.assertEqual(report["status"], "NON-COMPLIANT")
        self.assertEqual(len(report["findings"]), 2)

    @patch('boto3.client')
    def test_compliant_policy(self, mock_boto):
        # Scenario: Minimal compliant policy
        compliant = {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::my-bucket/*"}]}
        report = self.guard.audit_role_policies(mock_policy=compliant)
        
        self.assertEqual(report["status"], "COMPLIANT")
        self.assertEqual(len(report["findings"]), 0)

if __name__ == '__main__':
    unittest.main()
