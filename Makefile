.PHONY: audit test help

help:
	@echo "Rev-IAM-Guard: Automated IAM Least-Privilege Audit"
	@echo ""
	@echo "Usage:"
	@echo "  make audit    Run the IAM entitlement audit (simulation)"
	@echo "  make test     Run unit tests for the audit logic"

audit:
	@echo "[START] Starting IAM Guard Audit..."
	@python3 audit_engine/iam_auditor.py

test:
	@echo "[SETUP] Running logic verification..."
	@python3 -m unittest tests/test_iam.py
