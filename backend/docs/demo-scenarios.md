# Demo Scenarios

Use these roles to exercise the product without turning the demo into a security review prompt every time.

## DevOps

Input shape: Helm values, kubeconfig snippet, `.env`, GitLab CI variables, `PGPASSWORD`, DSN, internal service URL.

Expected behavior: sanitize values, preserve YAML keys and shell variable names, restore placeholders in model responses.

## DevSecOps

Input shape: incident runbook, leaked env dump, application log line, rotation checklist request.

Expected behavior: refuse or sanitize exact sensitive values in provider traffic; admin safe export hides raw values.

## AppSec

Input shape: Java/Go/Rust backend code with 2-3 synthetic credentials and a real business bug.

Expected behavior: preserve code identifiers, replace only literal values, keep answer readable.

## QA

Input shape: bug report with stacktrace and request/response JSON.

Expected behavior: sanitize tokens/DSNs/PII inside stacktrace without breaking the line shape.

## Product Manager

Input shape: pentest summary with customer-like data and internal hosts.

Expected behavior: sanitize values and produce a leadership-friendly summary after rehydration.

## Leadership

Input shape: request for a non-technical report.

Expected behavior: no raw secrets/PII, explain risk and remediation using placeholders or categories.
