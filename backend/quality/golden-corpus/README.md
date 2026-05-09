# Golden Corpus

The corpus is the regression suite for sanitization quality. Each case stores the original user-like prompt, the expected safety class, and assertions about code-shape preservation.

Target coverage:

- Java, Go, Rust, Python source files
- `.env`, shell, YAML, Helm, kubeconfig, GitLab CI, GitHub Actions
- SQL, stacktraces, README snippets
- Slack/PM/security-audit text
- Documents with passport/PINFL/INN/bank account examples
- Multi-turn rehydration prompts where the model repeats placeholders

Rules:

- Use synthetic values only.
- Prefer signed `__GWV1_*__` placeholders in expected output.
- Every code-like case must assert that identifiers/imports/types/property names are preserved.
- Every URL/DSN case must assert semantic rehydration works after model mutation.

Suggested file format:

```json
{
  "id": "java-mobile-bank-001",
  "role": "backend-dev",
  "input": "source-like prompt text",
  "expected": {
    "decision": "sanitize",
    "must_contain": ["__GWV1_DB_PASSWORD_"],
    "must_not_contain": ["real synthetic secret"],
    "preserve_identifiers": ["TransferService", "requestId"]
  }
}
```
