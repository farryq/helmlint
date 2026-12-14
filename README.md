# helmlint

Zero-dependency local **Helm Chart Security & Best-Practice Auditor** — catches `:latest` tags, plaintext secrets in `values.yaml`, missing `appVersion`, deprecated K8s APIs, unquoted `{{ .Values... }}` YAML coercion bugs, empty `resources: {}`, root containers, and missing `checksum/` rollout annotations in CI.

## Quick Start

```bash
npx @farryq/helmlint --demo
npx @farryq/helmlint charts/ --sarif > helmlint.sarif
```

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/helmlint . --save-baseline .helmlint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/helmlint . --baseline .helmlint-baseline.json --fail-on high --markdown
```

Supports optional `.helmlintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// helmlint-disable-next-line RULE_ID
# helmlint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/helmlint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: helmlint.sarif
```
