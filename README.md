# helmlint

Zero-dependency local **Helm Chart Security & Best-Practice Auditor** — catches `:latest` tags, plaintext secrets in `values.yaml`, missing `appVersion`, deprecated K8s APIs, unquoted `{{ .Values... }}` YAML coercion bugs, empty `resources: {}`, root containers, and missing `checksum/` rollout annotations in CI.

## Quick Start

```bash
npx @farryq/helmlint --demo
npx @farryq/helmlint charts/ --sarif > helmlint.sarif
```

## License
MIT
