import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__"]);

export function lintHelmFile(content: string, fileLabel = "values.yaml"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const base = path.basename(fileLabel).toLowerCase();

  if (base === "chart.yaml" && !/^\s*appVersion\s*:/m.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "HLM003-MISSING-APP-VERSION",
      severity: "low",
      message: "Chart.yaml omits appVersion, making deployed application releases harder to trace.",
      fix: 'Add appVersion: "1.0.0" to Chart.yaml.',
    });
  }

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) return;

    if (/^\s*tag\s*:\s*['"]?latest['"]?\s*$/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM001-LATEST-IMAGE-TAG",
        severity: "high",
        message: 'Mutable image tag "latest" in Helm values breaks reproducible rollbacks.',
        fix: "Pin an immutable semver tag or SHA256 digest in values.yaml.",
      });
    }

    if (/\b(?:password|apiKey|secretKey|clientSecret|dbPassword|token)\s*:\s*['"]?[^'"{\s]{8,}['"]?/i.test(raw) && !/\{\{/.test(raw) && !/changeme|example|placeholder/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM002-PLAINTEXT-SECRET-VALUES",
        severity: "critical",
        message: "Plaintext secret or credential detected in Helm values.yaml.",
        fix: "Use ExternalSecrets, SealedSecrets, or existingSecret references instead of plaintext values.",
      });
    }

    if (/\bapiVersion\s*:\s*(?:extensions\/v1beta1|networking\.k8s\.io\/v1beta1|batch\/v1beta1|policy\/v1beta1)\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM004-DEPRECATED-API-VERSION",
        severity: "high",
        message: "Deprecated/removed Kubernetes apiVersion used in Helm template.",
        fix: "Upgrade to stable v1 APIs (apps/v1, networking.k8s.io/v1, batch/v1).",
      });
    }

    if (/^\s*value\s*:\s*\{\{\s*\.Values\.[A-Za-z0-9_.-]+\s*\}\}\s*$/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM005-UNQUOTED-TEMPLATE-VALUE",
        severity: "medium",
        message: "Unquoted Helm template {{ .Values... }} in env value can trigger YAML bool/int coercion bugs.",
        fix: "Pipe through quote: value: {{ .Values.foo | quote }}.",
      });
    }

    if (/^\s*resources\s*:\s*\{\s*\}\s*$/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM006-MISSING-RESOURCES-VALUES",
        severity: "medium",
        message: "Empty resources: {} in values.yaml leaves pods without CPU/memory requests or limits.",
        fix: "Define sane default requests and limits in values.yaml.",
      });
    }

    if (/\b(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b|privileged\s*:\s*true\b)/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM007-RUN-AS-ROOT-VALUES",
        severity: "high",
        message: "Helm securityContext permits root or privileged container execution.",
        fix: "Set runAsNonRoot: true, privileged: false, and a non-zero runAsUser.",
      });
    }

    if (base === "chart.yaml" && /^\s*version\s*:\s*['"]?(?:\*|[\^~]\d|x)/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM009-UNPINNED-CHART-DEP",
        severity: "medium",
        message: "Chart.yaml dependency uses a floating/wildcard version range, risking unexpected breaking upgrades.",
        fix: 'Pin exact semver dependency versions (e.g. version: "12.4.1") in Chart.yaml.',
      });
    }

    if (/\b(?:allowPrivilegeEscalation\s*:\s*true\b|hostNetwork\s*:\s*true\b)/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HLM010-HOST-OR-PRIVESC",
        severity: "critical",
        message: "Helm manifest enables allowPrivilegeEscalation: true or hostNetwork: true.",
        fix: "Set allowPrivilegeEscalation: false and disable hostNetwork.",
      });
    }
  });

  if (/kind:\s*Deployment\b/.test(content) && /configMapRef|secretRef/.test(content) && !/checksum\//.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "HLM008-MISSING-CHECKSUM-ANNOTATION",
      severity: "low",
      message: "Deployment mounts ConfigMap/Secret without a checksum/* pod annotation (config changes won't trigger rollout).",
      fix: 'Add checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }} under pod annotations.',
    });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintHelmFile(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): AuditReport {
  const values = `image:\n  repository: acme/web\n  tag: latest\nsecretKey: "SuperSecretHelmKey99!"\nresources: {}\nsecurityContext:\n  runAsUser: 0\n`;
  const tmpl = `apiVersion: extensions/v1beta1\nkind: Deployment\nspec:\n  env:\n    - name: MODE\n      value: {{ .Values.mode }}\n  envFrom:\n    - configMapRef:\n        name: app-cfg\n`;
  const chart = `apiVersion: v2\nname: acme-web\nversion: 0.1.0\n`;
  return buildReport(
    [
      ...lintHelmFile(values, "values.yaml"),
      ...lintHelmFile(tmpl, "templates/deployment.yaml"),
      ...lintHelmFile(chart, "Chart.yaml"),
    ],
    3
  );
}
