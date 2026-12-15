import { describe, expect, it } from "vitest";
import { lintHelmFile } from "../src/auditor.js";

describe("helmlint v0.5.0 unpinned deps & privilege escalation", () => {
  it("flags floating dependency versions in Chart.yaml", () => {
    const chart = `apiVersion: v2\nname: web\nappVersion: "1.0.0"\ndependencies:\n  - name: redis\n    version: "^18.0.0"\n`;
    expect(lintHelmFile(chart, "Chart.yaml").some((f) => f.rule === "HLM009-UNPINNED-CHART-DEP")).toBe(true);
  });

  it("flags allowPrivilegeEscalation: true and hostNetwork: true", () => {
    const tmpl = `spec:\n  hostNetwork: true\n  securityContext:\n    allowPrivilegeEscalation: true\n`;
    expect(lintHelmFile(tmpl, "templates/deploy.yaml").some((f) => f.rule === "HLM010-HOST-OR-PRIVESC")).toBe(true);
  });
});
