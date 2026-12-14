import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("helmlint", () => {
  it("catches all 8 Helm chart security and reliability issues and emits SARIF 2.1.0", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("HLM001-LATEST-IMAGE-TAG")).toBe(true);
    expect(rules.has("HLM002-PLAINTEXT-SECRET-VALUES")).toBe(true);
    expect(rules.has("HLM003-MISSING-APP-VERSION")).toBe(true);
    expect(rules.has("HLM004-DEPRECATED-API-VERSION")).toBe(true);
    expect(rules.has("HLM005-UNQUOTED-TEMPLATE-VALUE")).toBe(true);
    expect(rules.has("HLM006-MISSING-RESOURCES-VALUES")).toBe(true);
    expect(rules.has("HLM007-RUN-AS-ROOT-VALUES")).toBe(true);
    expect(rules.has("HLM008-MISSING-CHECKSUM-ANNOTATION")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
