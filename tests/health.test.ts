import { describe, expect, test } from "bun:test";
import {
  defineE2EEProviderManifest,
  type E2EECertificationReport,
} from "../src";
import { createE2EEHealthChecks, type E2EEHealthOptions } from "../src/health";

const DAY = 86_400_000;
const completed = new Date("2026-08-26T12:00:00.000Z").getTime();
const manifest = defineE2EEProviderManifest({
  contract: 1,
  costModel: "free",
  description: "Health fixture",
  id: "fixture",
  packageName: "@absolutejs/e2ee-fixture",
  protocols: ["MLS-1.0"],
  roles: ["messaging"],
  runtimes: ["bun"],
  security: {
    assurance: "audited",
    auditUrls: ["https://example.com/audit.pdf"],
    forwardSecrecy: true,
    operatorCanDecrypt: false,
    postCompromiseSecurity: true,
    postQuantum: false,
    privateKeyProtection: "non-exportable",
    supportedModes: ["strict-e2ee"],
  },
  version: "0.1.0",
});
const report = (
  overrides: Partial<E2EECertificationReport> = {},
): E2EECertificationReport => ({
  audits: [
    {
      auditor: { id: "security-lab", name: "Security Lab" },
      completedAt: "2026-08-25T12:00:00.000Z",
      findings: { unresolvedCritical: 0, unresolvedHigh: 0 },
      reportDigestSha256: "b".repeat(64),
      reportUrl: "https://example.com/audit.pdf",
      scope: [{ packageName: manifest.packageName, version: manifest.version }],
      validUntil: "2026-12-26T12:00:00.000Z",
    },
  ],
  claims: ["provider-conformance", "independent-audit", "runtime-bun"],
  completedAt: new Date(completed).toISOString(),
  contract: 1,
  evidenceDigestSha256: "a".repeat(64),
  implementations: [{ name: "fixture-engine", version: "1.0.0" }],
  provider: {
    id: manifest.id,
    packageName: manifest.packageName,
    version: manifest.version,
  },
  runtime: "bun",
  scenarios: ["manifest"],
  suite: "absolutejs-e2ee-certification/1",
  vectors: [],
  ...overrides,
});

const check = (at: number, overrides: Partial<E2EEHealthOptions> = {}) => {
  const [entry] = createE2EEHealthChecks({
    certifications: [
      {
        policy: {
          manifest,
          maximumAgeMs: 365 * DAY,
          requiredClaims: ["independent-audit"],
          runtime: "bun",
        },
        report: report(),
      },
    ],
    now: () => at,
    ...overrides,
  });
  if (!entry) throw new Error("no check");
  return entry.check();
};

describe("e2ee health", () => {
  test("current certification passes", async () => {
    const result = await check(completed + DAY);
    expect(result.status).toBe("pass");
    expect(result.message).toBe("Every E2EE provider's certification holds");
  });

  test("warns ahead of the audit expiring", async () => {
    const result = await check(new Date("2026-12-10T12:00:00.000Z").getTime());
    expect(result.status).toBe("warn");
    expect(result.message).toBe(
      "E2EE certification lapses soon: fixture in 16 days",
    );
  });

  test("fails once the audit expires, naming why", async () => {
    const result = await check(new Date("2026-12-27T12:00:00.000Z").getTime());
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "E2EE certification no longer holds for fixture: independent audit evidence is expired or out of scope",
    );
  });

  test("fails when the running release isn't the certified one", async () => {
    const result = await check(completed + DAY, {
      certifications: [
        {
          policy: {
            manifest: { ...manifest, version: "0.2.0" },
            maximumAgeMs: 365 * DAY,
            requiredClaims: [],
            runtime: "bun",
          },
          report: report(),
        },
      ],
    });
    expect(result.status).toBe("fail");
    expect(result.message).toContain("bound to another provider release");
  });

  test("an invalid report fails instead of throwing", async () => {
    const result = await check(completed + DAY, {
      certifications: [
        {
          policy: {
            manifest,
            maximumAgeMs: 0,
            requiredClaims: [],
            runtime: "bun",
          },
          report: report(),
        },
      ],
    });
    expect(result.status).toBe("fail");
    expect(result.message).toContain("maximum age");
  });

  test("is described for the team", () => {
    const [entry] = createE2EEHealthChecks({ certifications: [] });
    expect(entry?.name).toBe("e2ee_certification");
    expect(entry?.describe?.audience).toBe("team");
    expect(entry?.describe?.source).toBe("@absolutejs/e2ee");
  });
});
