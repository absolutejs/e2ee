/**
 * `@absolutejs/e2ee/health` — a health check of the E2EE providers an app
 * runs on, for `@absolutejs/health`. It is described, so a status page can
 * import it, and it is for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createE2EEHealthChecks({
 *       certifications: [{ report, policy: { manifest, maximumAgeMs,
 *         requiredClaims: ["independent-audit"], runtime: "bun" } }],
 *     }),
 *   });
 *
 * Provider selection checks assurance, modes and runtimes once, at startup.
 * Certification is the part that changes while an app runs: reports go stale
 * and audits expire. This check runs `checkE2EECertification` each time, so a
 * provider whose evidence lapses fails, and warns `warnWithinMs` ahead.
 * Calls to providers are watched by the packages that make them, such as
 * `@absolutejs/secure-messaging/health`.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
} from "@absolutejs/health";
import {
  checkE2EECertification,
  type E2EECertificationPolicy,
  type E2EECertificationReport,
} from "./certification";

export type E2EEHealthCertification = {
  readonly report: E2EECertificationReport;
  /** The policy the report must meet; `now` comes from the check. */
  readonly policy: Omit<E2EECertificationPolicy, "now">;
};

export type E2EEHealthOptions = {
  /** Each provider's certification report and the policy it must meet. */
  certifications: readonly E2EEHealthCertification[];
  /** Warn this long before a report goes stale or an audit expires.
   *  Default 30 days. */
  warnWithinMs?: number;
  /** Suggested status page heading, if you make the check public. */
  group?: string;
  /** Change the check's title, impact, audience, group or summary. */
  describe?: Partial<HealthDescription>;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/e2ee";
const DAY = 86_400_000;
const DEFAULT_WARN_WITHIN_MS = 30 * DAY;

const days = (ms: number) => {
  const count = Math.max(0, Math.ceil(ms / DAY));
  return `${count} ${count === 1 ? "day" : "days"}`;
};

/* When the evidence the policy relies on runs out: the report's maximum age,
 * and with an independent audit required, the latest current audit. */
const lapsesAt = ({ policy, report }: E2EEHealthCertification, now: number) => {
  const times = [new Date(report.completedAt).getTime() + policy.maximumAgeMs];
  if (policy.requiredClaims.includes("independent-audit")) {
    const audits = (report.audits ?? [])
      .map((audit) => new Date(audit.validUntil).getTime())
      .filter((validUntil) => validUntil >= now);
    if (audits.length > 0) times.push(Math.max(...audits));
  }
  return Math.min(...times);
};

export const createE2EEHealthChecks = (
  options: E2EEHealthOptions,
): HealthCheckDefinition[] => {
  const now = options.now ?? Date.now;
  const warnWithinMs = options.warnWithinMs ?? DEFAULT_WARN_WITHIN_MS;

  const check = (): CheckResult => {
    const at = now();
    const failing: string[] = [];
    const lapsing: { id: string; in: number }[] = [];
    for (const certification of options.certifications) {
      const id = certification.policy.manifest.id;
      try {
        const result = checkE2EECertification(certification.report, {
          ...certification.policy,
          now: new Date(at),
        });
        if (!result.passed) {
          failing.push(`${id}: ${result.issues.join(", ")}`);
          continue;
        }
      } catch (error) {
        failing.push(
          `${id}: ${error instanceof Error ? error.message : "the report is invalid"}`,
        );
        continue;
      }
      const remaining = lapsesAt(certification, at) - at;
      if (remaining <= warnWithinMs) lapsing.push({ id, in: remaining });
    }
    const observed = {
      certified: options.certifications.length - failing.length,
      failing: failing.length,
      lapsing: lapsing.length,
    };
    if (failing.length > 0)
      return {
        message: `E2EE certification no longer holds for ${failing.join("; ")}`,
        observed,
        status: "fail",
      };
    if (lapsing.length > 0)
      return {
        message: `E2EE certification lapses soon: ${lapsing
          .map((entry) => `${entry.id} in ${days(entry.in)}`)
          .join(", ")}`,
        observed,
        status: "warn",
      };
    return {
      message:
        options.certifications.length === 0
          ? "No E2EE certification to check"
          : "Every E2EE provider's certification holds",
      observed,
      status: "pass",
    };
  };

  const audience = options.describe?.audience ?? "team";
  return [
    {
      check,
      describe: {
        impact: "degraded",
        summary:
          "An E2EE provider's certification no longer holds: the report went stale, an audit expired, or the running provider release or runtime isn't the certified one. Warns ahead of time.",
        title: "E2EE certification",
        ...(options.group && audience === "public" && { group: options.group }),
        ...options.describe,
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name: "e2ee_certification",
    },
  ];
};
