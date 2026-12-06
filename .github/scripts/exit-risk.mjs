import fs from "node:fs/promises";
import { isIP } from "node:net";
import { createHash } from "node:crypto";

export const EXIT_POLICY = {
  id: "balanced-exit-risk-v2",
  provider: "proxycheck.io v3",
  maximum_risk: 40,
  rejected_flags: [
    "proxy",
    "vpn",
    "tor",
    "compromised",
    "scraper",
    "anonymous",
  ],
  observed_flags: ["proxy", "vpn", "tor", "hosting", "compromised", "scraper", "anonymous"],
  accepted_network_types: ["Residential", "Business", "Wireless", "Hosting"],
  maximum_cache_age_hours: 6,
  anonymous_daily_query_budget: 80,
  keyed_daily_query_budget: 900,
  missing_data: "exclude",
  stability:
    "Both target services must remain in one country and ASN across two samples; IP rotation is allowed only when every observed exit passes the risk policy",
};

export const fingerprint = (ip) =>
  createHash("sha256").update(ip).digest("hex");

export function evaluateRiskRecord(record) {
  const reasons = [];
  const detections = record?.detections;
  if (!detections || typeof detections !== "object")
    return { passed: false, reasons: ["missing_detections"] };
  for (const flag of EXIT_POLICY.observed_flags) {
    if (typeof detections[flag] !== "boolean") reasons.push(`unknown_${flag}`);
    else if (detections[flag] && EXIT_POLICY.rejected_flags.includes(flag)) reasons.push(`flag_${flag}`);
  }
  if (
    !Number.isFinite(detections.risk) ||
    detections.risk < 0 ||
    detections.risk > 100
  )
    reasons.push("invalid_risk_score");
  else if (detections.risk > EXIT_POLICY.maximum_risk)
    reasons.push("risk_above_40");
  if (!EXIT_POLICY.accepted_network_types.includes(record.network?.type))
    reasons.push("unknown_network_type");
  if (
    !record.network?.asn ||
    !/^[A-Z]{2}$/.test(record.location?.country_code || "")
  )
    reasons.push("missing_network_identity");
  if (!Object.hasOwn(record, "operator") || record.operator !== null)
    reasons.push("known_or_unknown_proxy_operator");
  if (!Object.hasOwn(record, "attack_history"))
    reasons.push("missing_attack_history");
  else if (record.attack_history !== null) {
    const counts = Object.values(record.attack_history);
    if (
      !counts.length ||
      counts.some((count) => typeof count !== "number" || count < 0)
    )
      reasons.push("unknown_attack_history");
    else if (counts.some((count) => count > 0))
      reasons.push("recent_abuse_activity");
  }
  return {
    passed: reasons.length === 0,
    reasons,
    risk_score: Number.isFinite(detections.risk) ? detections.risk : null,
    flags: Object.fromEntries(
      EXIT_POLICY.observed_flags.map((flag) => [
        flag,
        detections[flag] ?? null,
      ]),
    ),
    network_type: record.network?.type ?? null,
    asn: record.network?.asn ?? null,
    provider: record.network?.provider ?? null,
    country: record.location?.country_code ?? null,
  };
}

export async function collectTargetExits(fetch, dispatcher) {
  const results = {};
  for (const [service, hostname] of [
    ["gpt", "chatgpt.com"],
    ["openai_api", "api.openai.com"],
  ]) {
    try {
      const response = await fetch(
        `https://${hostname}/cdn-cgi/trace?node_screen=${Date.now()}-${Math.random()}`,
        {
          dispatcher,
          headers: {
            "User-Agent": "Mozilla/5.0",
            "Cache-Control": "no-cache",
            Connection: "close",
          },
          signal: AbortSignal.timeout(12000),
        },
      );
      const text = await response.text();
      const data = Object.fromEntries(
        text
          .split(/\r?\n/)
          .filter((line) => line.includes("="))
          .map((line) => {
            const index = line.indexOf("=");
            return [line.slice(0, index), line.slice(index + 1).trim()];
          }),
      );
      const valid =
        response.status === 200 &&
        isIP(data.ip || "") !== 0 &&
        /^[A-Z]{2}$/.test(data.loc || "");
      results[service] = valid
        ? {
            observed: true,
            ip: data.ip,
            ip_fingerprint: fingerprint(data.ip).slice(0, 12),
            country: data.loc,
            target: hostname,
          }
        : {
            observed: false,
            status: response.status,
            reason: "target_exit_unavailable",
          };
    } catch (error) {
      results[service] = {
        observed: false,
        reason: error.cause?.code || error.name,
      };
    }
  }
  return results;
}

export function evaluateExitStability(rounds) {
  const reasons = [];
  const rotatedServices = [];
  if (rounds.length !== 2)
    return { passed: false, reasons: ["two_exit_samples_required"] };
  const observations = [];
  for (const service of ["gpt", "openai_api"]) {
    const samples = rounds.map((round) => round.exits?.[service]);
    if (
      samples.some((sample) => !sample?.observed || isIP(sample.ip || "") === 0)
    )
      reasons.push(`${service}_exit_unknown`);
    else {
      if (samples[0].ip !== samples[1].ip)
        rotatedServices.push(service);
      observations.push(...samples);
    }
  }
  if (new Set(observations.map((sample) => sample.country)).size !== 1)
    reasons.push("exit_country_mismatch");
  return { passed: reasons.length === 0, reasons, rotated_services: rotatedServices };
}

export function evaluateExitRiskConsistency(checks) {
  const reasons = [];
  if (checks.length !== 4) reasons.push("four_target_exit_risk_checks_required");
  if (checks.some((check) => !check.passed || !check.country_matches_target_trace)) reasons.push("one_or_more_exits_rejected");
  if (checks.some((check) => !check.asn) || new Set(checks.map((check) => check.asn)).size !== 1) reasons.push("exit_asn_unknown_or_changed");
  if (checks.some((check) => !check.country) || new Set(checks.map((check) => check.country)).size !== 1) reasons.push("exit_country_unknown_or_changed");
  return { passed: reasons.length === 0, reasons };
}

export async function createRiskLookup({
  fetch,
  dispatcher,
  cachePath,
  apiKey = "",
  now = () => Date.now(),
}) {
  let cache;
  try {
    cache = JSON.parse(await fs.readFile(cachePath, "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT")
      throw new Error(
        "Risk cache is unreadable; queries stopped to preserve the rate budget",
      );
  }
  cache ||= { version: 1, entries: {}, budgets: {} };
  if (cache.version !== 1 || !cache.entries || !cache.budgets)
    throw new Error("Risk cache schema is unsupported");
  const pending = new Map();
  const day = new Date(now()).toISOString().slice(0, 10);
  const limit = apiKey
    ? EXIT_POLICY.keyed_daily_query_budget
    : EXIT_POLICY.anonymous_daily_query_budget;
  cache.budgets[day] ||= 0;

  async function query(ip) {
    if (!isIP(ip)) return { passed: false, reasons: ["invalid_exit_ip"] };
    const key = fingerprint(ip);
    const existing = cache.entries[key];
    if (
      existing &&
      existing.policy_id === EXIT_POLICY.id &&
      now() - new Date(existing.checked_at).getTime() <
        EXIT_POLICY.maximum_cache_age_hours * 3600000
    )
      return { ...existing, cache_hit: true };
    if (cache.budgets[day] >= limit)
      return { passed: false, reasons: ["risk_query_budget_exhausted"] };
    cache.budgets[day]++;
    try {
      const url = new URL(`https://proxycheck.io/v3/${encodeURIComponent(ip)}`);
      url.searchParams.set("ver", "24-June-2026");
      url.searchParams.set("tag", "0");
      if (apiKey) url.searchParams.set("key", apiKey);
      const response = await fetch(url, {
        dispatcher,
        headers: {
          Accept: "application/json",
          "User-Agent": "GPT-Codex-Exit-Screen/1.0",
        },
        signal: AbortSignal.timeout(15000),
      });
      const body = await response.json();
      if (!response.ok || !["ok", "warning"].includes(body.status) || !body[ip])
        return {
          passed: false,
          reasons: [`risk_lookup_unavailable_http_${response.status}`],
        };
      const result = {
        ...evaluateRiskRecord(body[ip]),
        policy_id: EXIT_POLICY.id,
        checked_at: new Date(now()).toISOString(),
        ip_fingerprint: key.slice(0, 12),
      };
      cache.entries[key] = result;
      return result;
    } catch {
      return { passed: false, reasons: ["risk_lookup_failed"] };
    }
  }

  return {
    lookup(ip) {
      const key = fingerprint(ip);
      if (!pending.has(key)) pending.set(key, query(ip));
      return pending.get(key);
    },
    async save() {
      const cutoff = now() - 7 * 86400000;
      cache.entries = Object.fromEntries(
        Object.entries(cache.entries).filter(
          ([, value]) => new Date(value.checked_at).getTime() >= cutoff,
        ),
      );
      cache.budgets = Object.fromEntries(
        Object.entries(cache.budgets).filter(
          ([date]) => date >= new Date(cutoff).toISOString().slice(0, 10),
        ),
      );
      await fs.writeFile(cachePath, JSON.stringify(cache, null, 2) + "\n");
    },
    summary() {
      return {
        provider: EXIT_POLICY.provider,
        budget_day: day,
        queries_used_today: cache.budgets[day],
        daily_query_budget: limit,
        unknown_exits_are_excluded: true,
      };
    },
  };
}

export function publicScreeningResult(result) {
  // Only fingerprints are persisted in the public repository; raw exit IPs stay in process memory.
  return JSON.parse(
    JSON.stringify(result, (key, value) => (key === "ip" ? undefined : value)),
  );
}
