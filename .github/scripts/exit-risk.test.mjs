import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  evaluateRiskRecord,
  evaluateExitStability,
  evaluateExitRiskConsistency,
  createRiskLookup,
  collectTargetExits,
  publicScreeningResult,
  fingerprint,
} from "./exit-risk.mjs";

// Synthetic provider records exercise classification; they are not real IP verdicts.
const clean = () => ({
  network: {
    asn: "AS64500",
    type: "Residential",
    provider: "Test fixture ISP",
  },
  location: { country_code: "US" },
  detections: {
    proxy: false,
    vpn: false,
    tor: false,
    hosting: false,
    compromised: false,
    scraper: false,
    anonymous: false,
    risk: 10,
  },
  operator: null,
  attack_history: null,
});

test("complete low-risk fixture passes; every positive detection excludes it", () => {
  assert.equal(evaluateRiskRecord(clean()).passed, true);
  for (const flag of [
    "proxy",
    "vpn",
    "tor",
    "compromised",
    "scraper",
    "anonymous",
  ]) {
    const record = clean();
    record.detections[flag] = true;
    assert.equal(evaluateRiskRecord(record).passed, false, flag);
  }
});

test("missing fields and unknown network data never pass", () => {
  for (const field of Object.keys(clean().detections)) {
    const record = clean();
    delete record.detections[field];
    assert.equal(evaluateRiskRecord(record).passed, false, field);
  }
  for (const type of [null, undefined, "Unknown"]) {
    const record = clean();
    record.network.type = type;
    assert.equal(evaluateRiskRecord(record).passed, false);
  }
  for (const field of ["operator", "attack_history", "location", "network"]) {
    const record = clean();
    delete record[field];
    assert.equal(evaluateRiskRecord(record).passed, false, field);
  }
});

test("risk threshold, known operators and attacks are enforced independently", () => {
  for (const risk of [41, 100, -1, "0", null, NaN]) {
    const record = clean();
    record.detections.risk = risk;
    assert.equal(evaluateRiskRecord(record).passed, false);
  }
  const threshold = clean();
  threshold.detections.risk = 40;
  assert.equal(evaluateRiskRecord(threshold).passed, true);
  const operator = clean();
  operator.operator = { name: "Proxy fixture" };
  assert.equal(evaluateRiskRecord(operator).passed, false);
  for (const history of [{ login_attempt: 1 }, { spam: "unknown" }, {}]) {
    const record = clean();
    record.attack_history = history;
    assert.equal(evaluateRiskRecord(record).passed, false);
  }
});

test("both target exits must be observable and in one country; rotation is checked separately", () => {
  const exit = (ip, country = "US") => ({ observed: true, ip, country });
  const rounds = [0, 1].map(() => ({
    exits: { gpt: exit("198.51.100.1"), openai_api: exit("198.51.100.2") },
  }));
  assert.equal(evaluateExitStability(rounds).passed, true);
  assert.equal(evaluateExitStability(rounds.slice(0, 1)).passed, false);
  const changed = structuredClone(rounds);
  changed[1].exits.gpt.ip = "198.51.100.3";
  assert.equal(evaluateExitStability(changed).passed, true);
  assert.deepEqual(evaluateExitStability(changed).rotated_services, ["gpt"]);
  const country = structuredClone(rounds);
  country[1].exits.openai_api.country = "JP";
  assert.equal(evaluateExitStability(country).passed, false);
  const missing = structuredClone(rounds);
  missing[0].exits.gpt = { observed: false };
  assert.equal(evaluateExitStability(missing).passed, false);
});

test("low-risk hosting is accepted while high risk and known VPNs are excluded", () => {
  const hosting = clean();
  hosting.network.type = "Hosting";
  hosting.detections.hosting = true;
  hosting.detections.risk = 33;
  assert.equal(evaluateRiskRecord(hosting).passed, true);
  hosting.detections.risk = 41;
  assert.equal(evaluateRiskRecord(hosting).passed, false);
  hosting.detections.risk = 33;
  hosting.detections.vpn = true;
  assert.equal(evaluateRiskRecord(hosting).passed, false);
});

test("every sample must pass, and ASN and country must remain consistent", () => {
  const checks = Array.from({ length: 4 }, () => ({
    ...evaluateRiskRecord(clean()),
    country_matches_target_trace: true,
  }));
  assert.equal(evaluateExitRiskConsistency(checks).passed, true);
  assert.equal(evaluateExitRiskConsistency(checks.slice(0, 3)).passed, false);
  const asn = structuredClone(checks);
  asn[3].asn = "AS64501";
  assert.equal(evaluateExitRiskConsistency(asn).passed, false);
  const country = structuredClone(checks);
  country[3].country = "JP";
  assert.equal(evaluateExitRiskConsistency(country).passed, false);
  const rejected = structuredClone(checks);
  rejected[3].passed = false;
  assert.equal(evaluateExitRiskConsistency(rejected).passed, false);
  const mismatch = structuredClone(checks);
  mismatch[3].country_matches_target_trace = false;
  assert.equal(evaluateExitRiskConsistency(mismatch).passed, false);
});

test("policy changes invalidate cached verdicts without resetting the daily budget", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "exit-risk-policy-"));
  const file = path.join(dir, "cache.json");
  const ip = "198.51.100.13";
  const day = new Date().toISOString().slice(0, 10);
  try {
    await fs.writeFile(
      file,
      JSON.stringify({
        version: 1,
        entries: {
          [fingerprint(ip)]: {
            policy_id: "old-policy",
            checked_at: new Date().toISOString(),
            passed: false,
          },
        },
        budgets: { [day]: 5 },
      }),
    );
    let calls = 0;
    const lookup = await createRiskLookup({
      cachePath: file,
      fetch: async () => {
        calls++;
        return {
          ok: true,
          status: 200,
          json: async () => ({ status: "ok", [ip]: clean() }),
        };
      },
    });
    assert.equal((await lookup.lookup(ip)).passed, true);
    assert.equal(calls, 1);
    assert.equal(lookup.summary().queries_used_today, 6);
  } finally {
    await fs.unlink(file).catch(() => {});
  }
});

test("trace collection uses the target services and rejects invalid responses", async () => {
  const hosts = [];
  const fetch = async (url, options) => {
    hosts.push(new URL(url).hostname);
    assert.equal(options.headers.Connection, "close");
    return { status: 200, text: async () => "ip=198.51.100.1\nloc=US\n" };
  };
  const exits = await collectTargetExits(fetch, {});
  assert.deepEqual(hosts, ["chatgpt.com", "api.openai.com"]);
  assert.equal(exits.gpt.observed, true);
  const rejected = await collectTargetExits(
    async () => ({ status: 403, text: async () => "<html>challenge</html>" }),
    {},
  );
  assert.equal(rejected.gpt.observed, false);
  assert.equal(rejected.openai_api.observed, false);
});

test("concurrent lookups deduplicate queries and do not publish raw exit addresses", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "exit-risk-unit-"));
  const file = path.join(dir, "cache.json");
  const ip = "198.51.100.10";
  let calls = 0;
  try {
    const lookup = await createRiskLookup({
      cachePath: file,
      fetch: async () => {
        calls++;
        return {
          ok: true,
          status: 200,
          json: async () => ({ status: "ok", [ip]: clean() }),
        };
      },
    });
    const results = await Promise.all([
      lookup.lookup(ip),
      lookup.lookup(ip),
      lookup.lookup(ip),
    ]);
    assert.equal(calls, 1);
    assert.ok(results.every((result) => result.passed));
    await lookup.save();
    const saved = await fs.readFile(file, "utf8");
    assert.ok(!saved.includes(ip));
    const publicResult = publicScreeningResult({
      exits: [{ ip, ip_fingerprint: fingerprint(ip).slice(0, 12) }],
    });
    assert.ok(!JSON.stringify(publicResult).includes(ip));
    assert.ok(publicResult.exits[0].ip_fingerprint);
    const cached = await createRiskLookup({
      cachePath: file,
      fetch: async () => {
        throw Error("Fresh cache must avoid a network request");
      },
    });
    assert.equal((await cached.lookup(ip)).passed, true);
  } finally {
    await fs.unlink(file).catch(() => {});
  }
});

test("API errors and exhausted daily budgets exclude instead of passing", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "exit-risk-unit-"));
  const file = path.join(dir, "cache.json");
  try {
    const failed = await createRiskLookup({
      cachePath: file,
      fetch: async () => ({
        ok: false,
        status: 429,
        json: async () => ({ status: "denied" }),
      }),
    });
    assert.equal((await failed.lookup("198.51.100.11")).passed, false);
    const day = new Date().toISOString().slice(0, 10);
    await fs.writeFile(
      file,
      JSON.stringify({ version: 1, entries: {}, budgets: { [day]: 80 } }),
    );
    let calls = 0;
    const limited = await createRiskLookup({
      cachePath: file,
      fetch: async () => {
        calls++;
        throw Error("Must not exceed the budget");
      },
    });
    assert.equal((await limited.lookup("198.51.100.12")).passed, false);
    assert.equal(calls, 0);
  } finally {
    await fs.unlink(file).catch(() => {});
  }
});
