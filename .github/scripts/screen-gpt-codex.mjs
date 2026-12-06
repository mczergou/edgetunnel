import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import net from "node:net";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import { EXIT_POLICY, collectTargetExits, evaluateExitStability, evaluateExitRiskConsistency, createRiskLookup, publicScreeningResult } from "./exit-risk.mjs";

const runtime = process.env.GPT_RUNTIME_DIR;
if (!runtime)
  throw new Error("GPT_RUNTIME_DIR must point to the checker dependencies");
const require = createRequire(path.resolve(runtime, "package.json"));
const yaml = require("yaml");
const { default: undici } = await import(
  pathToFileURL(require.resolve("undici")).href
);
const groupName = "🤖 GPT / Codex";
const templatePath = process.env.GPT_TEMPLATE_PATH || "config/clash-trinet.ini";
const reportPath =
  process.env.GPT_REPORT_PATH || "config/gpt-codex-status.json";
const account = "0d7c29f76809ff9f6ab75a5add2e434b";
const sourceProject = "shangwnag";
const domain = "woshangwang.ccwu.cc";
const environment = new undici.EnvHttpProxyAgent();
const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "gpt-node-screen-"));
const reservations = [];
let core;
let riskLookup;
const riskCachePath = process.env.GPT_RISK_CACHE_PATH || "config/gpt-exit-risk-cache.json";

const md5 = (text) => createHash("md5").update(text).digest("hex");
const hash = (text) => md5(md5(text).slice(7, 27));

async function loadSubscriptionIdentity() {
  if (process.env.GPT_LOCAL_CONFIG) {
    const config = JSON.parse(
      await fs.readFile(process.env.GPT_LOCAL_CONFIG, "utf8"),
    );
    if (!/^[0-9a-f-]{36}$/i.test(config.UUID || ""))
      throw new Error("Invalid local subscription identity");
    return config.UUID;
  }
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) throw new Error("CLOUDFLARE_API_TOKEN is unavailable");
  const response = await undici.fetch(
    `https://api.cloudflare.com/client/v4/accounts/${account}/pages/projects/${sourceProject}`,
    {
      dispatcher: environment,
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(30000),
    },
  );
  const data = await response.json();
  if (!response.ok || !data.success)
    throw new Error(
      `Cannot read source Pages configuration (HTTP ${response.status})`,
    );
  const variables = data.result?.deployment_configs?.production?.env_vars || {};
  const values = Object.fromEntries(
    Object.entries(variables).map(([key, item]) => [key, item.value]),
  );
  const admin =
    values.ADMIN ||
    values.admin ||
    values.PASSWORD ||
    values.password ||
    values.pswd ||
    values.TOKEN ||
    values.KEY ||
    values.UUID ||
    values.uuid;
  const explicit = values.UUID || values.uuid;
  if (
    explicit &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      explicit,
    )
  )
    return explicit.toLowerCase();
  if (!admin)
    throw new Error(
      "Source Pages ADMIN is unavailable; a private subscription secret is required",
    );
  const digest = hash(
    admin +
      (values.KEY || "勿动此默认密钥，有需求请自行通过添加变量KEY进行修改"),
  );
  return [
    digest.slice(0, 8),
    digest.slice(8, 12),
    "4" + digest.slice(13, 16),
    "8" + digest.slice(17, 20),
    digest.slice(20),
  ].join("-");
}

async function fetchSubscription(uuid) {
  const url = `https://${domain}/sub?target=clash&token=${hash(domain + uuid)}`;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await undici.fetch(url, {
        dispatcher: environment,
        headers: { "User-Agent": "Mozilla/5.0", "Cache-Control": "no-cache" },
        signal: AbortSignal.timeout(45000),
      });
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`Subscription HTTP ${response.status}`);
      }
      const config = yaml.parse(await response.text());
      if (
        !Array.isArray(config.proxies) ||
        !config.proxies.length ||
        config.proxies.length > 60
      )
        throw new Error(
          "Subscription must contain between 1 and 60 candidate nodes",
        );
      if (
        new Set(config.proxies.map((proxy) => proxy.name)).size !==
        config.proxies.length
      )
        throw new Error("Duplicate node names cannot be classified safely");
      return config.proxies;
    } catch (error) {
      if (attempt === 2) throw error;
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
}

async function reservePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const item = { server, port: server.address().port };
  reservations.push(item);
  return item.port;
}

async function startCore(proxies) {
  const executable = process.env.MIHOMO_PATH;
  if (!executable) throw new Error("MIHOMO_PATH is unavailable");
  const listeners = [];
  for (const proxy of proxies)
    listeners.push({
      name: `check-${listeners.length}`,
      type: "http",
      listen: "127.0.0.1",
      port: await reservePort(),
      proxy: proxy.name,
    });
  const config = {
    "allow-lan": false,
    "bind-address": "127.0.0.1",
    ipv6: false,
    mode: "rule",
    "log-level": "silent",
    "find-process-mode": "off",
    profile: { "store-selected": false, "store-fake-ip": false },
    dns: {
      enable: true,
      ipv6: false,
      "enhanced-mode": "redir-host",
      "default-nameserver": ["1.1.1.1", "8.8.8.8"],
      nameserver: [
        "https://dns.alidns.com/dns-query",
        "https://1.1.1.1/dns-query",
      ],
    },
    proxies,
    listeners,
    rules: ["MATCH,DIRECT"],
  };
  const file = path.join(temporary, "config.yaml");
  await fs.writeFile(file, yaml.stringify(config), { flag: "wx", mode: 0o600 });
  const validation = spawnSync(
    executable,
    ["-t", "-d", temporary, "-f", file],
    { windowsHide: true, stdio: "ignore", timeout: 15000 },
  );
  if (validation.status !== 0)
    throw new Error("Isolated checker configuration did not validate");
  for (const { server } of reservations)
    await new Promise((resolve) => server.close(resolve));
  core = spawn(executable, ["-d", temporary, "-f", file], {
    windowsHide: true,
    stdio: "ignore",
  });
  for (let attempt = 0; attempt < 50; attempt++) {
    const ready = await new Promise((resolve) => {
      const socket = net.connect(listeners[0].port, "127.0.0.1");
      socket.once("connect", () => {
        socket.destroy();
        resolve(true);
      });
      socket.once("error", () => resolve(false));
    });
    if (ready) return listeners;
    if (core.exitCode !== null)
      throw new Error("Isolated checker exited before startup");
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error("Isolated checker did not start");
}

async function probe(dispatcher, url, isWebsite = false) {
  const started = performance.now();
  try {
    const response = await undici.fetch(url, {
      dispatcher,
      headers: { "User-Agent": "Mozilla/5.0" },
      signal: AbortSignal.timeout(12000),
    });
    const text = await response.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {}
    const regionRejected =
      /unsupported_country|country.{0,30}not.{0,15}supported|region.{0,30}not.{0,15}supported/i.test(
        text,
      );
    const challenge =
      response.headers.get("cf-mitigated") === "challenge" ||
      /<title>Just a moment|cf-chl-/i.test(text);
    return {
      status: response.status,
      response_type: json
        ? "json"
        : /<html|<!doctype/i.test(text)
          ? "html"
          : "other",
      latency_ms: Math.round(performance.now() - started),
      region_rejected: regionRejected,
      challenge,
      passed:
        !regionRejected &&
        !challenge &&
        (isWebsite
          ? response.status === 200 && /ChatGPT/i.test(text)
          : response.status === 401 && json !== undefined),
    };
  } catch (error) {
    return {
      status: null,
      latency_ms: Math.round(performance.now() - started),
      error: error.cause?.code || error.name,
      passed: false,
    };
  }
}

async function checkNodes(proxies, listeners) {
  const results = Array(proxies.length);
  let next = 0;
  async function worker() {
    while (next < proxies.length) {
      const index = next++;
      const dispatcher = new undici.ProxyAgent(
        `http://127.0.0.1:${listeners[index].port}`,
      );
      const rounds = [];
      let connectivityPassed = !/[\r\n`]/.test(proxies[index].name);
      try {
        for (let round = 0; connectivityPassed && round < 2; round++) {
          const gpt = await probe(
            dispatcher,
            "https://chatgpt.com/backend-api/models",
          );
          const codex = await probe(
            dispatcher,
            "https://chatgpt.com/backend-api/codex/models",
          );
          const website =
            gpt.passed && codex.passed
              ? await probe(dispatcher, "https://chatgpt.com/", true)
              : { passed: false, skipped: "API connectivity did not pass" };
          connectivityPassed = gpt.passed && codex.passed && website.passed;
          const exits = connectivityPassed ? await collectTargetExits(undici.fetch, dispatcher) : null;
          rounds.push({ gpt, codex, website, exits });
        }
        const stability = connectivityPassed ? evaluateExitStability(rounds) : { passed: false, reasons: ["connectivity_not_passed"] };
        const riskChecks = [];
        if (stability.passed) {
          const samples = rounds.flatMap((round) => Object.values(round.exits));
          for (const sample of samples) {
            const risk = await riskLookup.lookup(sample.ip);
            const countryMatches = risk.country === sample.country;
            riskChecks.push({ ...risk, target: sample.target, country_matches_target_trace: countryMatches,
              passed: risk.passed && countryMatches,
              reasons: countryMatches ? risk.reasons : [...risk.reasons, "risk_country_disagrees_with_target_trace"] });
          }
        }
        const consistency = evaluateExitRiskConsistency(riskChecks);
        const qualified = connectivityPassed && stability.passed && consistency.passed;
        results[index] = publicScreeningResult({ name: proxies[index].name, qualified, connectivity_passed: connectivityPassed, exit_stability: stability, exit_consistency: consistency, exit_risk: riskChecks, rounds });
        console.log(JSON.stringify({ node: proxies[index].name, connectivity_passed: connectivityPassed, low_risk_exit: qualified }));
      } finally {
        await dispatcher.close();
      }
    }
  }
  await Promise.all([worker(), worker(), worker()]);
  return results;
}

async function writeSelection(results, failure = null) {
  const qualified = failure
    ? []
    : results.filter((result) => result.qualified).map((result) => result.name);
  const escape = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const line =
    `custom_proxy_group=${groupName}\`select\`` +
    (qualified.length ? `^(${qualified.map(escape).join("|")})$` : "[]REJECT");
  const template = await fs.readFile(templatePath, "utf8");
  const lines = template.split(/\r?\n/);
  const matching = lines
    .map((value, index) =>
      value.startsWith(`custom_proxy_group=${groupName}\``) ? index : -1,
    )
    .filter((index) => index >= 0);
  if (matching.length !== 1)
    throw new Error(
      "The GPT/Codex group must occur exactly once in the subscription template",
    );
  lines[matching[0]] = line;
  await fs.writeFile(templatePath, lines.join("\n"));
  const report = {
    checked_at: new Date().toISOString(),
    run_id: process.env.GITHUB_RUN_ID || null,
    source:
      process.env.GITHUB_ACTIONS === "true"
        ? "GitHub Actions Ubuntu runner"
        : "current Windows network",
    scope:
      "Network reachability and third-party exit-IP risk screening, not OpenAI internal reputation or authenticated usage; the client network can differ from the runner",
    criteria:
      "Two connectivity passes, same exit country and ASN, every sampled exit has ProxyCheck risk <=40 and no known anonymity/compromised/scraper/attack flags; hosting and IP rotation are allowed; missing data excluded",
    qualification_policy: "connectivity-and-exit-risk-v2-balanced",
    exit_policy: EXIT_POLICY,
    risk_lookup: riskLookup?.summary() ?? null,
    connectivity_passed_count: results.filter((result) => result.connectivity_passed).length,
    qualified_nodes: qualified,
    total_tested: results.length,
    failure,
    authenticated_usage_verified: false,
    results,
  };
  await fs.writeFile(reportPath, JSON.stringify(report, null, 2) + "\n");
  console.log(
    JSON.stringify({
      total: results.length,
      qualified: qualified.length,
      empty_group_action: qualified.length ? null : "REJECT",
      failure,
    }),
  );
  if (process.env.GITHUB_STEP_SUMMARY)
    await fs.appendFile(
      process.env.GITHUB_STEP_SUMMARY,
      `## GPT / Codex 可用性与出口风险筛选\n\n检测 ${results.length} 个节点，连通性通过 ${results.filter((result) => result.connectivity_passed).length} 个，同时通过出口风险筛选 ${qualified.length} 个。${qualified.length ? "仅同时通过节点进入专用分组。" : "分组仅保留 REJECT，不回退到其他节点。"}\n\n检测位置为 GitHub runner。出口由 ChatGPT/OpenAI 域名报告，ProxyCheck 风险需不高于 40 且无已知代理/VPN/Tor/入侵或滥用标记。允许机房出口，以及同国家、同 ASN 且每个样本均合格的 IP 轮换；未知或查询失败均排除。第三方结果不代表 OpenAI 内部信誉，不验证账号权限或实际生成请求。${failure ? "检测任务失败，已清空合格列表。" : ""}\n`,
    );
}

try {
  riskLookup = await createRiskLookup({ fetch: undici.fetch, dispatcher: environment, cachePath: riskCachePath, apiKey: process.env.PROXYCHECK_API_KEY || "" });
  const uuid = await loadSubscriptionIdentity();
  const proxies = await fetchSubscription(uuid);
  const listeners = await startCore(proxies);
  const results = await checkNodes(proxies, listeners);
  await riskLookup.save();
  await writeSelection(results);
} catch (error) {
  if (riskLookup) await riskLookup.save().catch(() => {});
  // Error messages are deliberately generic: never publish subscription URLs or credentials.
  const failure =
    error.message.startsWith("Cannot read source Pages") ||
    error.message.startsWith("Source Pages ADMIN") ||
    error.message.startsWith("Subscription HTTP")
      ? error.message
      : "The checker failed before completing reliable node qualification";
  await writeSelection([], failure);
  process.exitCode = 1;
} finally {
  if (core && core.exitCode === null) {
    const exited = new Promise((resolve) => core.once("exit", resolve));
    core.kill();
    await Promise.race([
      exited,
      new Promise((resolve) => setTimeout(resolve, 3000)),
    ]);
  }
  for (const { server } of reservations)
    if (server.listening) await new Promise((resolve) => server.close(resolve));
  await fs.unlink(path.join(temporary, "config.yaml")).catch(() => {});
  await environment.close();
}
