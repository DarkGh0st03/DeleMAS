/**
 * Read-only environment checks shown to the Engineer before any session.
 * Each check reports ok/fail and a short Italian hint; nothing is started.
 */
import {execFile} from "node:child_process";
import {existsSync} from "node:fs";

/** Load a native addon in a separate short-lived process: proves the file
 * exists AND links on this system (e.g. its shared libraries are present). */
export function loadAddonInChild(path) {
  return new Promise(resolvePromise => {
    execFile(process.execPath, ["-e", "require(process.argv[1])", path],
      {timeout: 15000}, (error, _stdout, stderr) => {
        if (!error) return resolvePromise({ok: true, detail: "caricato"});
        const line = String(stderr).split("\n").find(l => /Error:/u.test(l)) ?? error.message;
        resolvePromise({ok: false, detail: line.trim().slice(0, 200)});
      });
  });
}

async function timed(fn) {
  try { return await fn(); } catch (error) {
    return {ok: false, detail: error?.message ?? String(error)};
  }
}

async function rpc(fetchFn, url, method, params = []) {
  const response = await fetchFn(url, {
    method: "POST", headers: {"content-type": "application/json"},
    body: JSON.stringify({jsonrpc: "2.0", id: 1, method, params}),
    signal: AbortSignal.timeout(3000)
  });
  const body = await response.json();
  if (body.error) throw Error(body.error.message ?? "RPC error");
  return body.result;
}

export async function checkEnvironment(config, {fetchFn = fetch, fileExists = existsSync,
  loadAddon = loadAddonInChild, trustedCore, policySync} = {}) {
  const checks = [];
  const restart = config.composeMode ? "restart the stack: docker compose up -d"
    : "bash poc/scripts/phase1-up.sh";
  const rebuild = config.composeMode ? "rebuild the image: docker compose build"
    : "bash poc/scripts/local-prepare.sh";
  const add = (id, label, result, hint) =>
    checks.push({id, label, ok: !!result.ok, detail: result.detail ?? "", hint: result.ok ? "" : hint});

  add("setup", "Private local configuration",
    {ok: config.infraEnvPresent},
    "Configuration missing: " + restart);

  add("gitea", "Gitea (local repositories)", await timed(async () => {
    const r = await fetchFn(config.giteaUrl + "/api/healthz", {signal: AbortSignal.timeout(3000)});
    return {ok: r.ok, detail: "HTTP " + r.status};
  }), "Gitea is not responding: " + restart);

  add("opa", "OPA (policy engine)", await timed(async () => {
    const r = await fetchFn(config.opaUrl + "/health", {signal: AbortSignal.timeout(3000)});
    return {ok: r.ok, detail: "HTTP " + r.status};
  }), "OPA is not responding: " + restart);

  add("anvil", "Anvil (local blockchain)", await timed(async () => {
    const id = parseInt(await rpc(fetchFn, config.anvilUrl, "eth_chainId"), 16);
    return {ok: id === config.chainId, detail: "chain id " + id};
  }), "Anvil is not responding: " + restart);

  add("contracts", "On-chain registries (DID, Trust, Issuer)", await timed(async () => {
    const addresses = [config.didRegistryAddress, config.trustRegistryAddress,
      config.issuerRegistryAddress];
    if (addresses.some(a => !/^0x[0-9a-fA-F]{40}$/u.test(a)))
      return {ok: false, detail: "addresses missing in poc/infra/runtime/trust.env"};
    for (const address of addresses) {
      const code = await rpc(fetchFn, config.anvilUrl, "eth_getCode", [address, "latest"]);
      if (typeof code !== "string" || code === "0x")
        return {ok: false, detail: "no contract at " + address};
    }
    return {ok: true, detail: "3 contracts deployed"};
  }), "Contracts missing (was Anvil restarted?): " + restart);

  const addon = async path => fileExists(path) ? loadAddon(path)
    : {ok: false, detail: "file missing"};
  add("native-gateway", "Gateway Rust module (verification)",
    await addon(config.nativeGatewayAddon), "Module not usable: " + rebuild);

  add("native-engineer", "Engineer Rust module (issuance)",
    await addon(config.nativeEngineerAddon), "Module not usable: " + rebuild);

  if (policySync) {
    add("opa-policies", "Repository policies enforced by OPA",
      await timed(policySync), "OPA does not have the saved policies: " + restart);
  }

  if (trustedCore) {
    add("engineer-core", "Engineer Rust core (on-chain identity)", trustedCore.engineer,
      "The core did not start: see docker compose logs app");
    add("gateway-verifier", "Gateway verifier", trustedCore.verifier,
      "The verifier is not ready: see docker compose logs app");
    // Second selectable delegation framework of the comparison platform.
    add("capagent-mechanism", "CapAgent framework (comparison baseline)",
      trustedCore.capagent ?? {ok: false, detail: "waiting for the Engineer core"},
      "CapAgent sessions are unavailable: rebuild the image (docker compose build) and see docker compose logs app");
  }

  return {ready: checks.every(c => c.ok), checks};
}
