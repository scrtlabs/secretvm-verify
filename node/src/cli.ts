#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as tls from "node:tls";
import {
  checkSecretVm,
  checkCpuAttestation,
  checkTdxCpuAttestation,
  checkSevCpuAttestation,
  checkNvidiaGpuAttestation,
  checkProofOfCloud,
  detectCpuQuoteType,
  resolveSecretVmVersion,
  resolveAmdSevVersion,
  verifyWorkload,
  formatWorkloadResult,
  extractDstackAppId,
} from "./index.js";
import { resolveAgent, verifyAgent, checkAgent } from "./agent.js";
import { endpointBaseUrl, parseServiceBaseUrl, fetchVmEndpoint } from "./url.js";
import { orderChecks } from "./types.js";
import type { AttestationResult } from "./types.js";
import type { NvidiaClaimsVersion } from "./nvidia.js";

async function getCertDns(ip: string, port: number): Promise<string | undefined> {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host: ip,
      port: port,
      rejectUnauthorized: false,
      servername: "x",
    }, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      if (cert && cert.subjectaltname) {
        // extract the first DNS name
        const dnsNames = cert.subjectaltname.split(', ')
          .filter(s => s.startsWith('DNS:'))
          .map(s => s.replace('DNS:', ''));
        resolve(dnsNames[0]);
      } else {
        resolve(undefined);
      }
    });
    socket.on('error', () => resolve(undefined));
    socket.setTimeout(5000, () => { socket.destroy(); resolve(undefined); });
  });
}

async function mergeProofOfCloud(
  result: AttestationResult,
  quote: string,
): Promise<AttestationResult> {
  const poc = await checkProofOfCloud(quote);
  result.checks.proof_of_cloud_verified = poc.valid;
  result.checks = orderChecks(result.checks);
  if (poc.report.proof_of_cloud !== undefined) {
    result.report.proof_of_cloud = poc.report.proof_of_cloud;
  }
  if (!poc.valid) {
    result.errors.push(...poc.errors);
    result.valid = false;
  }
  return result;
}

const args = process.argv.slice(2);

function getFlag(name: string): boolean {
  return args.includes(name);
}

// `--version` / `-V`: print package version and exit. Handle before any
// verb parsing so it works even with no other arguments.
if (args.includes("--version") || args.includes("-V")) {
  const pkgPath = join(dirname(fileURLToPath(import.meta.url)), "..", "package.json");
  const { name, version } = JSON.parse(readFileSync(pkgPath, "utf8"));
  console.log(`${name} ${version}`);
  process.exit(0);
}

function getFlagValue(name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

function getPositional(): string | undefined {
  return args.find((a) => !a.startsWith("--") && a !== "-v" && a !== "-rv" && a !== "-vw");
}

const raw = getFlag("--raw");
const json = getFlag("--json");
const jsonOut = raw || json;
const verbose = getFlag("--verbose") || getFlag("-v");

function minimalJson(result: AttestationResult): object {
  const { report: _report, ...rest } = result;
  return rest;
}

function formatCheckLine(name: string, passed: boolean): string {
  // GPU is optional unless --enforce-gpu is set, so a missing GPU quote is
  // informational rather than a failure here (enforcement surfaces via gpu_present).
  if (name === "gpu_quote_fetched" && !passed) {
    return `  ${"gpu:".padEnd(35)} GPU not present`;
  }
  const status = passed ? "PASS" : "FAIL";
  return `  ${(name + ":").padEnd(35)} ${status}`;
}

const product = getFlagValue("--product") ?? "";
const vmUrl = getFlagValue("--vm");
const tlsUrl = getFlagValue("--tls-url") ?? getFlagValue("--service-url");
// `--reload-amd-kds` bypasses the local AMD KDS cache and re-fetches
// VCEK, AMD CA cert chain, and CRL from kdsintf.amd.com. No effect on TDX.
const reloadAmdKds = getFlag("--reload-amd-kds");
// `--strict` disables the stale-cache fallback when AMD KDS is unreachable
// or rate-limited. Trades availability for freshness. No effect on TDX.
const strict = getFlag("--strict");
// `--docker-files <path>` points at a tar archive of Dockerfiles baked into
// the VM image. On TDX the SHA-256 digest becomes RTMR3 log[2]; on SEV-SNP
// it is appended to the kernel cmdline as `docker_additional_files_hash=...`.
// `--docker-files-sha256 <hex>` supplies the digest directly (skip the read).
const dockerFilesPath = getFlagValue("--docker-files");
const dockerFilesSha256 = getFlagValue("--docker-files-sha256");
// Resolve docker-files input once. Either read the tar and hash it client-side,
// or accept a precomputed digest. Passed into --secretvm and --verify-workload.
const dockerFilesInput: { dockerFiles?: Buffer; dockerFilesSha256?: string } = {};
if (dockerFilesSha256) {
  dockerFilesInput.dockerFilesSha256 = dockerFilesSha256;
} else if (dockerFilesPath) {
  dockerFilesInput.dockerFiles = readFileSync(dockerFilesPath);
}
// `--dstack-app-id <hex>` supplies the dstack app-id measured as RTMR3's first
// event on newer VMs. Fetched from the VM's /info endpoint automatically when
// verifying via --vm; this flag is for offline (file-based) verification.
const dstackAppIdFlag = getFlagValue("--dstack-app-id");
// `--runtime-events <file>` supplies a saved /runtime-events response, needed
// offline for VMs that measure their key provider.
const runtimeEventsFile = getFlagValue("--runtime-events");
// Opt-in proof-of-cloud (POSTs the CPU quote to the community trust-server
// peers' /check_quote). Off by default across all verbs; pass --proof-of-cloud to enable.
const checkPoc = getFlag("--proof-of-cloud");
// When set, require a verifiable GPU attestation for --secretvm (a CPU-only VM
// then fails closed instead of silently passing). Off by default.
const enforceGpu = getFlag("--enforce-gpu");
const gpuClaimsVersion = (getFlagValue("--gpu-claims-version") ?? "4.0") as NvidiaClaimsVersion;
// When set, prints the docker-compose.yaml after the check list so the
// verifier can see the actual workload that was measured. Works with
// --secretvm, --verify-workload, --check-agent, --agent.
const showCompose = getFlag("--show-compose");

const SECRET_VM_PORT = 29343;

async function fetchFromVm(endpoint: string): Promise<string> {
  return fetchVmEndpoint(vmUrl!, endpoint);
}

function dockerComposeSource(url?: string): string {
  if (!url) return "the specified docker-compose.yaml";
  const base = endpointBaseUrl(parseServiceBaseUrl(url, SECRET_VM_PORT, "--vm URL"));
  return `the docker-compose.yaml specified at ${base}/docker-compose`;
}

function getQuoteData(flagName: string, shortFlag?: string): string {
  if (vmUrl) return ""; // placeholder, will be fetched async
  const file = getFlagValue(flagName) ?? (shortFlag ? getFlagValue(shortFlag) : undefined) ?? getPositional();
  if (!file) {
    console.log(USAGE);
    process.exit(1);
  }
  return readFileSync(file, "utf8");
}

async function getCpuQuote(flagName: string, shortFlag?: string): Promise<string> {
  if (vmUrl) return fetchFromVm("cpu");
  const file = getFlagValue(flagName) ?? (shortFlag ? getFlagValue(shortFlag) : undefined) ?? getPositional();
  if (!file) { console.log(USAGE); process.exit(1); }
  return readFileSync(file, "utf8");
}

async function getGpuQuote(flagName: string): Promise<string> {
  if (vmUrl) return fetchFromVm("gpu");
  const file = getFlagValue(flagName) ?? getPositional();
  if (!file) { console.log(USAGE); process.exit(1); }
  return readFileSync(file, "utf8");
}

const USAGE = `Usage: secretvm-verify <command> <value> [--product NAME] [--json|--raw] [--verbose|-v]

Commands:
  --secretvm <url> [--tls-url <url>] [--docker-files <tar> | --docker-files-sha256 <hex>]
                                    Verify a Secret VM (CPU + GPU + TLS binding + workload).
                                    --tls-url verifies report_data against a separate service
                                    TLS endpoint while quotes/workload still come from <url>.
                                    Optionally pass --docker-files (the archive baked into
                                    the VM) or --docker-files-sha256 (its hex digest) so the
                                    workload check includes the docker-files measurement.
  --k8scluster <master-domain>      Attest all nodes in a cluster by discovering them from the master domain
  --cpu <file|--vm url>             Verify a CPU quote (auto-detect TDX vs SEV-SNP)
  --tdx <file|--vm url>             Verify an Intel TDX quote
  --sev <file|--vm url>             Verify an AMD SEV-SNP report
  --gpu <file|--vm url>             Verify an NVIDIA GPU attestation
  --resolve-version, -rv <file|--vm url>
                                    Resolve SecretVM version from TDX or AMD SEV-SNP quote
  --verify-workload, -vw <file|--vm url> [--compose <file>] [--docker-files <tar> | --docker-files-sha256 <hex>] [--dstack-app-id <hex>] [--runtime-events <file>]
                                    Verify workload against a docker-compose (fetched from VM if --vm).
                                    --docker-files accepts a path to the Dockerfiles archive; its SHA-256 is
                                    computed client-side. --docker-files-sha256 supplies the digest directly
                                    (skips the file read). On TDX the digest extends RTMR3; on SEV-SNP it is
                                    appended to the kernel cmdline that feeds the launch measurement.
                                    --dstack-app-id supplies the dstack app-id (RTMR3's first event on newer
                                    VMs) for offline verification; fetched from /info automatically with --vm.
                                    --runtime-events supplies a saved /runtime-events response, needed offline
                                    when the VM measured its key provider; fetched automatically with --vm.
  --check-agent <id> --chain <name>
                                    Resolve and verify an ERC-8004 agent on-chain
  --agent <file>                    Verify an ERC-8004 agent from a metadata JSON file
  --compose <file|--vm url>         Fetch (from a VM or a file) and print the docker-compose
                                    to stdout. No verification. Useful for piping.

Options:
  --vm <url>           Fetch quote from a VM instead of a file (works with --cpu, --tdx, --sev, --gpu, -rv, -vw)
                       Without an explicit port, tries 29343 then 21434 (5s per probe).
  --tls-url <url>      TLS service endpoint for --secretvm binding verification.
                       Alias: --service-url
  --chain NAME         Chain name for --check-agent (e.g. base, ethereum, arbitrum)
  --product NAME       AMD product name (Genoa, Milan, Turin). Optional; auto-detected if omitted.
  --json               Output minimal JSON (valid, checks, errors) — omits the report fields
  --raw                Output full JSON result (includes the parsed report fields)
  --gpu-claims-version <version>
                       NVIDIA claims version for --gpu/--secretvm: 2.0, 3.0 or 4.0 (default: 4.0)
  --verbose, -v        Print all attestation report fields (text mode only)
  --reload-amd-kds     Bypass the local AMD KDS cache and re-fetch VCEK,
                       cert chain, and CRL from kdsintf.amd.com (no effect on TDX)
  --strict             Fail closed when AMD KDS is unreachable or rate-limited
                       instead of falling back to a stale cached entry. Trades
                       availability for freshness. No effect on TDX.
  --proof-of-cloud     Verify if the machine is registered with ProofOfCloud alliance. Optional
  --enforce-gpu        Require a verifiable GPU attestation for --secretvm. A CPU-only
                       VM (no /gpu) then fails closed instead of passing.
  --show-compose       Print the docker-compose.yaml that was verified, after the
                       check list. Works with --secretvm, --verify-workload,
                       --check-agent, --agent.
  --version, -V        Print secretvm-verify version and exit.

Examples:
  secretvm-verify --secretvm my-vm.example.com:21434
  secretvm-verify --secretvm my-vm.example.com:29343 --tls-url my-vm.example.com:21434
  secretvm-verify --k8scluster my-vm.scrtlabs.com
  secretvm-verify --secretvm my-vm.example.com:21434 --docker-files-sha256 <hex>
  secretvm-verify --tdx cpu_quote.txt
  secretvm-verify --tdx --vm my-vm.example.com:21434
  secretvm-verify --cpu --vm my-vm.example.com:21434
  secretvm-verify --sev amd_cpu_quote.txt --product Genoa
  secretvm-verify --gpu gpu_attest.txt
  secretvm-verify --cpu cpu_quote.txt --raw
  secretvm-verify -rv --vm my-vm.example.com:21434
  secretvm-verify -vw --vm my-vm.example.com:21434
  secretvm-verify --verify-workload cpu_quote.txt --compose docker-compose.yaml
  secretvm-verify --verify-workload cpu_quote.txt --compose docker-compose.yaml --docker-files docker-files.tar
  secretvm-verify --verify-workload cpu_quote.txt --compose docker-compose.yaml --docker-files-sha256 <hex>
  secretvm-verify --check-agent 38114 --chain base
  secretvm-verify --check-agent 38114 --chain base -v
  secretvm-verify --agent metadata.json
  secretvm-verify --secretvm my-vm.example.com:21434 --show-compose
  secretvm-verify --compose --vm my-vm.example.com:21434
  secretvm-verify --compose docker-compose.yaml`;

function formatError(err: any): string {
  const cause = err?.cause;
  if (cause?.code === "ECONNREFUSED") {
    return `Could not connect to ${cause.address}:${cause.port} - Connection refused`;
  }
  if (cause?.code === "ENOTFOUND") {
    return `Could not resolve hostname: ${cause.hostname}`;
  }
  if (cause?.code === "ETIMEDOUT" || cause?.code === "ECONNRESET") {
    return `Connection to ${cause.address || "host"}:${cause.port || ""} timed out`;
  }
  if (err?.message) return err.message;
  return String(err);
}

// Determine which command to run
let result: AttestationResult;

try {

  if (getFlag("--secretvm")) {
    const url = getFlagValue("--secretvm") ?? getPositional();
    if (!url) {
      console.log(USAGE);
      process.exit(1);
    }
    if (!jsonOut) console.log(`Verifying ${url}\n`);
    result = await checkSecretVm(url, {
      product,
      reloadAmdKds,
      checkProofOfCloud: checkPoc,
      dockerFilesInput,
      strict,
      tlsUrl,
      enforceGpu,
      gpuClaimsVersion,
    });
  } else if (getFlag("--cpu")) {
    const quoteData = await getCpuQuote("--cpu");
    const source = vmUrl ? vmUrl : getFlagValue("--cpu") ?? getPositional();
    if (!jsonOut) console.log(`Verifying CPU quote from ${source} ...\n`);
    result = await checkCpuAttestation(quoteData, product, reloadAmdKds, strict);
    if (checkPoc) result = await mergeProofOfCloud(result, quoteData);
  } else if (getFlag("--tdx")) {
    const quoteData = await getCpuQuote("--tdx");
    const source = vmUrl ? vmUrl : getFlagValue("--tdx") ?? getPositional();
    if (!jsonOut) console.log(`Verifying TDX quote from ${source} ...\n`);
    result = await checkTdxCpuAttestation(quoteData);
    if (checkPoc) result = await mergeProofOfCloud(result, quoteData);
  } else if (getFlag("--sev")) {
    const quoteData = await getCpuQuote("--sev");
    const source = vmUrl ? vmUrl : getFlagValue("--sev") ?? getPositional();
    if (!jsonOut) console.log(`Verifying AMD SEV-SNP report from ${source} ...\n`);
    result = await checkSevCpuAttestation(quoteData, product, reloadAmdKds, strict);
    if (checkPoc) result = await mergeProofOfCloud(result, quoteData);
  } else if (getFlag("--gpu")) {
    const quoteData = await getGpuQuote("--gpu");
    const source = vmUrl ? vmUrl : getFlagValue("--gpu") ?? getPositional();
    if (!jsonOut) console.log(`Verifying NVIDIA GPU attestation from ${source} ...\n`);
    result = await checkNvidiaGpuAttestation(quoteData, gpuClaimsVersion);
  } else if (getFlag("--resolve-version") || getFlag("-rv")) {
    const quoteData = await getCpuQuote("--resolve-version", "-rv");
    const quoteType = detectCpuQuoteType(quoteData);
    if (quoteType === "SEV-SNP") {
      // Step 1: cryptographic quote verification
      const quoteResult = await checkSevCpuAttestation(quoteData, product, reloadAmdKds, strict);
      // Step 2: registry lookup
      const version = await resolveAmdSevVersion(quoteData);
      if (raw) {
        console.log(JSON.stringify({ quote: quoteResult, version }, null, 2));
        process.exit(quoteResult.valid && !!version ? 0 : 1);
      }
      if (json) {
        console.log(JSON.stringify({ quote: minimalJson(quoteResult), version }, null, 2));
        process.exit(quoteResult.valid && !!version ? 0 : 1);
      }
      if (!quoteResult.valid) {
        console.log("🚫 Quote cryptographic verification failed");
        process.exit(1);
      }
      if (version) {
        console.log(`✅ Authentic SecretVM confirmed`);
        console.log(`Template: ${version.template_name}`);
        console.log(`VM type:  ${version.vm_type}`);
        console.log(`Version:  ${version.artifacts_ver}`);
      } else {
        console.log("🚫 SecretVM artifacts not found in registry (unknown version)");
      }
      process.exit(quoteResult.valid && !!version ? 0 : 1);
    } else {
      const quoteResult = await checkTdxCpuAttestation(quoteData);
      const version = await resolveSecretVmVersion(quoteData);
      if (raw) {
        console.log(JSON.stringify({ quote: quoteResult, version }, null, 2));
        process.exit(quoteResult.valid && !!version ? 0 : 1);
      }
      if (json) {
        console.log(JSON.stringify({ quote: minimalJson(quoteResult), version }, null, 2));
        process.exit(quoteResult.valid && !!version ? 0 : 1);
      }
      if (!quoteResult.valid) {
        console.log("🚫 Attestation doesn't belong to an authentic SecretVM");
        process.exit(1);
      }
      if (version) {
        console.log(`Template: ${version.template_name}`);
        console.log(`Version:  ${version.artifacts_ver}`);
      } else {
        console.log("No matching SecretVM version found in registry.");
      }
      process.exit(!!version ? 0 : 1);
    }
  } else if (getFlag("--verify-workload") || getFlag("-vw")) {
    const quoteData = await getCpuQuote("--verify-workload", "-vw");
    let composeData: string;
    if (vmUrl) {
      composeData = await fetchFromVm("docker-compose");
    } else {
      const composeFile = getFlagValue("--compose");
      if (!composeFile) { console.log(USAGE); process.exit(1); }
      composeData = readFileSync(composeFile, "utf8");
    }
    // dstack app-id (RTMR3's first event on newer VMs). Prefer the explicit
    // flag; otherwise fetch /info from the VM (best-effort — older VMs 404).
    let dstackAppId = dstackAppIdFlag ?? "";
    if (!dstackAppId && vmUrl) {
      try {
        dstackAppId = extractDstackAppId(await fetchFromVm("info"));
      } catch {
        /* no /info endpoint — fall back to the pre-dstack schema */
      }
    }
    let runtimeEvents = runtimeEventsFile ? readFileSync(runtimeEventsFile, "utf8") : "";
    if (!runtimeEvents && dstackAppId && vmUrl) {
      try {
        runtimeEvents = await fetchFromVm("runtime-events");
      } catch {
        /* no /runtime-events endpoint — no key-provider event */
      }
    }
    // Uses the shared dockerFilesInput parsed at the top. For TDX the digest
    // becomes RTMR3 log[2]; for SEV it is appended as
    // `docker_additional_files_hash=<hex>` to the kernel cmdline that feeds
    // the launch measurement.
    const quoteType = detectCpuQuoteType(quoteData);
    if (quoteType === "SEV-SNP") {
      // Step 1: cryptographic quote verification
      const quoteResult = await checkSevCpuAttestation(quoteData, product, reloadAmdKds, strict);
      if (raw) {
        const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
        console.log(JSON.stringify({ quote: quoteResult, workload: workloadResult }, null, 2));
        process.exit(quoteResult.valid && workloadResult.status === "authentic_match" ? 0 : 1);
      }
      if (json) {
        const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
        console.log(JSON.stringify({ quote: minimalJson(quoteResult), workload: workloadResult }, null, 2));
        process.exit(quoteResult.valid && workloadResult.status === "authentic_match" ? 0 : 1);
      }
      if (!quoteResult.valid) {
        console.log("🚫 Quote cryptographic verification failed");
        process.exit(1);
      }
      // Workload verification — authoritative; also identifies VM version
      const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
      const src = dockerComposeSource(vmUrl);
      if (workloadResult.status === "authentic_match") {
        console.log(`✅ Authentic SecretVM confirmed: ${workloadResult.template_name} ${workloadResult.artifacts_ver} (${workloadResult.env})`);
        console.log(`✅ Confirmed that the VM is running ${src}`);
      } else if (workloadResult.status === "authentic_mismatch") {
        console.log(`✅ Authentic SecretVM confirmed: ${workloadResult.template_name} ${workloadResult.artifacts_ver} (${workloadResult.env})`);
        console.log(`🚫 Attestation does not match ${src}`);
      } else {
        // not_authentic: try version lookup to give a richer error message
        const version = await resolveAmdSevVersion(quoteData);
        if (version) {
          console.log(`✅ Authentic SecretVM (${version.vm_type}/${version.template_name} ${version.artifacts_ver})`);
          console.log(`🚫 Attestation does not match ${src}`);
        } else {
          console.log("🚫 SecretVM artifacts not found in registry");
        }
      }
      if (showCompose) {
        console.log("\nDocker compose:");
        console.log(composeData);
      }
      process.exit(workloadResult.status === "authentic_match" ? 0 : 1);
    } else {
      const quoteResult = await checkTdxCpuAttestation(quoteData);
      if (raw) {
        const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
        console.log(JSON.stringify({ quote: quoteResult, workload: workloadResult }, null, 2));
        process.exit(quoteResult.valid && workloadResult.status === "authentic_match" ? 0 : 1);
      }
      if (json) {
        const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
        console.log(JSON.stringify({ quote: minimalJson(quoteResult), workload: workloadResult }, null, 2));
        process.exit(quoteResult.valid && workloadResult.status === "authentic_match" ? 0 : 1);
      }
      if (!quoteResult.valid) {
        console.log("🚫 Attestation doesn't belong to an authentic SecretVM");
        process.exit(1);
      }
      const workloadResult = await verifyWorkload(quoteData, composeData, dockerFilesInput, dstackAppId, runtimeEvents);
      console.log(formatWorkloadResult(workloadResult, vmUrl));
      if (showCompose) {
        console.log("\nDocker compose:");
        console.log(composeData);
      }
      process.exit(workloadResult.status === "authentic_match" ? 0 : 1);
    }
  } else if (getFlag("--check-agent")) {
    const id = getFlagValue("--check-agent");
    const chain = getFlagValue("--chain");
    if (!id || !chain) {
      console.log(USAGE);
      process.exit(1);
    }
    if (!jsonOut) console.log(`Resolving and verifying agent ${id} on ${chain} ...\n`);
    result = await checkAgent(Number(id), chain, reloadAmdKds, checkPoc, strict);
  } else if (getFlag("--agent")) {
    const file = getFlagValue("--agent") ?? getPositional();
    if (!file) {
      console.log(USAGE);
      process.exit(1);
    }
    const metadata = JSON.parse(readFileSync(file, "utf8"));
    if (!jsonOut) console.log(`Verifying agent "${metadata.name}" ...\n`);
    result = await verifyAgent(metadata, reloadAmdKds, checkPoc, strict);
  } else if (getFlag("--compose") && !getFlag("--verify-workload") && !getFlag("-vw")) {
    // Standalone verb: just fetch/read the docker-compose and print to stdout.
    // (`--compose` also works as an option inside `--verify-workload`; the guard
    // above prevents that mode from falling through here.)
    let composeData: string;
    if (vmUrl) {
      composeData = await fetchFromVm("docker-compose");
    } else {
      const composeFile = getFlagValue("--compose") ?? getPositional();
      if (!composeFile || composeFile.startsWith("--")) {
        console.log(USAGE);
        process.exit(1);
      }
      composeData = readFileSync(composeFile, "utf8");
    }
    process.stdout.write(composeData);
    if (!composeData.endsWith("\n")) process.stdout.write("\n");
    process.exit(0);
  } else if (getFlag("--k8scluster")) {
    const masterDomain = getFlagValue("--k8scluster");
    if (!masterDomain) {
      console.log(USAGE);
      process.exit(1);
    }

    const discoveryPort = 30081;
    console.log(`🔍 Fetching cluster nodes from ${masterDomain}:${discoveryPort}...`);
    
    let nodesCsv = "";
    try {
      const resp = await fetch(`http://${masterDomain}:${discoveryPort}/nodes.csv`);
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      nodesCsv = await resp.text();
    } catch (e) {
      console.log("❌ Failed to retrieve node list or list is empty.");
      process.exit(1);
    }

    const lines = nodesCsv.split('\n').map(l => l.trim()).filter(Boolean);
    if (lines.length === 0) {
      console.log("❌ Failed to retrieve node list or list is empty.");
      process.exit(1);
    }

    console.log("📋 Processing Cluster Nodes...");
    console.log("--------------------------------------------------------");

    let allSuccess = true;

    for (const line of lines) {
      const parts = line.split(',');
      const nodeName = parts[0]?.trim();
      const ipTarget = parts[1]?.trim();
      
      if (!nodeName) continue;

      let verifyTarget = "";

      if (nodeName === "k3s-server") {
        verifyTarget = masterDomain;
      } else if (ipTarget) {
        const certDns = await getCertDns(ipTarget, 29343);
        if (certDns) {
          verifyTarget = certDns;
        } else {
          console.log(`❌ FAILED to figure out FQDN for ${nodeName}`);
          allSuccess = false;
          continue;
        }
      }

      console.log(`🛡️  Attesting Node: ${nodeName}`);
      console.log(`    Node IP: ${ipTarget}`);
      console.log(`    Domain:  ${verifyTarget}\n`);

      try {
        const nodeResult = await checkSecretVm(`https://${verifyTarget}`, {
          product,
          reloadAmdKds,
          checkProofOfCloud: checkPoc,
          dockerFilesInput,
          strict,
          enforceGpu,
        });
        
        console.log("Checks:");
        for (const [name, passed] of Object.entries(nodeResult.checks)) {
          console.log(formatCheckLine(name, passed));
        }

        if (nodeResult.errors.length > 0) {
          console.log("\nErrors:");
          for (const err of nodeResult.errors) console.log(`  - ${err}`);
        }

        if (nodeResult.valid) {
          console.log(`\n✅ Verification SUCCESSFUL for ${nodeName}`);
        } else {
          console.log(`\n❌ Verification FAILED for ${nodeName}`);
          allSuccess = false;
        }
      } catch (err: any) {
        console.log(`❌ Verification FAILED for ${nodeName} (Error: ${err.message})`);
        allSuccess = false;
      }
      console.log("--------------------------------------------------------");
    }

    console.log("🎉 Cluster attestation complete.");
    process.exit(allSuccess ? 0 : 1);
  } else {
    // Legacy: bare URL defaults to --secretvm
    const url = getPositional();
    if (!url) {
      console.log(USAGE);
      process.exit(1);
    }
    if (!jsonOut) console.log(`Verifying ${url}\n`);
    result = await checkSecretVm(url, {
      product,
      reloadAmdKds,
      checkProofOfCloud: checkPoc,
      dockerFilesInput,
      strict,
      tlsUrl,
      enforceGpu,
    });
  }

  // Output
  if (raw) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }
  if (json) {
    console.log(JSON.stringify(minimalJson(result), null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  const report = result.report;

  console.log("Checks:");
  for (const [name, passed] of Object.entries(result.checks)) {
    console.log(formatCheckLine(name, passed));
  }

  // dstack app-id. Printed outside the check list because it is provenance
  // metadata, not a pass/fail check — but it has to be visible somewhere in the
  // default output, or a user cannot tell an attested app-id from one the VM
  // simply claimed (which is always the case on SEV-SNP).
  if (typeof report.dstack_app_id === "string") {
    const attested = report.dstack_app_id_verified === true;
    console.log(
      `\ndstack app-id: ${report.dstack_app_id}` +
        `\n  ${attested ? "✅ attested" : "⚠️  NOT attested"} — ` +
        (attested
          ? "measured into this VM's RTMR3 and confirmed by the quote"
          : "reported by the VM but not proven by the attestation"),
    );
    // Set only on a matching replay, so it is proven whenever the app-id is.
    if (attested && report.workload?.key_provider) {
      const { name, id } = report.workload.key_provider;
      console.log(`key provider: ${name} ${id}`);
    }
  }

  if (verbose) {
    // For direct --tdx/--sev calls the CPU fields live at report top-level.
    // After mergeProofOfCloud splices proof_of_cloud into report, we must
    // exclude it from the CPU quote dump or it renders twice.
    let cpuQuote: any = null;
    if (report.cpu) {
      cpuQuote = report.cpu;
    } else if (["TDX", "SEV-SNP"].includes(result.attestationType)) {
      const { proof_of_cloud: _poc, ...cpuFields } = report;
      cpuQuote = cpuFields;
    }
    const gpuQuote =
      report.gpu ??
      (result.attestationType === "NVIDIA-GPU" ? report : null);
    const poc = report.proof_of_cloud;
    if (cpuQuote) {
      console.log("\nCPU quote:");
      console.log(JSON.stringify(cpuQuote, null, 2));
    }
    if (gpuQuote) {
      console.log("\nGPU quote:");
      console.log(JSON.stringify(gpuQuote, null, 2));
    }
    if (poc) {
      console.log("\nProof of cloud:");
      console.log(JSON.stringify(poc, null, 2));
    }
  }

  if (result.errors.length > 0) {
    console.log("\nErrors:");
    for (const err of result.errors) console.log(`  - ${err}`);
  }

  if (showCompose && typeof report.docker_compose === "string") {
    console.log("\nDocker compose:");
    console.log(report.docker_compose);
  }

  console.log(`\n${result.valid ? "✅ All Passed" : "🚫 Failed"}`);
  process.exit(result.valid ? 0 : 1);

} catch (err: any) {
  console.error(`Error: ${formatError(err)}`);
  process.exit(1);
}
