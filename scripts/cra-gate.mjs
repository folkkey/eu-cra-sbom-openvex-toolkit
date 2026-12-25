import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const ACTION_VERSION = "1.1.0";
export const DEFAULT_API_ENDPOINT = "https://api.novaerp.vn/cve/pro/sbom/scan";
export const CRA_STUDIO_URL = "https://cra.novaerp.vn/?utm_source=github_action";
export const CRA_OPENVEX_URL = "https://cra.novaerp.vn/openvex-generator/?utm_source=github_action";
export const CRA_ENISA_24H_URL = "https://cra.novaerp.vn/enisa-24h/?utm_source=github_action";
export const CRA_VAULT_URL = "https://cra.novaerp.vn/vault/?utm_source=github_action";
export const CVE_ALERTS_URL = "https://cve.novaerp.vn/alerts/?utm_source=github_action";
export const CVE_SITE_BASE = "https://cve.novaerp.vn";
export const OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0";

export const AUTO_MANIFEST_CANDIDATES = [
  "package-lock.json",
  "package.json",
  "requirements.txt",
  "bom.json",
  "sbom.json",
  "cyclonedx.json",
  "go.mod",
];

function getEnvInput(env, name, fallback = "") {
  const dashed = `INPUT_${name.toUpperCase()}`;
  const underscored = `INPUT_${name.toUpperCase().replace(/-/g, "_")}`;
  const raw = env[dashed] ?? env[underscored];
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return fallback;
  }
  return String(raw).trim();
}

function parseBoolean(raw, defaultValue = true) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return defaultValue;
  }
  const norm = String(raw).trim().toLowerCase();
  if (["true", "1", "yes", "y", "on"].includes(norm)) return true;
  if (["false", "0", "no", "n", "off"].includes(norm)) return false;
  return defaultValue;
}

function parseNumber(raw, defaultValue = 0.5) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return defaultValue;
  }
  const n = Number(raw);
  if (!Number.isFinite(n)) return defaultValue;
  return Math.max(0, Math.min(1, n));
}

export function parseInputs(env = process.env) {
  const defaultProduct = env.GITHUB_REPOSITORY || "local-product";
  return {
    manifestPath: getEnvInput(env, "manifest-path", "package.json"),
    productName: getEnvInput(env, "product-name", defaultProduct),
    failOnKev: parseBoolean(getEnvInput(env, "fail-on-kev", "true"), true),
    maxEpss: parseNumber(getEnvInput(env, "max-epss", "0.50"), 0.5),
    openvexOutput: getEnvInput(env, "openvex-output", "cra-openvex.json"),
    csafOutput: getEnvInput(env, "csaf-output", ""),
    apiKey: getEnvInput(env, "api-key", ""),
    apiEndpoint: getEnvInput(env, "api-endpoint", DEFAULT_API_ENDPOINT),
  };
}

export function normalizeRelPath(p) {
  return String(p ?? "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

export function resolveManifestPaths(manifestPathInput, cwd = process.cwd()) {
  const raw = String(manifestPathInput ?? "package.json").trim();

  if (raw.toLowerCase() === "auto") {
    const found = [];
    const seenPkgLock = fs.existsSync(path.resolve(cwd, "package-lock.json"));
    for (const candidate of AUTO_MANIFEST_CANDIDATES) {
      if (candidate === "package.json" && seenPkgLock) {
        continue; // Prefer resolved lockfile over loose ranges when both exist
      }
      const resolvedPath = path.resolve(cwd, candidate);
      if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isFile()) {
        found.push({
          displayPath: normalizeRelPath(candidate),
          resolvedPath,
        });
      }
    }
    return {
      mode: "auto",
      manifests: found,
      missing: found.length === 0 ? [...AUTO_MANIFEST_CANDIDATES] : [],
    };
  }

  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const manifests = [];
  const missing = [];
  const seen = new Set();

  for (const part of parts) {
    const displayPath = normalizeRelPath(part);
    if (seen.has(displayPath)) continue;
    seen.add(displayPath);
    const resolvedPath = path.resolve(cwd, part);
    if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isFile()) {
      manifests.push({ displayPath, resolvedPath });
    } else {
      missing.push({ inputPath: part, resolvedPath });
    }
  }

  return { mode: "explicit", manifests, missing };
}

function cleanVersionSpec(spec) {
  const raw = String(spec ?? "").trim();
  if (!raw) return "";
  const match = raw.match(/(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)/);
  if (match) return match[1];
  const twoPart = raw.match(/(\d+\.\d+)/);
  return twoPart ? twoPart[1] : raw.replace(/^[\^~>=<v\s]+/, "");
}

export function buildPurl(ecosystem, packageName, version = "") {
  const pkg = String(packageName ?? "unknown").trim();
  const eco = String(ecosystem ?? "").trim().toLowerCase();
  const ver = cleanVersionSpec(version);
  const verSuffix = ver ? `@${encodeURIComponent(ver)}` : "";

  if (eco === "npm" || (!eco && pkg.startsWith("@"))) {
    if (pkg.startsWith("@") && pkg.includes("/")) {
      const [scope, name] = pkg.split("/", 2);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(name)}${verSuffix}`;
    }
    return `pkg:npm/${encodeURIComponent(pkg)}${verSuffix}`;
  }
  if (eco === "pypi" || eco === "pip" || eco === "python") {
    const normPy = pkg.toLowerCase().replace(/[_.]+/g, "-");
    return `pkg:pypi/${encodeURIComponent(normPy)}${verSuffix}`;
  }
  if (eco === "go" || eco === "golang") {
    return `pkg:golang/${pkg}${verSuffix}`;
  }
  if (eco === "maven") {
    const normalizedMaven = pkg.includes(":") ? pkg.replace(":", "/") : pkg;
    return `pkg:maven/${normalizedMaven}${verSuffix}`;
  }
  if (eco === "crates.io" || eco === "cargo" || eco === "rust") {
    return `pkg:cargo/${encodeURIComponent(pkg)}${verSuffix}`;
  }
  return `pkg:generic/${encodeURIComponent(pkg)}${verSuffix}`;
}

export function buildProductPurl(productName) {
  const clean = String(productName ?? "product")
    .trim()
    .replace(/^https?:\/\/[^/]+\//i, "")
    .replace(/[^A-Za-z0-9._/-]+/g, "-")
    .replace(/^\/+|\/+$/g, "");
  return `pkg:generic/${clean || "product"}`;
}

function extractLockfilePackages(parsed) {
  const components = [];
  const seen = new Set();

  const addComp = (name, version) => {
    const cleanName = String(name ?? "").trim();
    const cleanVer = cleanVersionSpec(version);
    if (!cleanName || !cleanVer) return;
    const key = `${cleanName}@${cleanVer}`;
    if (seen.has(key)) return;
    seen.add(key);
    components.push({
      type: "library",
      name: cleanName,
      version: cleanVer,
      ecosystem: "npm",
      purl: buildPurl("npm", cleanName, cleanVer),
    });
  };

  // npm lockfileVersion 2 & 3 ("packages" object)
  if (parsed && typeof parsed.packages === "object" && parsed.packages !== null) {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (!pkgPath || !meta || typeof meta !== "object") continue;
      const marker = "node_modules/";
      const idx = pkgPath.lastIndexOf(marker);
      const derivedName =
        typeof meta.name === "string" && meta.name.trim()
          ? meta.name.trim()
          : idx !== -1
            ? pkgPath.slice(idx + marker.length)
            : "";
      if (derivedName && meta.version) {
        addComp(derivedName, meta.version);
      }
    }
  }

  // npm lockfileVersion 1 ("dependencies" recursive tree)
  const walkDeps = (depsObj) => {
    if (!depsObj || typeof depsObj !== "object") return;
    for (const [depName, info] of Object.entries(depsObj)) {
      if (!info || typeof info !== "object") continue;
      if (info.version && !String(info.version).startsWith("file:")) {
        addComp(depName, info.version);
      }
      if (info.dependencies) {
        walkDeps(info.dependencies);
      }
    }
  };
  if (components.length === 0 && parsed?.dependencies) {
    walkDeps(parsed.dependencies);
  }

  return components;
}

/**
 * Parses package.json, package-lock.json, requirements.txt, CycloneDX JSON, or go.mod.
 * Converts package-lock.json into CycloneDX 1.5 JSON payload so POST /cve/pro/sbom/scan
 * evaluates every resolved dependency accurately.
 */
export function prepareManifestForScan(rawContent, filePath = "package.json") {
  const trimmed = String(rawContent ?? "").trim();
  const lowerPath = String(filePath ?? "").toLowerCase();
  const componentIndex = new Map();

  const registerComponent = (ecosystem, name, version, purl) => {
    const cleanName = String(name ?? "").trim();
    if (!cleanName) return;
    const cleanVer = cleanVersionSpec(version);
    const resolvedPurl = purl || buildPurl(ecosystem, cleanName, cleanVer);
    componentIndex.set(cleanName.toLowerCase(), {
      name: cleanName,
      version: cleanVer,
      ecosystem,
      purl: resolvedPurl,
    });
  };

  if (trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON in ${filePath}: ${err.message}`);
    }

    // 1. CycloneDX JSON
    if (
      String(parsed?.bomFormat ?? "").toLowerCase() === "cyclonedx" ||
      Array.isArray(parsed?.components)
    ) {
      const comps = Array.isArray(parsed.components) ? parsed.components : [];
      for (const c of comps) {
        if (!c?.name) continue;
        const fullName = c.group ? `${c.group}/${c.name}` : c.name;
        registerComponent("", c.name, c.version || "", c.purl || "");
        if (c.group) {
          registerComponent("", fullName, c.version || "", c.purl || "");
        }
      }
      return {
        detectedFormat: "cyclonedx_json",
        apiManifestPayload: trimmed,
        localComponentCount: comps.length,
        componentIndex,
      };
    }

    // 2. npm package-lock.json (v1 / v2 / v3)
    if (
      lowerPath.endsWith("package-lock.json") ||
      lowerPath.endsWith("npm-shrinkwrap.json") ||
      typeof parsed?.lockfileVersion === "number" ||
      (parsed?.packages && typeof parsed.packages === "object" && "" in parsed.packages)
    ) {
      const lockComponents = extractLockfilePackages(parsed);
      for (const comp of lockComponents) {
        registerComponent("npm", comp.name, comp.version, comp.purl);
      }
      const cyclonedxPayload = JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.5",
        version: 1,
        components: lockComponents.map((c) => ({
          type: "library",
          name: c.name,
          version: c.version,
          purl: c.purl,
        })),
      });
      return {
        detectedFormat: "package_lock_json",
        apiManifestPayload: cyclonedxPayload,
        localComponentCount: lockComponents.length,
        componentIndex,
      };
    }

    // 3. Standard package.json
    const sections = [
      parsed?.dependencies,
      parsed?.optionalDependencies,
      parsed?.peerDependencies,
      parsed?.devDependencies,
    ];
    for (const sec of sections) {
      if (!sec || typeof sec !== "object") continue;
      for (const [depName, spec] of Object.entries(sec)) {
        if (!componentIndex.has(depName.toLowerCase())) {
          registerComponent("npm", depName, String(spec ?? ""));
        }
      }
    }
    return {
      detectedFormat: "package_json",
      apiManifestPayload: trimmed,
      localComponentCount: componentIndex.size,
      componentIndex,
    };
  }

  // 4. Go module (go.mod)
  if (lowerPath.endsWith("go.mod") || /^module\s+\S+/m.test(trimmed)) {
    const lines = trimmed.split(/\r?\n/);
    for (const line of lines) {
      const clean = line.replace(/\/\/.*$/, "").trim();
      if (!clean || clean.startsWith("module ") || clean.startsWith("go ") || clean === "require (" || clean === ")") {
        continue;
      }
      const reqMatch = clean.replace(/^require\s+/, "").match(/^([^\s]+)\s+v?([^\s]+)/);
      if (reqMatch) {
        registerComponent("golang", reqMatch[1], reqMatch[2]);
      }
    }
    return {
      detectedFormat: "go_mod",
      apiManifestPayload: trimmed,
      localComponentCount: componentIndex.size,
      componentIndex,
    };
  }

  // 5. Python requirements.txt
  const lines = trimmed.split(/\r?\n/);
  for (const line of lines) {
    const clean = line.replace(/#.*$/, "").trim();
    if (!clean || clean.startsWith("-")) continue;
    const match = clean.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([0-9A-Za-z_.*+-]+))?/);
    if (match) {
      registerComponent("pypi", match[1], match[2] || "");
    }
  }
  return {
    detectedFormat: "requirements_txt",
    apiManifestPayload: trimmed,
    localComponentCount: componentIndex.size,
    componentIndex,
  };
}

export function findPackageLine(rawContent, packageName) {
  const pkg = String(packageName ?? "").trim();
  if (!rawContent || !pkg) return 1;
  const lines = String(rawContent).split(/\r?\n/);
  const escaped = pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`"${escaped}"\\s*:`, "i"),
    new RegExp(`"node_modules/${escaped}"\\s*:`, "i"),
    new RegExp(`"name"\\s*:\\s*"${escaped}"`, "i"),
    new RegExp(`^\\s*${escaped.replace(/[-_.]+/g, "[-_.]+")}(?:\\[[^\\]]*\\])?\\s*(?:[=<>!~@;\\s]|$)`, "i"),
  ];
  for (const regex of patterns) {
    for (let i = 0; i < lines.length; i++) {
      if (regex.test(lines[i])) return i + 1;
    }
  }
  return 1;
}

export function buildAdvisoryUrl(cveId, withUtm = false) {
  const id = String(cveId ?? "UNKNOWN-CVE").trim().toUpperCase();
  const base = `${CVE_SITE_BASE}/cve/${encodeURIComponent(id)}/`;
  return withUtm ? `${base}?utm_source=github_action` : base;
}

export async function callSbomScanApi({
  manifestPayload,
  apiKey = "",
  apiEndpoint = DEFAULT_API_ENDPOINT,
  timeoutMs = 25000,
  retries = 2,
  fetchFn = globalThis.fetch,
}) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": `eu-cra-sbom-openvex-toolkit/${ACTION_VERSION}`,
  };
  if (apiKey && apiKey.trim()) {
    headers["X-Polar-License-Key"] = apiKey.trim();
  }

  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(apiEndpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ manifest: manifestPayload, minEpssThreshold: 0.0 }),
        signal: controller.signal,
      });

      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        if (res.status >= 500 && attempt < retries) {
          lastErr = new Error(`HTTP ${res.status}`);
          await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
          continue;
        }
        throw new Error(
          `SBOM scan API returned HTTP ${res.status}${errText ? `: ${errText.slice(0, 200)}` : ""}`
        );
      }
      return await res.json();
    } catch (err) {
      lastErr = err;
      if (attempt < retries && (err?.name === "AbortError" || err?.cause)) {
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        continue;
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr;
}

export function normalizeAndDeduplicateFindings(rawFindings, componentIndex = new Map(), manifestPath = "package.json", rawContent = "") {
  const byKey = new Map();

  for (const item of rawFindings ?? []) {
    const cveId = String(item?.cveId ?? "UNKNOWN-CVE").trim().toUpperCase();
    const packageName = String(item?.affectedPackage ?? item?.packageName ?? "unknown").trim();
    const localMeta = componentIndex.get(packageName.toLowerCase());
    const ecosystem = String(item?.affectedEcosystem ?? item?.ecosystem ?? localMeta?.ecosystem ?? "").trim();
    const installedVersion = String(item?.installedVersion ?? localMeta?.version ?? "").trim();
    const fixedVersion = String(item?.fixedVersion ?? "").trim() || null;
    const purl = localMeta?.purl || buildPurl(ecosystem, packageName, installedVersion);

    const epssScore =
      typeof item?.epssScore === "number" && Number.isFinite(item.epssScore)
        ? item.epssScore
        : null;
    const cvssV3Score =
      typeof item?.cvssV3Score === "number" && Number.isFinite(item.cvssV3Score)
        ? item.cvssV3Score
        : null;
    const inCisaKev = Boolean(item?.inCisaKev);
    const recommendedSlaDays =
      typeof item?.recommendedSlaDays === "number" && Number.isFinite(item.recommendedSlaDays)
        ? item.recommendedSlaDays
        : inCisaKev
          ? 14
          : 30;
    const summary = String(item?.defensiveSummary ?? item?.summary ?? "").trim();
    const line = item?.startLine || (rawContent ? findPackageLine(rawContent, packageName) : 1);

    const key = `${cveId}::${packageName.toLowerCase()}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        cveId,
        packageName,
        ecosystem,
        installedVersion,
        fixedVersion,
        purl,
        inCisaKev,
        epssScore,
        cvssV3Score,
        recommendedSlaDays,
        summary,
        manifestPath,
        startLine: line,
        advisoryUrl: buildAdvisoryUrl(cveId, false),
      });
    } else {
      existing.inCisaKev = existing.inCisaKev || inCisaKev;
      if (epssScore !== null && (existing.epssScore === null || epssScore > existing.epssScore)) {
        existing.epssScore = epssScore;
      }
      if (cvssV3Score !== null && (existing.cvssV3Score === null || cvssV3Score > existing.cvssV3Score)) {
        existing.cvssV3Score = cvssV3Score;
      }
      if (!existing.fixedVersion && fixedVersion) {
        existing.fixedVersion = fixedVersion;
      }
    }
  }

  return Array.from(byKey.values()).sort((a, b) => {
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    const epssDiff = (b.epssScore ?? -1) - (a.epssScore ?? -1);
    if (epssDiff !== 0) return epssDiff;
    const cvssDiff = (b.cvssV3Score ?? -1) - (a.cvssV3Score ?? -1);
    if (cvssDiff !== 0) return cvssDiff;
    return a.cveId.localeCompare(b.cveId);
  });
}

/**
 * Builds a spec-compliant OpenVEX v0.2.0 JSON document (strictly Zero-PoC).
 */
export function buildOpenVexDocument({
  productName,
  findings,
  timestamp = new Date().toISOString(),
  author = "CRAGate GitHub Action",
  documentId = null,
}) {
  const productPurl = buildProductPurl(productName);
  const slug = String(productName ?? "product")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "product";
  const docId =
    documentId || `https://cra.novaerp.vn/vex/${slug}/${crypto.randomUUID()}`;

  const statements = findings.map((f) => {
    const patchGuidance = f.fixedVersion
      ? `Upgrade ${f.packageName} to >= ${f.fixedVersion} (EU CRA Annex I Part II(2) security update without delay).`
      : `Apply vendor security patch or isolate affected component ${f.packageName} per EU CRA Annex I Part II(3).`;
    const article14Notice = f.inCisaKev
      ? ` ACTIVE CISA KEV: Assess EU CRA Regulation (EU) 2024/2847 Article 14(2)(a) 24-hour ENISA/CSIRT early warning obligation (${CRA_ENISA_24H_URL}).`
      : "";

    return {
      vulnerability: {
        "@id": f.advisoryUrl,
        name: f.cveId,
        ...(f.summary ? { description: f.summary } : {}),
      },
      timestamp,
      products: [
        {
          "@id": productPurl,
          subcomponents: [
            {
              "@id": f.purl,
            },
          ],
        },
      ],
      status: "affected",
      action_statement: `${patchGuidance} Defensive advisory: ${f.advisoryUrl}.${article14Notice}`,
      action_statement_timestamp: timestamp,
    };
  });

  return {
    "@context": OPENVEX_CONTEXT,
    "@id": docId,
    author,
    role: "EU CRA Automated CI Compliance Gate",
    timestamp,
    version: 1,
    tooling: `EU CRA Gate GitHub Action v${ACTION_VERSION} (folkkey/eu-cra-sbom-openvex-toolkit)`,
    statements,
  };
}

/**
 * Builds a spec-compliant OASIS CSAF 2.0 csaf_vex JSON document (BSI TR-03183-2 aligned, strictly Zero-PoC).
 */
export function buildCsafVexDocument({
  productName,
  findings,
  timestamp = new Date().toISOString(),
  publisherName = "CRAGate Automated CI Gate",
  trackingId = null,
}) {
  const slug = String(productName ?? "product")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "product";
  const datePart = timestamp.slice(0, 10).replace(/-/g, "");
  const id = trackingId || `CRA-VEX-${slug.toUpperCase().slice(0, 24)}-${datePart}`;
  const productPurl = buildProductPurl(productName);
  const rootProductId = `CSAFPID-${slug}`;

  const fullProductNames = [
    {
      name: String(productName || "product"),
      product_id: rootProductId,
      product_identification_helper: { purl: productPurl },
    },
  ];
  const seenProdIds = new Set([rootProductId]);

  const vulnerabilities = findings.map((f, idx) => {
    const compId = `CSAFPID-${idx + 1}-${String(f.packageName || "pkg").replace(/[^A-Za-z0-9._-]+/g, "-")}`;
    if (!seenProdIds.has(compId)) {
      seenProdIds.add(compId);
      fullProductNames.push({
        name: f.installedVersion ? `${f.packageName}@${f.installedVersion}` : f.packageName,
        product_id: compId,
        product_identification_helper: { purl: f.purl },
      });
    }
    const patchDetails = f.fixedVersion
      ? `Upgrade ${f.packageName} to >= ${f.fixedVersion} per EU CRA Annex I Part II(2).`
      : `Apply vendor security update or isolate ${f.packageName} per EU CRA Annex I Part II(3).`;

    return {
      cve: f.cveId,
      notes: [
        {
          category: "description",
          text: f.summary || `Defensive triage record for ${f.cveId} affecting ${f.packageName}.`,
        },
      ],
      product_status: {
        known_affected: [rootProductId, compId],
      },
      remediations: [
        {
          category: "vendor_fix",
          details: patchDetails,
          product_ids: [rootProductId, compId],
          url: f.advisoryUrl,
        },
      ],
      references: [
        {
          category: "external",
          summary: `ExploitFirst Zero-PoC Advisory for ${f.cveId}`,
          url: f.advisoryUrl,
        },
      ],
    };
  });

  return {
    document: {
      category: "csaf_vex",
      csaf_version: "2.0",
      title: `EU CRA CSAF 2.0 VEX Advisory — ${productName}`,
      lang: "en",
      publisher: {
        category: "vendor",
        name: publisherName,
        namespace: "https://cra.novaerp.vn",
      },
      tracking: {
        id,
        status: "final",
        version: "1",
        initial_release_date: timestamp,
        current_release_date: timestamp,
        generator: {
          engine: {
            name: "EU CRA Gate GitHub Action",
            version: ACTION_VERSION,
          },
          date: timestamp,
        },
        revision_history: [
          {
            date: timestamp,
            number: "1",
            summary: "Automated EU CRA SBOM/VEX CI compliance export.",
          },
        ],
      },
    },
    product_tree: {
      full_product_names: fullProductNames,
    },
    vulnerabilities,
  };
}

export function evaluateCraGate({ findings, failOnKev = true, maxEpss = 0.5 }) {
  const kevFindings = findings.filter((f) => f.inCisaKev);
  const highEpssFindings =
    typeof maxEpss === "number" && maxEpss < 1.0
      ? findings.filter((f) => f.epssScore !== null && f.epssScore > maxEpss)
      : [];

  const reasons = [];
  if (failOnKev && kevFindings.length > 0) {
    reasons.push(
      `${kevFindings.length} active CISA KEV vulnerabilit${kevFindings.length === 1 ? "y" : "ies"} detected (fail-on-kev=true; EU CRA Article 14 active exploitation risk)`
    );
  }
  if (highEpssFindings.length > 0) {
    reasons.push(
      `${highEpssFindings.length} finding(s) exceeded max-epss threshold of ${(maxEpss * 100).toFixed(1)}%`
    );
  }

  return {
    shouldFail: reasons.length > 0,
    kevCount: kevFindings.length,
    highEpssCount: highEpssFindings.length,
    article14Triggered: kevFindings.length > 0,
    reasons,
  };
}

function escMd(val) {
  return String(val ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

export function buildCraSummaryMarkdown({
  productName,
  manifestPaths,
  scannedComponents,
  totalComponents,
  lockedPackages,
  isPro,
  openvexOutput,
  csafOutput = "",
  findings,
  gate,
  maxEpss,
}) {
  const badge = gate.shouldFail ? "BLOCKED — ACTION REQUIRED" : "COMPLIANT / PASSED";
  const manifestList = manifestPaths.map((m) => `\`${m}\``).join(", ");
  const lines = [
    `## EU CRA Gate — SBOM, OpenVEX 0.2.0 & CSAF 2.0 (${badge})`,
    "",
    `- **Product with Digital Elements:** \`${escMd(productName)}\``,
    `- **Scanned Manifest(s):** ${manifestList}`,
    `- **Components Analyzed:** ${scannedComponents} / ${totalComponents}${isPro ? " (Pro)" : " (Free tier — up to 25 packages/manifest)"}`,
    `- **OpenVEX v0.2.0 Technical File Artifact:** \`${escMd(openvexOutput)}\` (${findings.length} VEX statement${findings.length === 1 ? "" : "s"})`,
    ...(csafOutput ? [`- **OASIS CSAF 2.0 \`csaf_vex\` Artifact:** \`${escMd(csafOutput)}\` (BSI TR-03183-2 aligned)`] : []),
    `- **Risk Signals:** **${gate.kevCount} CISA KEV** | **${gate.highEpssCount}** above \`max-epss=${maxEpss.toFixed(2)}\` | **${findings.length}** total CVE(s)`,
    "",
  ];

  if (gate.shouldFail) {
    lines.push("> [!CAUTION]");
    lines.push(`> **EU CRA CI Gate Blocked Merge:** ${gate.reasons.join("; ")}.`);
    lines.push("");
  }

  lines.push("### Regulation (EU) 2024/2847 (Cyber Resilience Act) Compliance Summary");
  lines.push("");
  lines.push("| EU CRA Statutory Obligation | Status | Evidence / Required Engineering Action |");
  lines.push("| :--- | :--- | :--- |");
  lines.push(
    `| **Annex I Part II (1)** — Machine-Readable SBOM & VEX | Recorded | Generated spec-valid OpenVEX v0.2.0 (\`${escMd(openvexOutput)}\`)${csafOutput ? ` + OASIS CSAF 2.0 (\`${escMd(csafOutput)}\`)` : ""}. Edit or export CSAF 2.0 interactively in [CRAGate OpenVEX & CSAF Studio](${CRA_OPENVEX_URL}). |`
  );
  lines.push(
    gate.kevCount === 0
      ? "| **Annex I Part I (2)(a)** — Ship Without Known Exploitable Vulnerabilities | Passed | Zero active CISA Known Exploited Vulnerabilities (KEV) detected in scanned dependencies. |"
      : `| **Annex I Part I (2)(a)** — Ship Without Known Exploitable Vulnerabilities | **Action Required** | **${gate.kevCount} CISA KEV** vulnerabilit${gate.kevCount === 1 ? "y" : "ies"} detected. Patch or record a \`not_affected\` OpenVEX justification before placing on the EU market. |`
  );
  lines.push(
    gate.article14Triggered
      ? `| **Article 14(1)–(4)** — ENISA / CSIRT Early Warning *(In force since Sept 11, 2026)* | **Triage Within 24h** | Active exploitation flagged! Submit **T+24h Early Warning**, **T+72h Notification**, and **Patch+14d Final Report** (or **1-month Final Report** under Art. 14(4)(c) for severe security incidents) via [ENISA 24h Builder](${CRA_ENISA_24H_URL}). |`
      : `| **Article 14(1)–(4)** — ENISA / CSIRT Early Warning *(In force since Sept 11, 2026)* | Clear | No actively exploited CISA KEV dependencies detected. Pre-configure 24h/72h/14d/1-month timelines at [CRAGate ENISA 24h Builder](${CRA_ENISA_24H_URL}). |`
  );
  lines.push("");

  if (findings.length === 0) {
    lines.push("No known vulnerabilities matched across the scanned dependency components.");
    lines.push("");
  } else {
    const displayLimit = 50;
    const shown = findings.slice(0, displayLimit);
    lines.push("### Dependency Vulnerability & OpenVEX Triage Table (Zero-PoC)");
    lines.push("");
    lines.push("| CVE | Component | CISA KEV | EPSS (30d) | CVSS v3 | OpenVEX Status | Fixed Version | Defensive Advisory |");
    lines.push("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
    for (const f of shown) {
      const advLink = buildAdvisoryUrl(f.cveId, true);
      const compLabel = f.installedVersion
        ? `${f.packageName}@${f.installedVersion}`
        : f.packageName;
      const kevCell = f.inCisaKev ? "**YES (KEV)**" : "No";
      const epssCell =
        f.epssScore !== null
          ? `${(f.epssScore * 100).toFixed(1)}%${f.epssScore > maxEpss ? " (!)" : ""}`
          : "—";
      const cvssCell = f.cvssV3Score !== null ? f.cvssV3Score.toFixed(1) : "—";
      const fixCell = f.fixedVersion ? `\`>= ${escMd(f.fixedVersion)}\`` : "See advisory";
      lines.push(
        `| [${escMd(f.cveId)}](${advLink}) | \`${escMd(compLabel)}\` | ${kevCell} | ${epssCell} | ${cvssCell} | \`affected\` | ${fixCell} | [Remediation](${advLink}) |`
      );
    }
    if (findings.length > displayLimit) {
      lines.push("");
      lines.push(`_Showing top ${displayLimit} of ${findings.length} findings sorted by CISA KEV and EPSS probability. Full list written to \`${escMd(openvexOutput)}\`._`);
    }
    lines.push("");
  }

  if (lockedPackages > 0) {
    lines.push(
      `> **Free Tier Package Cap Reached:** ${lockedPackages} additional package(s) were not scanned (free tier scans 25 packages per manifest). Unlock 10,000-package SBOM scans & real-time CISA KEV webhook alerts at [ExploitFirst Pro Alerts](${CVE_ALERTS_URL}) or manage EU CRA Annex VII Technical Files & ENISA 24h Dossiers at [CRAGate Studio](${CRA_STUDIO_URL}).`
    );
    lines.push("");
  }

  lines.push(
    `_Generated by **[EU CRA Gate](${CRA_STUDIO_URL})** (Zero-PoC regulatory compliance & OpenVEX v0.2.0 automation) · Continuous KEV & EPSS monitoring at **[ExploitFirst Alerts](${CVE_ALERTS_URL})**._`
  );
  lines.push("");

  return lines.join("\n");
}

function escapeAnnotation(val) {
  return String(val ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function appendOutput(outputPath, key, value) {
  if (!outputPath) return;
  const clean = String(value ?? "").replace(/\r?\n/g, " ");
  fs.appendFileSync(outputPath, `${key}=${clean}\n`, "utf8");
}

export async function runCraGate({
  env = process.env,
  cwd = process.cwd(),
  fetchFn = globalThis.fetch,
  log = (msg) => console.log(msg),
  logError = (msg) => console.error(msg),
} = {}) {
  const inputs = parseInputs(env);
  const resolved = resolveManifestPaths(inputs.manifestPath, cwd);

  if (resolved.manifests.length === 0) {
    const missingDesc =
      resolved.mode === "auto"
        ? `No supported manifest found in ${cwd} (checked: ${AUTO_MANIFEST_CANDIDATES.join(", ")})`
        : `Manifest file not found: ${resolved.missing.map((m) => m.inputPath).join(", ")}`;
    logError(`::error::${escapeAnnotation(missingDesc)}`);
    return { exitCode: 1, error: missingDesc };
  }

  const combinedComponentIndex = new Map();
  const rawFindingsAll = [];
  let totalComponents = 0;
  let scannedComponents = 0;
  let lockedPackages = 0;
  let isPro = false;

  for (const manifestInfo of resolved.manifests) {
    const rawContent = fs.readFileSync(manifestInfo.resolvedPath, "utf8");
    let prepared;
    try {
      prepared = prepareManifestForScan(rawContent, manifestInfo.displayPath);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logError(`::error file=${manifestInfo.displayPath}::${escapeAnnotation(msg)}`);
      return { exitCode: 1, error: msg };
    }

    for (const [k, v] of prepared.componentIndex.entries()) {
      if (!combinedComponentIndex.has(k)) {
        combinedComponentIndex.set(k, v);
      }
    }

    let apiResp;
    try {
      apiResp = await callSbomScanApi({
        manifestPayload: prepared.apiManifestPayload,
        apiKey: inputs.apiKey,
        apiEndpoint: inputs.apiEndpoint,
        fetchFn,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logError(
        `::error file=${manifestInfo.displayPath}::${escapeAnnotation(`EU CRA SBOM scan failed: ${msg}`)}`
      );
      return { exitCode: 1, error: msg };
    }

    isPro = isPro || Boolean(apiResp?.isPro);
    totalComponents += Number(apiResp?.totalComponents ?? prepared.localComponentCount ?? 0);
    scannedComponents += Number(apiResp?.scannedComponents ?? 0);
    lockedPackages += Number(apiResp?.lockedPackages ?? 0);

    const normalizedForFile = normalizeAndDeduplicateFindings(
      apiResp?.findings ?? [],
      prepared.componentIndex,
      manifestInfo.displayPath,
      rawContent
    );
    rawFindingsAll.push(...normalizedForFile);
  }

  // Final deduplication across multiple manifests if comma-separated or auto
  const dedupMap = new Map();
  for (const f of rawFindingsAll) {
    const key = `${f.cveId}::${f.packageName.toLowerCase()}`;
    if (!dedupMap.has(key)) {
      dedupMap.set(key, f);
    }
  }
  const findings = Array.from(dedupMap.values()).sort((a, b) => {
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    return (b.epssScore ?? -1) - (a.epssScore ?? -1);
  });

  const authorActor = env.GITHUB_ACTOR
    ? `${env.GITHUB_ACTOR} (${inputs.productName})`
    : `CRAGate Automation (${inputs.productName})`;

  const openvexDoc = buildOpenVexDocument({
    productName: inputs.productName,
    findings,
    author: authorActor,
  });

  const openvexAbsPath = path.resolve(cwd, inputs.openvexOutput);
  fs.mkdirSync(path.dirname(openvexAbsPath), { recursive: true });
  fs.writeFileSync(openvexAbsPath, `${JSON.stringify(openvexDoc, null, 2)}\n`, "utf8");
  log(`Wrote OpenVEX v0.2.0 technical file (${openvexDoc.statements.length} statement(s)) to ${inputs.openvexOutput}`);

  let csafDoc = null;
  if (inputs.csafOutput) {
    csafDoc = buildCsafVexDocument({
      productName: inputs.productName,
      findings,
      publisherName: authorActor,
    });
    const csafAbsPath = path.resolve(cwd, inputs.csafOutput);
    fs.mkdirSync(path.dirname(csafAbsPath), { recursive: true });
    fs.writeFileSync(csafAbsPath, `${JSON.stringify(csafDoc, null, 2)}\n`, "utf8");
    log(`Wrote OASIS CSAF 2.0 csaf_vex artifact (${csafDoc.vulnerabilities.length} record(s)) to ${inputs.csafOutput}`);
  }

  const gate = evaluateCraGate({
    findings,
    failOnKev: inputs.failOnKev,
    maxEpss: inputs.maxEpss,
  });

  for (const f of findings.slice(0, 25)) {
    const isBlocking =
      (inputs.failOnKev && f.inCisaKev) ||
      (inputs.maxEpss < 1.0 && f.epssScore !== null && f.epssScore > inputs.maxEpss);
    const level = isBlocking ? "error" : "warning";
    const epssLabel = f.epssScore !== null ? `EPSS ${(f.epssScore * 100).toFixed(1)}%` : "EPSS n/a";
    const badge = f.inCisaKev ? "[CISA KEV / EU CRA Art.14]" : "[EU CRA SBOM]";
    const fixLabel = f.fixedVersion ? `Upgrade ${f.packageName} to >= ${f.fixedVersion}` : `Review ${f.packageName}`;
    log(
      `::${level} file=${f.manifestPath},line=${f.startLine},title=${escapeAnnotation(`${badge} ${f.cveId}`)}::${escapeAnnotation(`${badge} ${f.cveId} in ${f.packageName} (${epssLabel}) — ${fixLabel}. Advisory: ${f.advisoryUrl}`)}`
    );
  }

  const summaryMarkdown = buildCraSummaryMarkdown({
    productName: inputs.productName,
    manifestPaths: resolved.manifests.map((m) => m.displayPath),
    scannedComponents,
    totalComponents,
    lockedPackages,
    isPro,
    openvexOutput: inputs.openvexOutput,
    csafOutput: inputs.csafOutput,
    findings,
    gate,
    maxEpss: inputs.maxEpss,
  });

  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryMarkdown, "utf8");
  }

  appendOutput(env.GITHUB_OUTPUT, "openvex-path", inputs.openvexOutput);
  if (inputs.csafOutput) {
    appendOutput(env.GITHUB_OUTPUT, "csaf-path", inputs.csafOutput);
  }
  appendOutput(env.GITHUB_OUTPUT, "findings-count", findings.length);
  appendOutput(env.GITHUB_OUTPUT, "kev-count", gate.kevCount);
  appendOutput(env.GITHUB_OUTPUT, "high-epss-count", gate.highEpssCount);
  appendOutput(env.GITHUB_OUTPUT, "enisa-article14-triggered", gate.article14Triggered);

  if (gate.shouldFail) {
    logError(
      `::error::${escapeAnnotation(`EU CRA Gate failed for ${inputs.productName}: ${gate.reasons.join("; ")}`)}`
    );
    return {
      exitCode: 1,
      openvexDoc,
      findings,
      gate,
      summaryMarkdown,
    };
  }

  log(
    `EU CRA Gate passed for ${inputs.productName}: ${findings.length} finding(s), ${gate.kevCount} CISA KEV across ${scannedComponents}/${totalComponents} components.`
  );
  return {
    exitCode: 0,
    openvexDoc,
    findings,
    gate,
    summaryMarkdown,
  };
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const res = await runCraGate();
  process.exitCode = res.exitCode;
}
