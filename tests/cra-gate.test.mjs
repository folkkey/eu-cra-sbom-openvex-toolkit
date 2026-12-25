import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  OPENVEX_CONTEXT,
  prepareManifestForScan,
  runCraGate,
} from "../scripts/cra-gate.mjs";

test("converts package-lock.json v3 into CycloneDX 1.5 payload with scoped & nested packages", () => {
  const lockJson = JSON.stringify({
    name: "acme-iot-gateway",
    version: "2.1.0",
    lockfileVersion: 3,
    packages: {
      "": { name: "acme-iot-gateway", version: "2.1.0" },
      "node_modules/lodash": { version: "4.17.15" },
      "node_modules/@babel/traverse": { version: "7.23.0" },
      "node_modules/foo/node_modules/minimist": { version: "1.2.5" },
    },
  });

  const prepared = prepareManifestForScan(lockJson, "package-lock.json");
  assert.equal(prepared.detectedFormat, "package_lock_json");
  assert.equal(prepared.localComponentCount, 3);

  const cdx = JSON.parse(prepared.apiManifestPayload);
  assert.equal(cdx.bomFormat, "CycloneDX");
  assert.equal(cdx.specVersion, "1.5");
  assert.equal(cdx.components.length, 3);
  assert.ok(
    cdx.components.some(
      (c) => c.name === "@babel/traverse" && c.version === "7.23.0"
    )
  );
});

test("writes valid OpenVEX v0.2.0, Article 14 summary, and exits 1 when fail-on-kev=true on CISA KEV", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cra-gate-kev-"));
  const summaryFile = path.join(tmpDir, "summary.md");
  const outputFile = path.join(tmpDir, "github-output.txt");
  fs.writeFileSync(
    path.join(tmpDir, "requirements.txt"),
    "urllib3==1.26.4\nrequests==2.25.0\n",
    "utf8"
  );
  fs.writeFileSync(summaryFile, "", "utf8");
  fs.writeFileSync(outputFile, "", "utf8");

  const mockFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      isPro: false,
      format: "requirements_txt",
      totalComponents: 2,
      scannedComponents: 2,
      lockedPackages: 0,
      findingsCount: 1,
      findings: [
        {
          cveId: "CVE-2024-99999",
          affectedEcosystem: "PyPI",
          affectedPackage: "urllib3",
          installedVersion: "1.26.4",
          fixedVersion: "1.26.19",
          inCisaKev: true,
          epssScore: 0.892,
          cvssV3Score: 9.8,
          recommendedSlaDays: 14,
          defensiveSummary:
            "Apply official vendor or package updates for urllib3 within 14 days.",
        },
      ],
    }),
  });

  const res = await runCraGate({
    cwd: tmpDir,
    env: {
      INPUT_MANIFEST_PATH: "requirements.txt",
      INPUT_PRODUCT_NAME: "folkkey/eu-gateway",
      INPUT_FAIL_ON_KEV: "true",
      INPUT_MAX_EPSS: "0.50",
      INPUT_OPENVEX_OUTPUT: "cra-openvex.json",
      INPUT_CSAF_OUTPUT: "cra-csaf-vex.json",
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_OUTPUT: outputFile,
    },
    fetchFn: mockFetch,
    log: () => {},
    logError: () => {},
  });

  assert.equal(res.exitCode, 1);
  assert.equal(res.gate.kevCount, 1);
  assert.equal(res.gate.article14Triggered, true);

  const openvex = JSON.parse(
    fs.readFileSync(path.join(tmpDir, "cra-openvex.json"), "utf8")
  );
  assert.equal(openvex["@context"], OPENVEX_CONTEXT);
  assert.equal(openvex.version, 1);
  assert.equal(openvex.statements.length, 1);
  assert.equal(openvex.statements[0].vulnerability.name, "CVE-2024-99999");
  assert.equal(openvex.statements[0].status, "affected");
  assert.match(openvex.statements[0].action_statement, /Upgrade urllib3 to >= 1\.26\.19/);
  assert.equal(
    openvex.statements[0].products[0]["@id"],
    "pkg:generic/folkkey/eu-gateway"
  );
  assert.equal(
    openvex.statements[0].products[0].subcomponents[0]["@id"],
    "pkg:pypi/urllib3@1.26.4"
  );

  const csaf = JSON.parse(
    fs.readFileSync(path.join(tmpDir, "cra-csaf-vex.json"), "utf8")
  );
  assert.equal(csaf.document.category, "csaf_vex");
  assert.equal(csaf.document.csaf_version, "2.0");
  assert.equal(csaf.vulnerabilities.length, 1);
  assert.equal(csaf.vulnerabilities[0].cve, "CVE-2024-99999");

  const summary = fs.readFileSync(summaryFile, "utf8");
  assert.match(summary, /Regulation \(EU\) 2024\/2847/);
  assert.match(summary, /Article 14/);
  assert.match(summary, /1-month Final Report/);
  assert.match(summary, /https:\/\/cra\.novaerp\.vn\/\?utm_source=github_action/);
  assert.match(summary, /https:\/\/cve\.novaerp\.vn\/alerts\/\?utm_source=github_action/);

  const ghOutputs = fs.readFileSync(outputFile, "utf8");
  assert.match(ghOutputs, /kev-count=1/);
  assert.match(ghOutputs, /csaf-path=cra-csaf-vex\.json/);
  assert.match(ghOutputs, /enisa-article14-triggered=true/);
});

test("live API integration: scans package-lock.json against https://api.novaerp.vn/cve/pro/sbom/scan", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cra-gate-live-"));
  const summaryFile = path.join(tmpDir, "summary.md");
  fs.writeFileSync(summaryFile, "", "utf8");
  fs.writeFileSync(
    path.join(tmpDir, "package-lock.json"),
    JSON.stringify({
      name: "live-cra-check",
      lockfileVersion: 3,
      packages: {
        "": { name: "live-cra-check", version: "1.0.0" },
        "node_modules/lodash": { version: "4.17.15" },
      },
    }),
    "utf8"
  );

  const res = await runCraGate({
    cwd: tmpDir,
    env: {
      INPUT_MANIFEST_PATH: "package-lock.json",
      INPUT_PRODUCT_NAME: "folkkey/live-cra-check",
      INPUT_FAIL_ON_KEV: "true",
      INPUT_MAX_EPSS: "0.99",
      INPUT_OPENVEX_OUTPUT: "cra-openvex.json",
      GITHUB_STEP_SUMMARY: summaryFile,
    },
    log: () => {},
    logError: () => {},
  });

  assert.equal(res.exitCode, 0);
  assert.ok(res.findings.length >= 1, "Expected live CVE findings for lodash@4.17.15");
  const vex = JSON.parse(
    fs.readFileSync(path.join(tmpDir, "cra-openvex.json"), "utf8")
  );
  assert.equal(vex["@context"], "https://openvex.dev/ns/v0.2.0");
  assert.ok(vex.statements.length >= 1);
});
