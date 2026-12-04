// Copyright (c) Walmart Inc.
//
// This source code is licensed under the Apache 2.0 license found in the
// LICENSE file in the root directory of this source tree.

// Durable regression harness for the disconnected (Pyodide/WASM) wizard
// path added by the 2026-09-12 wizard-offline-artifact-and-label-export
// plan. This is the only tracked artifact that exercises the full
// disconnected-mode pipeline through a real Pyodide runtime end to end:
// real Python execution inside WebAssembly, with only the DOM and one
// loadPyodide wrapper stubbed. It replaces an earlier copy of this same
// technique that lived in the plan's own SDD workspace
// (.superpowers/, gitignored, deleted once that plan's workspace is
// cleaned up), so this regression coverage survives past the plan itself.
//
// What it proves, each time it is run:
//   1. handleGenerateLabelClick() dispatches to the right generator based
//      on window.TF_CONNECTED, without invoking Pyodide on the
//      connected-mode branch.
//   2. generateArtifactViaPyodide() runs the real
//      parse_markdown_template() -> generate_artifact() ->
//      generate_html_label() pipeline inside real Pyodide, against the
//      real committed docs/wizard/dist/*.whl wheel and
//      docs/wizard/pyodide/ runtime, for a complete, valid vendor
//      template.
//   3. A vendor template missing product_identity and/or
//      vendor_governance is rejected with a clear, purpose-written error
//      instead of a silent "Unknown Vendor" attestation or a raw
//      KeyError, whether the template fails to parse entirely or parses
//      but is still incomplete.
//
// How to run:
//   1. cd wizard && npm install
//      (installs the pinned "pyodide" package from package.json into
//      wizard/node_modules/, which is gitignored and never committed)
//   2. node verify_offline_generation.mjs
//      (or, from the repo root: node wizard/verify_offline_generation.mjs)
//
// Exits 0 and prints "ALL ASSERTIONS PASSED." on success. Exits 1 and
// prints one "FAIL:" line per failed assertion otherwise.
//
// Two things a bare Node vm cannot do that a real browser does, and how
// this harness works around them without touching the code under test:
//   1. Execute a <script src="..."> tag (loadScriptTag's DOM path).
//      Worked around by providing a real loadPyodide global up front, the
//      same function a CDN <script> tag would eventually define on
//      window. This makes loadPyodideFromSource()'s
//      `typeof loadPyodide === "undefined"` check false, so it skips
//      loadScriptTag() entirely and calls the real
//      loadPyodide({indexURL}) it would have called next regardless.
//   2. Prove the CDN fallback branch still works, now that
//      ensurePyodideLoaded() tries the same-origin copy first. The
//      provided loadPyodide wrapper makes the same-origin indexURL fail on
//      purpose (simulating a broken/partial static-site mirror) so the
//      real fallback-to-CDN code path actually runs, then resolves
//      whichever indexURL is asked for next to the real vendored runtime
//      at docs/wizard/pyodide/, since no sandboxed test run should depend
//      on genuinely reaching the public jsdelivr CDN. Everything else
//      inside ensurePyodideLoaded() (the same-origin/CDN try/catch,
//      pyodide.loadPackage(...), micropip.install.callKwargs(...)) runs
//      completely untouched and unmocked. This also means every run of
//      this harness exercises the fallback branch for real, not just the
//      same-origin happy path.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { loadPyodide as realLoadPyodide } from "pyodide";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");
const HTML_PATH = path.join(REPO_ROOT, "docs", "wizard", "index.html");
const VENDORED_PYODIDE_DIR = path.join(REPO_ROOT, "docs", "wizard", "pyodide");
const SBOM_PATH = path.join(REPO_ROOT, "examples", "bom", "moxa-thingspro-gateway-sbom.json");

const html = fs.readFileSync(HTML_PATH, "utf8");
const scriptSrc = html.match(/<script>([\s\S]*?)<\/script>/)[1];

function makeSandbox() {
  const sandbox = {
    window: {
      TF_CONNECTED: false,
      location: { href: "file://" + HTML_PATH },
    },
    document: {
      getElementById() { return null; },
      createElement() { return { style: {}, setAttribute() {}, addEventListener() {} }; },
      addEventListener() {},
      body: { appendChild() {}, removeChild() {} },
    },
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    console,
    alert(msg) { console.log("ALERT:", msg); },
    fetch: (...args) => globalThis.fetch(...args),
    URL,
    Blob: class { constructor(parts) { this._parts = parts; } },
    setTimeout,
    clearTimeout,
    loadPyodide: async function (opts) {
      const indexURL = opts && opts.indexURL;
      if (typeof indexURL === "string" && indexURL.indexOf("cdn.jsdelivr.net") === -1) {
        // This is the same-origin attempt, tried first. Force it to fail so
        // the harness proves ensurePyodideLoaded() genuinely falls back to
        // the CDN path, not just that the common same-origin-succeeds case
        // works.
        throw new Error("verify-harness: simulated same-origin load failure (forces CDN fallback)");
      }
      return realLoadPyodide({ indexURL: VENDORED_PYODIDE_DIR + "/" });
    },
  };
  sandbox.globalThis = sandbox;
  return sandbox;
}

function loadScript() {
  const context = vm.createContext(makeSandbox());
  vm.runInContext(scriptSrc, context, { filename: "wizard-inline-script.js" });
  return context;
}

let failures = 0;
function assertEqual(actual, expected, label) {
  if (actual !== expected) {
    console.error("FAIL:", label, "- expected", JSON.stringify(expected), "got", JSON.stringify(actual));
    failures++;
  } else {
    console.log("PASS:", label, "->", JSON.stringify(actual));
  }
}
function assertTrue(cond, label) {
  if (!cond) {
    console.error("FAIL:", label);
    failures++;
  } else {
    console.log("PASS:", label);
  }
}

const sbomContent = fs.readFileSync(SBOM_PATH, "utf8");

async function main() {
  // --- Dispatcher branch: connected mode must stay untouched. ---
  {
    const ctx = loadScript();
    vm.runInContext(
      `globalThis.__dispatch = { handleGenerateLabelClick: handleGenerateLabelClick };`,
      ctx
    );
    const calls = [];
    ctx.generateArtifactViaServer = function () { calls.push("server"); };
    ctx.generateArtifactViaPyodideAndShow = function () { calls.push("pyodide"); };

    ctx.window.TF_CONNECTED = true;
    ctx.__dispatch.handleGenerateLabelClick();
    assertEqual(JSON.stringify(calls), JSON.stringify(["server"]),
      "connected mode (TF_CONNECTED=true) calls generateArtifactViaServer only");

    calls.length = 0;
    ctx.window.TF_CONNECTED = false;
    ctx.__dispatch.handleGenerateLabelClick();
    assertEqual(JSON.stringify(calls), JSON.stringify(["pyodide"]),
      "disconnected mode (TF_CONNECTED=false) calls generateArtifactViaPyodideAndShow only");
  }

  // --- Real end-to-end generation via real Pyodide, complete template:
  // must succeed and produce a real artifact and label. ---
  {
    const ctx = loadScript();
    vm.runInContext(
      `globalThis.__api = { state: state, generateArtifactViaPyodide: generateArtifactViaPyodide };`,
      ctx
    );
    const api = ctx.__api;

    api.state.sections = [
      { heading: "Product Identity", json_path: "product_identity", fields: [
        { label: "Vendor", is_bool: false },
        { label: "Product Name", is_bool: false },
        { label: "Version", is_bool: false },
      ]},
      { heading: "Vendor Governance", json_path: "vendor_governance", fields: [
        { label: "SDLC Attestation", is_bool: true },
      ]},
      // Empty fields array (not omitted): generateMarkdown() only emits
      // the auto-generated BOM-reference lines inside `if (section.fields)`.
      { heading: "Lifecycle", json_path: "security_profiles.lifecycle", fields: [] },
    ];
    api.state.tableData = {};
    // Real shape confirmed by reading getFieldValueByIdx():
    // state.values[sectionIdx][fieldLabel] -> value.
    api.state.values = {
      0: { "Vendor": "TestCo", "Product Name": "Widget", "Version": "1.0" },
      1: { "SDLC Attestation": "No" },
    };
    // Real shape confirmed by reading detectBomType(): keyed by uppercase
    // BOM type, matching _BOM_TYPE_ORDER.
    api.state.bomFiles = { SBOM: { name: "sbom.json", content: sbomContent } };

    const result = await api.generateArtifactViaPyodide();

    assertEqual(result.artifact_json.product_identity.vendor, "TestCo",
      "complete template: artifact_json.product_identity.vendor");
    assertTrue(result.label_html.toLowerCase().includes("<html"),
      "complete template: label_html contains <html");
    assertTrue(result.label_html.length > 1000,
      "complete template: label_html is a real, non-trivial document (length " +
        result.label_html.length + ")");
  }

  // --- Pre-flight guard, case: template parses but is missing
  // product_identity. Product Identity section is omitted entirely;
  // Vendor Governance is present with a real value, so
  // parse_markdown_template() succeeds and returns a non-empty dict that
  // still lacks product_identity. A guard placed only inside an
  // `except ValueError` block could never see this case, only a guard
  // placed after the try/except can. ---
  {
    const ctx = loadScript();
    vm.runInContext(
      `globalThis.__api = { state: state, generateArtifactViaPyodide: generateArtifactViaPyodide };`,
      ctx
    );
    const api = ctx.__api;

    api.state.sections = [
      { heading: "Vendor Governance", json_path: "vendor_governance", fields: [
        { label: "SDLC Attestation", is_bool: true },
      ]},
      { heading: "Lifecycle", json_path: "security_profiles.lifecycle", fields: [] },
    ];
    api.state.tableData = {};
    api.state.values = { 0: { "SDLC Attestation": "No" } };
    api.state.bomFiles = { SBOM: { name: "sbom.json", content: sbomContent } };

    try {
      const result = await api.generateArtifactViaPyodide();
      assertTrue(false, "missing product_identity should have thrown, instead " +
        "resolved with vendor=" + JSON.stringify(result.artifact_json.product_identity));
    } catch (err) {
      const msg = err.message || "";
      assertTrue(msg.includes("Vendor template missing required fields") && msg.includes("product_identity"),
        "missing product_identity: error names the missing field");
      assertTrue(!msg.includes("Unknown Vendor"),
        "missing product_identity: no silent fake attestation reaches the caller");
      assertTrue(!msg.includes("KeyError") && !msg.includes("ValidationError"),
        "missing product_identity: not a raw KeyError or pydantic ValidationError");
    }
  }

  // --- Pre-flight guard, case: template fails to parse entirely. No
  // sections at all, so parse_markdown_template() raises ValueError, the
  // except branch sets vendor_template = {}, and the guard must still
  // catch this (both required keys reported missing). ---
  {
    const ctx = loadScript();
    vm.runInContext(
      `globalThis.__api = { state: state, generateArtifactViaPyodide: generateArtifactViaPyodide };`,
      ctx
    );
    const api = ctx.__api;

    api.state.sections = [];
    api.state.tableData = {};
    api.state.values = {};
    api.state.bomFiles = { SBOM: { name: "sbom.json", content: sbomContent } };

    try {
      const result = await api.generateArtifactViaPyodide();
      assertTrue(false, "unparseable template should have thrown, instead " +
        "resolved with vendor=" + JSON.stringify(result.artifact_json.product_identity));
    } catch (err) {
      const msg = err.message || "";
      assertTrue(
        msg.includes("Vendor template missing required fields") &&
          msg.includes("product_identity") && msg.includes("vendor_governance"),
        "unparseable template: error names both missing fields"
      );
      assertTrue(!msg.includes("Unknown Vendor"),
        "unparseable template: no silent fake attestation reaches the caller");
    }
  }

  if (failures > 0) {
    console.error(failures + " assertion(s) failed.");
    process.exitCode = 1;
  } else {
    console.log("ALL ASSERTIONS PASSED.");
  }
}

main().catch((err) => {
  console.error("HARNESS FAILED:", err);
  process.exitCode = 1;
});
