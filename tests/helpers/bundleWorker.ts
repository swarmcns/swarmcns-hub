// SPDX-License-Identifier: Apache-2.0
/**
 * Bundle `src/index.ts` for Miniflare with `@cf-wasm/resvg`'s compiled WASM
 * module externalized cleanly as a sibling `CompiledWasm` module.
 */

import fs from "node:fs";
import path from "node:path";
import { build } from "esbuild";

export interface BundledWorkerWithWasm {
  script: string;
  modulesRoot: string;
  modules: Array<{
    type: "ESModule" | "CompiledWasm";
    path: string;
    contents: string | Uint8Array<ArrayBuffer>;
  }>;
}

export async function bundleWorkerWithWasm(repoRoot: string): Promise<BundledWorkerWithWasm> {
  const wasmPath = path.join(
    repoRoot,
    "node_modules",
    "@cf-wasm",
    "resvg",
    "dist",
    "lib",
    "resvg.wasm",
  );
  const rawWasm = fs.readFileSync(wasmPath);
  const wasmBytes = new Uint8Array(new ArrayBuffer(rawWasm.byteLength));
  wasmBytes.set(rawWasm);

  const wasmExternalPlugin = {
    name: "cf-wasm-external",
    setup(b: import("esbuild").PluginBuild) {
      b.onResolve({ filter: /\.wasm$/ }, () => ({
        path: "./resvg.wasm",
        external: true,
      }));
    },
  };

  const bundled = await build({
    entryPoints: [path.join(repoRoot, "src", "index.ts")],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    write: false,
    plugins: [wasmExternalPlugin],
  });

  const script = bundled.outputFiles[0]?.text;
  if (!script) {
    throw new Error("esbuild produced empty Worker bundle");
  }

  const modulesRoot = path.join(repoRoot, ".miniflare-bundle");
  return {
    script,
    modulesRoot,
    modules: [
      {
        type: "ESModule",
        path: path.join(modulesRoot, "index.mjs"),
        contents: script,
      },
      {
        type: "CompiledWasm",
        path: path.join(modulesRoot, "resvg.wasm"),
        contents: wasmBytes,
      },
    ],
  };
}
