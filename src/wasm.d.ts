// SPDX-License-Identifier: Apache-2.0

declare module "*.wasm" {
  const wasmModule: WebAssembly.Module;
  export default wasmModule;
}
