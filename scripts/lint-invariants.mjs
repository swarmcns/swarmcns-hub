#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Static CI invariant ratchet for swarmcns-hub.
 *
 * Enforces:
 *   1. no-sql-interpolation: rejects template interpolation (${...}) and string
 *      concatenation (+) inside `.prepare(...)` calls.
 *   2. no-unallowlisted-fetch: rejects standalone/global `fetch(...)` calls
 *      outside `src/lib/hubFetch.ts` (allows method definitions like
 *      `async fetch(req, env) { ... }` and member calls like `env.ASSETS.fetch()`).
 *   3. no-dom-html-sink: rejects `innerHTML`, `outerHTML`, `dangerouslySetInnerHTML`,
 *      `document.write`, `document.writeln`, and `insertAdjacentHTML`.
 *   4. no-inline-script: rejects inline `<script>` blocks (missing `src=`) and
 *      inline `on*=` HTML event attributes in HTML files under `public/`.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const HTML_EXTENSIONS = new Set([".html", ".htm"]);
const HUB_FETCH_REL_PATH = "src/lib/hubFetch.ts";

/**
 * Strip JS/TS comments while preserving string/template literals and newlines
 * so line numbers stay accurate. Template expression bodies inside `${...}`
 * remain intact for SQL interpolation inspection.
 */
function stripCommentsPreservingLines(source) {
  let out = "";
  let i = 0;
  const len = source.length;
  let mode = "code"; // "code" | "single" | "double" | "template" | "line_comment" | "block_comment"
  const templateBraceDepth = [];

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";

    if (mode === "line_comment") {
      if (ch === "\n") {
        out += "\n";
        mode = "code";
      } else {
        out += " ";
      }
      i += 1;
      continue;
    }

    if (mode === "block_comment") {
      if (ch === "*" && next === "/") {
        out += "  ";
        i += 2;
        mode = "code";
      } else {
        out += ch === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    if (mode === "single") {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") {
        mode = "code";
      }
      i += 1;
      continue;
    }

    if (mode === "double") {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') {
        mode = "code";
      }
      i += 1;
      continue;
    }

    if (mode === "template") {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "`") {
        mode = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        out += next;
        templateBraceDepth.push(0);
        mode = "code";
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    // code mode
    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      mode = "line_comment";
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      mode = "block_comment";
      continue;
    }
    if (ch === "'") {
      out += ch;
      mode = "single";
      i += 1;
      continue;
    }
    if (ch === '"') {
      out += ch;
      mode = "double";
      i += 1;
      continue;
    }
    if (ch === "`") {
      out += ch;
      mode = "template";
      i += 1;
      continue;
    }
    if (ch === "{" && templateBraceDepth.length > 0) {
      templateBraceDepth[templateBraceDepth.length - 1] += 1;
    } else if (ch === "}" && templateBraceDepth.length > 0) {
      const top = templateBraceDepth[templateBraceDepth.length - 1];
      if (top === 0) {
        templateBraceDepth.pop();
        out += ch;
        mode = "template";
        i += 1;
        continue;
      }
      templateBraceDepth[templateBraceDepth.length - 1] -= 1;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Blank out contents of single/double/template strings (keeping quotes/backticks
 * and newlines) so sinks/calls mentioned inside plain strings are not falsely flagged.
 */
function maskStringLiterals(source) {
  let out = "";
  let i = 0;
  const len = source.length;
  let mode = "code";
  const templateBraceDepth = [];

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";

    if (mode === "single" || mode === "double") {
      const quote = mode === "single" ? "'" : '"';
      if (ch === "\\" && i + 1 < len) {
        out += next === "\n" ? " \n" : "  ";
        i += 2;
        continue;
      }
      if (ch === quote) {
        out += ch;
        mode = "code";
      } else {
        out += ch === "\n" ? "\n" : " ";
      }
      i += 1;
      continue;
    }

    if (mode === "template") {
      if (ch === "\\" && i + 1 < len) {
        out += next === "\n" ? " \n" : "  ";
        i += 2;
        continue;
      }
      if (ch === "`") {
        out += ch;
        mode = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        out += "${";
        templateBraceDepth.push(0);
        mode = "code";
        i += 2;
        continue;
      }
      out += ch === "\n" ? "\n" : " ";
      i += 1;
      continue;
    }

    if (ch === "'") {
      out += ch;
      mode = "single";
    } else if (ch === '"') {
      out += ch;
      mode = "double";
    } else if (ch === "`") {
      out += ch;
      mode = "template";
    } else if (ch === "{" && templateBraceDepth.length > 0) {
      templateBraceDepth[templateBraceDepth.length - 1] += 1;
      out += ch;
    } else if (ch === "}" && templateBraceDepth.length > 0) {
      const top = templateBraceDepth[templateBraceDepth.length - 1];
      if (top === 0) {
        templateBraceDepth.pop();
        out += ch;
        mode = "template";
      } else {
        templateBraceDepth[templateBraceDepth.length - 1] -= 1;
        out += ch;
      }
    } else {
      out += ch;
    }
    i += 1;
  }

  return out;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (text[i] === "\n") {
      line += 1;
    }
  }
  return line;
}

function extractBalancedCallArgs(text, openParenIndex) {
  let depth = 1;
  let i = openParenIndex + 1;
  const len = text.length;
  let mode = "code";
  const templateBraceDepth = [];

  while (i < len && depth > 0) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : "";

    if (mode === "single" || mode === "double") {
      const quote = mode === "single" ? "'" : '"';
      if (ch === "\\" && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === quote) {
        mode = "code";
      }
      i += 1;
      continue;
    }
    if (mode === "template") {
      if (ch === "\\" && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === "`") {
        mode = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        templateBraceDepth.push(0);
        mode = "code";
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    if (ch === "'") mode = "single";
    else if (ch === '"') mode = "double";
    else if (ch === "`") mode = "template";
    else if (ch === "{" && templateBraceDepth.length > 0) {
      templateBraceDepth[templateBraceDepth.length - 1] += 1;
    } else if (ch === "}" && templateBraceDepth.length > 0) {
      if (templateBraceDepth[templateBraceDepth.length - 1] === 0) {
        templateBraceDepth.pop();
        mode = "template";
      } else {
        templateBraceDepth[templateBraceDepth.length - 1] -= 1;
      }
    } else if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return { args: text.slice(openParenIndex + 1, i), endIndex: i };
      }
    }
    i += 1;
  }

  return null;
}

function argHasSqlInterpolation(rawArgs) {
  let i = 0;
  const len = rawArgs.length;
  let mode = "code";
  let parenDepth = 0;
  const templateBraceDepth = [];

  while (i < len) {
    const ch = rawArgs[i];
    const next = i + 1 < len ? rawArgs[i + 1] : "";

    if (mode === "single" || mode === "double") {
      const quote = mode === "single" ? "'" : '"';
      if (ch === "\\" && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === quote) {
        mode = "code";
      }
      i += 1;
      continue;
    }
    if (mode === "template") {
      if (ch === "\\" && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch === "`") {
        mode = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        return "template literal interpolation (${...}) inside .prepare()";
      }
      i += 1;
      continue;
    }

    if (ch === "'") {
      mode = "single";
    } else if (ch === '"') {
      mode = "double";
    } else if (ch === "`") {
      mode = "template";
    } else if (ch === "(") {
      parenDepth += 1;
    } else if (ch === ")") {
      if (parenDepth > 0) parenDepth -= 1;
    } else if (ch === "," && parenDepth === 0) {
      // Only inspect first argument to .prepare()
      return null;
    } else if (ch === "+" && parenDepth === 0) {
      return "string concatenation (+) inside .prepare()";
    } else if (ch === "{" && templateBraceDepth.length > 0) {
      templateBraceDepth[templateBraceDepth.length - 1] += 1;
    } else if (ch === "}" && templateBraceDepth.length > 0) {
      if (templateBraceDepth[templateBraceDepth.length - 1] === 0) {
        templateBraceDepth.pop();
        mode = "template";
      } else {
        templateBraceDepth[templateBraceDepth.length - 1] -= 1;
      }
    }
    i += 1;
  }

  return null;
}

function isMethodDefinition(maskedCode, callStart, endParenIndex) {
  const before = maskedCode.slice(Math.max(0, callStart - 24), callStart);
  if (/(?:^|[\s,{;])async\s+$/.test(before)) {
    return true;
  }
  const after = maskedCode.slice(endParenIndex + 1, Math.min(maskedCode.length, endParenIndex + 80));
  if (/^\s*(?::\s*[^{;=]+)?\{/.test(after)) {
    return true;
  }
  return false;
}

/**
 * Scan a single file's content and return an array of violations.
 * @param {string} relPath POSIX-normalized path relative to repo root.
 * @param {string} content UTF-8 source text.
 * @returns {Array<{ file: string, line: number, rule: string, message: string }>}
 */
export function scanSourceText(relPath, content) {
  const normalizedPath = relPath.split(path.sep).join("/");
  const ext = path.extname(normalizedPath).toLowerCase();
  const violations = [];

  if (HTML_EXTENSIONS.has(ext)) {
    const scriptTagRe = /<script\b([^>]*)>/gi;
    let m;
    while ((m = scriptTagRe.exec(content)) !== null) {
      const attrs = m[1] ?? "";
      if (!/\bsrc\s*=/i.test(attrs)) {
        violations.push({
          file: normalizedPath,
          line: lineNumberAt(content, m.index),
          rule: "no-inline-script",
          message: "Inline <script> without src= violates zero-inline-script CSP",
        });
      }
    }

    const openTagRe = /<[a-zA-Z][^>]*>/g;
    let tagMatch;
    while ((tagMatch = openTagRe.exec(content)) !== null) {
      const tag = tagMatch[0];
      const inlineHandlerRe = /\s(on[a-z]+)\s*=/gi;
      let attrMatch;
      while ((attrMatch = inlineHandlerRe.exec(tag)) !== null) {
        violations.push({
          file: normalizedPath,
          line: lineNumberAt(content, tagMatch.index + attrMatch.index),
          rule: "no-inline-script",
          message: `Inline HTML event handler attribute '${attrMatch[1]}=' violates zero-inline-script CSP`,
        });
      }
    }
    return violations;
  }

  if (!CODE_EXTENSIONS.has(ext)) {
    return violations;
  }

  const noComments = stripCommentsPreservingLines(content);
  const masked = maskStringLiterals(noComments);

  // 1. no-sql-interpolation: inspect every `.prepare(...)` call
  const prepareRe = /\.prepare\s*\(/g;
  let m;
  while ((m = prepareRe.exec(masked)) !== null) {
    const openParen = noComments.indexOf("(", m.index);
    if (openParen < 0) continue;
    const call = extractBalancedCallArgs(noComments, openParen);
    if (!call) continue;
    const reason = argHasSqlInterpolation(call.args);
    if (reason) {
      violations.push({
        file: normalizedPath,
        line: lineNumberAt(noComments, m.index),
        rule: "no-sql-interpolation",
        message: `Disallowed ${reason}; use parameterized .prepare("... ?").bind(...)`,
      });
    }
  }

  // 2. no-unallowlisted-fetch: block global/standalone fetch() outside src/lib/hubFetch.ts
  if (normalizedPath !== HUB_FETCH_REL_PATH) {
    const fetchRe = /\b(?:(globalThis|window|self)\s*\.\s*)?fetch\s*\(/g;
    while ((m = fetchRe.exec(masked)) !== null) {
      const hasGlobalPrefix = Boolean(m[1]);
      if (!hasGlobalPrefix && m.index > 0) {
        let prevIdx = m.index - 1;
        while (prevIdx >= 0 && /\s/.test(masked[prevIdx] ?? "")) {
          prevIdx -= 1;
        }
        const prevChar = prevIdx >= 0 ? masked[prevIdx] : "";
        // Allow member calls like env.ASSETS.fetch(...)
        if (prevChar === "." || prevChar === "?") {
          continue;
        }
      }
      const openParen = masked.indexOf("(", m.index);
      const call = openParen >= 0 ? extractBalancedCallArgs(masked, openParen) : null;
      if (call && !hasGlobalPrefix && isMethodDefinition(masked, m.index, call.endIndex)) {
        continue;
      }
      violations.push({
        file: normalizedPath,
        line: lineNumberAt(masked, m.index),
        rule: "no-unallowlisted-fetch",
        message: `Unallowlisted fetch() outside ${HUB_FETCH_REL_PATH}; route outbound calls through hubFetch()`,
      });
    }
  }

  // 3. no-dom-html-sink: block innerHTML, outerHTML, dangerouslySetInnerHTML, document.write(ln), insertAdjacentHTML
  const sinkRe = /\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|insertAdjacentHTML|document\s*\.\s*write(?:ln)?)\b/g;
  while ((m = sinkRe.exec(masked)) !== null) {
    violations.push({
      file: normalizedPath,
      line: lineNumberAt(masked, m.index),
      rule: "no-dom-html-sink",
      message: `Forbidden DOM HTML sink '${m[0].replace(/\s+/g, "")}'`,
    });
  }

  return violations;
}

function collectFiles(rootDir, targetRelDir) {
  const fullDir = path.join(rootDir, targetRelDir);
  if (!fs.existsSync(fullDir)) return [];
  const results = [];
  const stack = [fullDir];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "node_modules" || entry.name === ".wrangler" || entry.name === "dist") {
          continue;
        }
        stack.push(fullPath);
      } else if (entry.isFile()) {
        const rel = path.relative(rootDir, fullPath).split(path.sep).join("/");
        const ext = path.extname(rel).toLowerCase();
        if (CODE_EXTENSIONS.has(ext) || HTML_EXTENSIONS.has(ext)) {
          results.push(rel);
        }
      }
    }
  }
  return results.sort();
}

export function scanRepository(rootDir) {
  const files = [
    ...collectFiles(rootDir, "src"),
    ...collectFiles(rootDir, "public"),
  ];
  const violations = [];
  for (const rel of files) {
    const content = fs.readFileSync(path.join(rootDir, rel), "utf8");
    violations.push(...scanSourceText(rel, content));
  }
  return { filesScanned: files.length, violations };
}

function main() {
  const args = process.argv.slice(2);
  let rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const rootIdx = args.indexOf("--root");
  if (rootIdx >= 0 && args[rootIdx + 1]) {
    rootDir = path.resolve(args[rootIdx + 1]);
  }

  const { filesScanned, violations } = scanRepository(rootDir);
  if (violations.length > 0) {
    console.error(`lint-invariants: FAIL (${violations.length} violation(s) across ${filesScanned} file(s))`);
    for (const v of violations) {
      console.error(`  ${v.file}:${v.line}: [${v.rule}] ${v.message}`);
    }
    process.exit(1);
  }
  console.log(`lint-invariants: PASS (${filesScanned} file(s) scanned, 0 violations)`);
}

const isDirectRun =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  main();
}
