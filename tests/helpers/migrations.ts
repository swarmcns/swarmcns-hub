// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";

/**
 * Strip single-quoted string literals and trailing `--` comments so trigger
 * keyword detection ignores text inside string literals or inline comments.
 */
function stripQuotesAndTrailingComment(line: string): string {
  return line.replace(/'(?:''|[^'])*'/g, "''").replace(/--.*$/, "").trim();
}

/**
 * Split SQL migration text into top-level executable statements while keeping
 * `CREATE TRIGGER ... BEGIN ... END;` blocks intact.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inTriggerBody = false;

  for (const rawLine of sql.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("--")) {
      continue;
    }
    current += rawLine + "\n";
    const scan = stripQuotesAndTrailingComment(trimmed);

    if (!inTriggerBody && (/\bBEGIN$/i.test(scan) || /^BEGIN\b/i.test(scan))) {
      inTriggerBody = true;
      continue;
    }
    if (inTriggerBody) {
      if (/\bEND\s*;$/i.test(scan)) {
        inTriggerBody = false;
        statements.push(current.trim());
        current = "";
      }
      continue;
    }
    if (scan.endsWith(";")) {
      statements.push(current.trim());
      current = "";
    }
  }
  if (current.trim().length > 0) {
    statements.push(current.trim());
  }
  return statements;
}

/**
 * Return sorted `*.sql` migration filenames inside `<repoRoot>/migrations`.
 */
export function listMigrationFiles(repoRoot: string): string[] {
  const migrationsDir = path.join(repoRoot, "migrations");
  return fs
    .readdirSync(migrationsDir)
    .filter((name) => name.endsWith(".sql"))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Concatenate all sorted `migrations/*.sql` files into a single SQL string.
 */
export function loadAllMigrationSql(repoRoot: string): string {
  const migrationsDir = path.join(repoRoot, "migrations");
  return listMigrationFiles(repoRoot)
    .map((name) => fs.readFileSync(path.join(migrationsDir, name), "utf8"))
    .join("\n\n");
}

/**
 * Apply all sorted `migrations/*.sql` files to a D1 database and enable
 * `PRAGMA foreign_keys = ON`. Returns the applied migration filenames in order.
 */
export async function applyAllMigrations(db: D1Database, repoRoot: string): Promise<string[]> {
  const migrationsDir = path.join(repoRoot, "migrations");
  const files = listMigrationFiles(repoRoot);
  for (const name of files) {
    const sql = fs.readFileSync(path.join(migrationsDir, name), "utf8");
    const stmts = splitSqlStatements(sql).map((stmt) => db.prepare(stmt));
    if (stmts.length > 0) {
      await db.batch(stmts);
    }
  }
  await db.prepare("PRAGMA foreign_keys = ON").run();
  return files;
}
