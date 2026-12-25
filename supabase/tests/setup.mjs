// Builds the schema the way the live project has it, with stand-ins for what Supabase provides.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const migrations = path.join(here, "..", "migrations");
const read = (file) => fs.readFileSync(file, "utf8");

async function load(id, file) {
  const dir = process.env.PGLITE_DIR;
  return dir ? import(pathToFileURL(path.join(dir, "node_modules/@electric-sql/pglite/dist", file)).href) : import(id);
}

const SUPABASE = `
  create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;
  grant usage on schema public to anon, authenticated, service_role;
  alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
  alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
  alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
  create schema auth;
  grant usage on schema auth to anon, authenticated, service_role;
  create table auth.users (id uuid primary key, email text, last_sign_in_at timestamptz);
  create function auth.jwt() returns jsonb language sql stable as $$ select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb $$;
  create function auth.uid() returns uuid language sql stable as $$ select (auth.jwt() ->> 'sub')::uuid $$;
  create function auth.role() returns text language sql stable as $$ select auth.jwt() ->> 'role' $$;
  create publication supabase_realtime;
`;

export const NEW_FILES = fs.readdirSync(migrations).filter((f) => f >= "20261225000600" && f.endsWith(".sql")).sort();
export const OLD_FILES = fs.readdirSync(migrations).filter((f) => f < "20261225000600" && f.endsWith(".sql")).sort();

export async function open() {
  const [{ PGlite }, { pg_trgm }, { pgcrypto }] = await Promise.all([
    load("@electric-sql/pglite", "index.js"),
    load("@electric-sql/pglite/contrib/pg_trgm", "contrib/pg_trgm.js"),
    load("@electric-sql/pglite/contrib/pgcrypto", "contrib/pgcrypto.js"),
  ]);
  const db = await PGlite.create({ extensions: { pg_trgm, pgcrypto } });
  await db.exec(SUPABASE);
  await db.exec(read(path.join(here, "..", "base_schema.sql")));
  // PGlite builds of Postgres 17 fail on every concurrent index, even on a new table. The rest is tested as written.
  db.plainIndexes = (await db.query("select current_setting('server_version_num')::int < 180000 as old")).rows[0].old;
  const { version } = (await db.query("select split_part(version(), ' on ', 1) as version")).rows[0];
  console.log(`${version}${db.plainIndexes ? " (indexes are built without CONCURRENTLY here)" : ""}`);
  return db;
}

export async function apply(db, file) {
  const sql = read(path.join(migrations, file));
  // These files hold one statement per line and must not share a transaction.
  const parts = file.includes("no_transaction") ? (db.plainIndexes ? sql.replace(/ concurrently/gi, "") : sql).split(/\r?\n/).filter((line) => line.trim() && !line.startsWith("--")) : [sql];
  for (const part of parts) {
    try {
      await db.exec(part);
    } catch (error) {
      throw new Error(`${file}: ${error.message}${error.where ? `\n${error.where}` : ""}`, { cause: error });
    }
  }
}
