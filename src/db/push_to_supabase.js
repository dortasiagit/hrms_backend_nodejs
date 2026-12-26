import 'dotenv/config';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';

const { Pool } = pg;

const shouldReset = process.argv.includes('--reset');

function fail(msg) {
  console.error(`\n[ERROR] ${msg}`);
  process.exit(1);
}

const targetPassword = process.env.DB_PASSWORD || '';
if (!targetPassword || targetPassword.includes('PASTE_YOUR_SUPABASE')) {
  fail(
    'Please set your real Supabase database password in hrms_backend_node/.env (DB_PASSWORD=...) first, then re-run this script.'
  );
}

const localPool = new Pool({
  host: process.env.LOCAL_DB_HOST || 'localhost',
  port: Number(process.env.LOCAL_DB_PORT || 5432),
  database: process.env.LOCAL_DB_NAME || 'hrms_22_11_2026',
  user: process.env.LOCAL_DB_USER || process.env.USER || 'saran',
  password: process.env.LOCAL_DB_PASSWORD || undefined,
});

const targetPool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME || 'postgres',
  user: process.env.DB_USER,
  password: targetPassword,
  ssl: String(process.env.DB_SSL || 'true').toLowerCase() === 'true' ? { rejectUnauthorized: false } : false,
  connectionTimeoutMillis: 15000,
});

async function main() {
  console.log('1) Testing local and Supabase connections...');
  const localVer = await localPool.query('SELECT current_database() AS db, version()');
  console.log(`   Local DB OK: ${localVer.rows[0].db}`);

  const remoteVer = await targetPool.query('SELECT current_database() AS db, version()');
  console.log(`   Supabase DB OK: ${remoteVer.rows[0].db} (${process.env.DB_HOST})`);

  // Ensure Supabase public schema is empty unless --reset is passed
  const remotePub = await targetPool.query(
    "SELECT count(*)::int AS cnt FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
  );
  if (remotePub.rows[0].cnt > 0 && !shouldReset) {
    fail(
      `Supabase public schema already has ${remotePub.rows[0].cnt} table(s). Pass --reset if you want to drop & re-upload public tables cleanly.`
    );
  }

  // 2) Copy auth.users rows safely (matching common non-generated columns only)
  console.log('\n2) Copying auth.users rows (exact UUIDs & password hashes)...');
  const [localColsRes, remoteColsRes] = await Promise.all([
    localPool.query(
      `SELECT column_name FROM information_schema.columns
        WHERE table_schema = 'auth' AND table_name = 'users' AND is_generated = 'NEVER'
        ORDER BY ordinal_position`
    ),
    targetPool.query(
      `SELECT column_name FROM information_schema.columns
        WHERE table_schema = 'auth' AND table_name = 'users' AND is_generated = 'NEVER'
        ORDER BY ordinal_position`
    ),
  ]);
  const remoteColSet = new Set(remoteColsRes.rows.map((r) => r.column_name));
  const commonCols = localColsRes.rows
    .map((r) => r.column_name)
    .filter((c) => remoteColSet.has(c));

  const localUsers = await localPool.query(
    `SELECT ${commonCols.map((c) => `"${c}"`).join(', ')} FROM auth.users ORDER BY created_at ASC`
  );
  let usersInserted = 0;
  for (const row of localUsers.rows) {
    const vals = commonCols.map((c) => row[c]);
    const placeholders = vals.map((_, i) => `$${i + 1}`).join(', ');
    const r = await targetPool.query(
      `INSERT INTO auth.users (${commonCols.map((c) => `"${c}"`).join(', ')})
       VALUES (${placeholders})
       ON CONFLICT (id) DO NOTHING`,
      vals
    );
    usersInserted += r.rowCount || 0;
  }
  console.log(`   Local users: ${localUsers.rows.length}, Inserted into Supabase: ${usersInserted}`);

  // 3) Dump local public schema + data (no owner / no privileges so Supabase roles work cleanly)
  console.log('\n3) Dumping local public schema & data...');
  const dumpFile = path.join(os.tmpdir(), `xentra_public_dump_${Date.now()}.sql`);
  const dumpArgs = [
    '-h', process.env.LOCAL_DB_HOST || 'localhost',
    '-p', String(process.env.LOCAL_DB_PORT || 5432),
    '-U', process.env.LOCAL_DB_USER || process.env.USER || 'saran',
    '-d', process.env.LOCAL_DB_NAME || 'hrms_22_11_2026',
    '-n', 'public',
    '--no-owner',
    '--no-privileges',
    ...(shouldReset ? ['--clean', '--if-exists'] : []),
    '-f', dumpFile,
  ];
  const localEnv = { ...process.env };
  if (process.env.LOCAL_DB_PASSWORD) localEnv.PGPASSWORD = process.env.LOCAL_DB_PASSWORD;

  execFileSync('pg_dump', dumpArgs, { env: localEnv, stdio: 'inherit' });
  const dumpSizeKb = Math.round(fs.statSync(dumpFile).size / 1024);
  console.log(`   Dump created (${dumpSizeKb} KB)`);

  // Strip Supabase-incompatible schema recreation if present (`CREATE SCHEMA public;`, `ALTER SCHEMA public ...`, `DROP SCHEMA public;`)
  let sql = fs.readFileSync(dumpFile, 'utf8');
  sql = sql
    .replace(/^DROP SCHEMA IF EXISTS public;$/gm, '-- skipped DROP SCHEMA public')
    .replace(/^CREATE SCHEMA public;$/gm, '-- skipped CREATE SCHEMA public')
    .replace(/^ALTER SCHEMA public .*$/gm, '-- skipped ALTER SCHEMA public')
    .replace(/^COMMENT ON SCHEMA public .*$/gm, '-- skipped COMMENT ON SCHEMA public');
  fs.writeFileSync(dumpFile, sql, 'utf8');

  // 4) Restore dump into Supabase public schema
  console.log('\n4) Restoring public schema & data into Supabase...');
  const remoteEnv = {
    ...process.env,
    PGPASSWORD: targetPassword,
    PGSSLMODE: 'require',
  };
  const psqlArgs = [
    '-h', process.env.DB_HOST,
    '-p', String(process.env.DB_PORT || 5432),
    '-U', process.env.DB_USER,
    '-d', process.env.DB_NAME || 'postgres',
    '-v', 'ON_ERROR_STOP=1',
    '-f', dumpFile,
  ];
  try {
    execFileSync('psql', psqlArgs, { env: remoteEnv, stdio: 'inherit' });
  } finally {
    try { fs.unlinkSync(dumpFile); } catch {}
  }

  // 5) Verify counts match
  console.log('\n5) Verifying table counts on Supabase...');
  const [localTables, remoteTables] = await Promise.all([
    localPool.query(
      "SELECT count(*)::int AS cnt FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'"
    ),
    targetPool.query(
      "SELECT count(*)::int AS cnt FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'"
    ),
  ]);
  const [locEmp, remEmp, locLoc, remLoc, locUsers, remUsers] = await Promise.all([
    localPool.query('SELECT count(*)::int AS cnt FROM public.employee_roster'),
    targetPool.query('SELECT count(*)::int AS cnt FROM public.employee_roster'),
    localPool.query('SELECT count(*)::int AS cnt FROM public.company_locations'),
    targetPool.query('SELECT count(*)::int AS cnt FROM public.company_locations'),
    localPool.query('SELECT count(*)::int AS cnt FROM auth.users'),
    targetPool.query('SELECT count(*)::int AS cnt FROM auth.users'),
  ]);

  console.log(`   public tables:      local=${localTables.rows[0].cnt}  supabase=${remoteTables.rows[0].cnt}`);
  console.log(`   auth.users:         local=${locUsers.rows[0].cnt}  supabase=${remUsers.rows[0].cnt}`);
  console.log(`   employee_roster:    local=${locEmp.rows[0].cnt}  supabase=${remEmp.rows[0].cnt}`);
  console.log(`   company_locations:  local=${locLoc.rows[0].cnt}  supabase=${remLoc.rows[0].cnt}`);
  console.log('\n[SUCCESS] Supabase database upload complete! Restart your backend (npm run dev) to test.');
}

main()
  .catch((err) => {
    console.error('\n[FAILED]', err.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    await localPool.end().catch(() => {});
    await targetPool.end().catch(() => {});
  });
