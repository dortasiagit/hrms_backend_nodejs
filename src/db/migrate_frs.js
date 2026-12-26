import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './pool.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function runFrsMigration() {
  const sql = await fs.readFile(path.join(__dirname, 'frs_schema.sql'), 'utf8');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(sql);
    await client.query(`
      CREATE TABLE IF NOT EXISTS public._node_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await client.query(
      "INSERT INTO public._node_migrations (filename) VALUES ('frs_schema.sql') ON CONFLICT (filename) DO UPDATE SET applied_at = NOW()"
    );
    await client.query('COMMIT');
    console.log('[OK] frs_schema.sql applied successfully.');
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[FAIL] frs_schema.sql:', err.message);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

runFrsMigration();
