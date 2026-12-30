// Finds destructive statements in SQL text, ignoring comments and strings.
export function sqlRisk(text) {
  const clean = String(text)
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?(\*\/|$)/g, ' ')
    .replace(/'(?:[^'\\]|''|\\.)*'/g, "''");
  for (const part of clean.split(';')) {
    const s = part.replace(/\s+/g, ' ').trim();
    let m = /^(?:\\?\w+\s+)?(DROP (?:TEMPORARY )?(TABLE|DATABASE|SCHEMA|COLLECTION|KEYSPACE|USER|ROLE|MATERIALIZED VIEW|VIEW|INDEX)\b.*)/i.exec(s);
    if (m && !/^DROP TEMPORARY/i.test(m[1])) return { id: 'sql-drop', what: `DROP ${m[2].toUpperCase()}` };
    if (/^TRUNCATE\b/i.test(s)) return { id: 'sql-drop', what: 'TRUNCATE' };
    m = /^ALTER TABLE .*\bDROP (?:COLUMN|PARTITION|CONSTRAINT)?/i.exec(s);
    if (m) return { id: 'sql-drop', what: 'ALTER TABLE … DROP' };
    if (/^DELETE FROM\b/i.test(s) && !/\bWHERE\b/i.test(s)) return { id: 'sql-delete-all', what: 'DELETE' };
    if (/^UPDATE\b.*\bSET\b/i.test(s) && !/\bWHERE\b/i.test(s)) return { id: 'sql-delete-all', what: 'UPDATE' };
  }
  return null;
}
