# `sqlite-schema-bridge` Tool Mod (`category = "database"`)

Compresses noisy `sqlite3 .dump` / `.schema` outputs so coding agents see clean `CREATE TABLE` DDL, foreign-key invariants, unique indexes, and constraint errors instead of FTS5 shadow tables and thousands of seed `INSERT` rows.

## Verify

```bash
ap mod verify mods/tools/sqlite-schema-bridge --json
```
