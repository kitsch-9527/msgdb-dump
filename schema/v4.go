package schema

// ProviderAliasesDDL defines the provider_aliases table.
// This table maps provider names (as seen in EVTX events) to dll_ids,
// enabling message resolution for providers whose messages are stored
// under a different provider name (typically derived from DLL filename).
const SchemaV4AliasesDDL = `
CREATE TABLE IF NOT EXISTS provider_aliases (
    provider_name TEXT NOT NULL,
    dll_id        INTEGER NOT NULL REFERENCES dll_entries(dll_id),
    PRIMARY KEY (provider_name, dll_id)
);
`

// SchemaV4DDL is the complete v4 schema DDL for the system messages database.
// Seven tables: dll_entries, providers, dll_messages, metadata, parameter_refs, value_maps, provider_aliases.
const SchemaV4DDL = `
CREATE TABLE IF NOT EXISTS dll_entries (
    dll_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    dll_name    TEXT NOT NULL,
    dll_path    TEXT NOT NULL UNIQUE,
    pe_version  TEXT NOT NULL DEFAULT '0.0.0.0'
);

CREATE TABLE IF NOT EXISTS providers (
    provider_name TEXT NOT NULL PRIMARY KEY,
    guid          TEXT,
    channel       TEXT,
    dll_id        INTEGER NOT NULL REFERENCES dll_entries(dll_id)
);

CREATE TABLE IF NOT EXISTS dll_messages (
    dll_id        INTEGER NOT NULL REFERENCES dll_entries(dll_id),
    lang          TEXT NOT NULL DEFAULT 'en-US',
    event_id      INTEGER NOT NULL,
    message       TEXT NOT NULL,
    level         INTEGER,
    task          TEXT,
    opcode        TEXT,
    keywords      TEXT,
    parameters    TEXT,
    level_name    TEXT,
    keywords_name TEXT,
    PRIMARY KEY (dll_id, lang, event_id)
);

CREATE TABLE IF NOT EXISTS provider_aliases (
    provider_name TEXT NOT NULL,
    dll_id        INTEGER NOT NULL REFERENCES dll_entries(dll_id),
    PRIMARY KEY (provider_name, dll_id)
);

CREATE TABLE IF NOT EXISTS metadata (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS parameter_refs (
    provider_name TEXT NOT NULL,
    param_id      INTEGER NOT NULL,
    message       TEXT NOT NULL,
    lang          TEXT NOT NULL DEFAULT 'en-US',
    PRIMARY KEY (provider_name, param_id, lang)
);

CREATE TABLE IF NOT EXISTS value_maps (
    provider_name TEXT NOT NULL,
    map_name      TEXT NOT NULL,
    entry_value   TEXT NOT NULL,
    display_name  TEXT NOT NULL,
    is_bitmap     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider_name, map_name, entry_value)
);
`

// SchemaV4Indexes returns CREATE INDEX statements for the v4 schema.
// These should be executed AFTER bulk insert for best performance.
const SchemaV4Indexes = `
CREATE INDEX IF NOT EXISTS idx_dll_messages_eid ON dll_messages(event_id);
CREATE INDEX IF NOT EXISTS idx_dll_messages_dll ON dll_messages(dll_id);
CREATE INDEX IF NOT EXISTS idx_providers_dll ON providers(dll_id);
`

// BulkInsertPragmas returns PRAGMA statements for fast bulk write.
// Call these before BEGIN when creating a new database.
const BulkInsertPragmas = `
PRAGMA synchronous=OFF;
PRAGMA journal_mode=MEMORY;
PRAGMA cache_size=-64000;
PRAGMA page_size=65536;
`
