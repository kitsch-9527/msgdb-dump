# msgdb-dump Implementation Plan (Corrected)

**Rust reference:** `crates/hotech-evtx/hotech-evtx-dumper/src/` + `hotech-evtx/src/cmd_dump.rs`
**Go target:** `E:/Code/go/msgdb-dump/`
**wcorefx dependency:** `E:/Code/go/wcorefx/` (go.mod replace to `../wcorefx`)
**Schema:** SQLite v4, compatible with Rust dumper output
**Target:** Windows XP 32-bit, single exe, `modernc.org/sqlite` embedded (no CGo)

---

## Phase 0: CRIM Completion

**Status:** Package exists at `crim/` with header, EVNT, TASK, OPCO, LEVL, KEYW, VMAP, BMAP parsers + guid helpers. Tests pass.

**Missing:** `ParseTTBLBlock`, `ParseCRIMUnfilteredEVNT`, `ParseCRIMEventBlocksByGUID`, `ProviderData` struct, `ParseProviderData` (WEVT dispatch)

### 0.1: `ParseTTBLBlock`

**File:** `crim/crim.go`

**Signature:**
```go
// TTBLParam is one parameter from a TEMP descriptor.
type TTBLParam struct {
    Index int    // 1-based parameter index (corresponds to %1, %2, ...)
    Name  string // parameter name from CRIM string table
}

// ParseTTBLBlock parses a TTBL (template table) block from CRIM data.
// Returns map of TEMP-entry-offset → list of parameters.
func ParseTTBLBlock(data []byte, pos int) map[uint32][]TTBLParam
```

**Rust reference:** `extractor.rs` lines 932-1025, function `parse_template_table`.
- Returns `HashMap<u32, Vec<(usize, String)>>` keyed by TEMP entry offset.
- TTBL header (12 bytes): sig "TTBL"(4) + size(4) + temp_count(4).
- Each TEMP entry (minimum 40 bytes): sig "TEMP"(4) + size(4) + item_desc_count(4) + item_name_count(4) + items_offset(4) + padding.
- Item descriptors at `items_offset`: 20 bytes each. Parameter name offset at bytes 16-19.
- Parameter index = descriptor index + 1 (1-based).
- Filter: skip names that are empty or contain chars other than alphanumeric, `_`, `-`, space.

**Edge cases:**
- TEMP with `item_desc_count == 0` → skip, advance to next.
- TEMP truncated → stop iteration (return what was parsed).
- `temp_count > 4096` → return nil (safety bound).
- `item_desc_count > 256` → skip the TEMP entry.
- `name_offset == 0` → skip that parameter but continue.

**Test cases:**
1. Synthetic TTBL with 1 TEMP, 2 item descriptors ("SubjectUserSid", "SubjectUserName") → verify map.
2. Empty TTBL (count=0) → returns nil.
3. Corrupted TTBL (bad signature, short data) → returns nil.
4. Multiple TEMP entries with different offsets → verify each maps correctly.
5. Name filter: non-alphanumeric name (e.g., containing invalid chars) → skipped.

---

### 0.2: `ParseCRIMUnfilteredEVNT`

**File:** `crim/crim.go`

**Signature:**
```go
// ParseCRIMUnfilteredEVNT scans an entire CRIM blob for all EVNT blocks
// (unfiltered by provider) and returns all event entries.
// Used by CRIM+MUI fallback when no GUID is available.
func ParseCRIMUnfilteredEVNT(data []byte) []EventEntry
```

**Rust reference:** `extractor.rs` lines 471-484, `parse_crim_evnt_blocks`.

**Logic:** Scan `data` for all 4-byte sequences equal to `b"EVNT"`, then call `ParseEVNTBlock` at each position. Return concatenated results.

**Test cases:**
1. Synthetic CRIM blob with EVNT block → returns events.
2. No EVNT sig found → returns nil.
3. Invalid CRIM header → returns nil.
4. Real CRIM blob from system-events.dll (Windows-gated) → returns non-empty.

---

### 0.3: `ParseCRIMEventBlocksByGUID`

**File:** `crim/crim.go`

**Signature:**
```go
// ParseCRIMEventBlocksByGUID scans the CRIM provider table for a matching GUID,
// then returns only that provider's EVNT block events.
func ParseCRIMEventBlocksByGUID(data []byte, guid string) []EventEntry
```

**Rust reference:** `extractor.rs` lines 494-554, `parse_crim_evnt_blocks_by_guid`.

**Logic:**
1. Validate CRIM header.
2. Normalize GUID (strip `{}`, uppercase via `NormalizeGUID`).
3. Scan provider descriptor table (starts at offset 16, 20 bytes each: 16-byte GUID + 4-byte WEVT offset).
4. For each descriptor, compare binary GUID via `GUIDBytesToString(descriptor[:16])`.
5. On match, read WEVT block at the given offset.
6. Iterate element descriptors at WEVT + 20 (8 bytes each: 4 offset + 4 size).
7. Find element with sig `b"EVNT"`, call `ParseEVNTBlock(data, elemOff)`.
8. Return events or nil.

**Test cases:**
1. Synthetic CRIM with matching GUID → returns events.
2. Non-matching GUID → returns nil.
3. Invalid data → returns nil.
4. Real CRIM blobs + known GUID from system-events.dll (Windows-gated).

---

### 0.4: `ProviderData` struct

**File:** `crim/crim.go`

```go
type ProviderData struct {
    Events           []EventEntry
    Tasks            map[uint32]string
    TasksByOffset    map[uint32]string
    Opcodes          map[uint32]string
    OpcodesByOffset  map[uint32]string
    Levels           map[uint32]string
    LevelsByOffset   map[uint32]string
    KeywordsMap      map[uint64]string
    KeywordsByOffset map[uint32]string
    TemplateParams   map[uint32][]TTBLParam       // TEMP offset → params
    ValueMaps        map[string]map[uint32]string  // map_name → value → display_name
    BitMaps          map[string]map[uint64]string  // map_name → bit_pos → display_name
}
```

**Rust reference:** `extractor.rs` lines 329-358, `CrimProviderData`. Mirrors all fields exactly, including value_maps and bit_maps.

---

### 0.5: `ParseProviderData`

**File:** `crim/crim.go`

**Signature:**
```go
// ParseProviderData parses all provider data from a CRIM blob for a specific GUID.
// Returns nil if the GUID is not found or data is invalid.
func ParseProviderData(data []byte, guid string) *ProviderData
```

**Rust reference:** `extractor.rs` lines 362-457, `parse_crim_provider_data`.

**Full logic (matching Rust):**
1. Validate CRIM header: `data[0:4] == "CRIM"`, `len(data) >= 16`.
2. Normalize GUID: `NormalizeGUID(guid)` (strip `{}`, uppercase).
3. Read `provider_count` from `data[12:16]`.
4. `max_providers = (len(data) - 16) / 20`.
5. For each provider descriptor at `16 + i*20`:
   a. Format binary GUID via `GUIDBytesToString`.
   b. If GUID matches, read WEVT block offset from `descriptor[16:20]`.
   c. Validate WEVT sig at that offset (`b"WEVT"`).
   d. Read `desc_count` from WEVT header at `offset+12`.
   e. Initialize empty `ProviderData`.
   f. For each element descriptor at `wevtOff + 20 + j*8`:
      - Read `elem_off` (first 4 bytes), `elem_size` (next 4 bytes — unused).
      - Check 4-byte sig at `elem_off` and dispatch:
        - `b"EVNT"` → `ParseEVNTBlock(data, elemOff)` → `.Events`
        - `b"TASK"` → `ParseTASKBlock(data, elemOff)` → `.Tasks` + `.TasksByOffset`
        - `b"OPCO"` → `ParseOPCOBlock(data, elemOff)` → `.Opcodes` + `.OpcodesByOffset`
        - `b"LEVL"` → `ParseLEVLBlock(data, elemOff)` → `.Levels` + `.LevelsByOffset`
        - `b"KEYW"` → `ParseKEYWBlock(data, elemOff)` → `.KeywordsMap` + `.KeywordsByOffset`
        - `b"TTBL"` → `ParseTTBLBlock(data, elemOff)` → `.TemplateParams`
        - `b"VMAP"` → `ParseVMAPBlock(data, elemOff)` → `.ValueMaps`
        - `b"BMAP"` → `ParseBMAPBlock(data, elemOff)` → `.BitMaps`
   g. Return `&ProviderData`.
6. Return nil (no matching provider found).

**Edge cases:**
- `provider_count` may exceed actual data → clamp to `max_providers`.
- `desc_count` element descriptors may point beyond data → bounds-check each.
- Unknown block sigs are silently skipped (not an error).
- Multiple providers may have the same GUID in different CRIM blobs → first match wins.

**Test cases:**
1. Synthetic CRIM blob with all block types → verify all fields populated.
2. Real CRIM from `C:\Windows\System32\Microsoft-Windows-System-Events.dll` + `{f1ef270a-0d32-4352-ba52-dbab41e1d859}` (Windows-gated) → verify events, tasks, opcodes, levels, keywords populated.
3. Invalid GUID → returns nil.
4. Short data → returns nil.
5. Wrong signature (`b"XGIM"`) → returns nil.
6. Provider with no EVNT block → returns `ProviderData{Events: nil}`.

**Dependencies:** All existing `crim/` parsers + `TTBLParam`, `ParseTTBLBlock`, `ParseCRIMUnfilteredEVNT`, `ParseCRIMEventBlocksByGUID`.

---

## Phase 1: PE Resource Directory + Message Table Extraction

**Status:** Empty directory `pe/` inside msgdb-dump. `wcorefx/pe` has basic PE header parsing (section iteration, RVA-to-offset) but NO resource directory traversal. The `pe/` package here will be standalone, implementing its own PE resource tree navigation.

### 1.1: `pe/pe.go` — PE file open + section location

**Function: `OpenPE`**

```go
// OpenPE reads a PE file and returns raw bytes and section info for the .rsrc section.
// Returns: peData (full file bytes), rsrcSection (.rsrc raw offset + size), error.
func OpenPE(path string) (peData []byte, rsrcOffset uint32, rsrcSize uint32, err error)
```

**Rust reference:** `extractor.rs` lines 76-80 (`pelite::FileMap::open` + `PeFile::from_bytes`).

**Go implementation:**
1. `os.ReadFile(path)` to get raw bytes.
2. Parse DOS header manually (offset 0, `e_magic` at 0, `e_lfanew` at 0x3C as `uint32` LE).
3. At `e_lfanew`, read PE signature (4 bytes, should be `"PE\0\0"`).
4. Read `IMAGE_FILE_HEADER` (20 bytes) at `e_lfanew + 4`.
5. Read optional header magic to determine PE32 (`0x10B`) vs PE32+ (`0x20B`).
6. Skip past optional header (size from `IMAGE_FILE_HEADER.SizeOfOptionalHeader`).
7. Section headers follow immediately. Iterate to find `.rsrc` section:
   - Compare section `Name` field (8-byte array) to `".rsrc\0\0\0"`.
   - Record `PointerToRawData` (file offset) and `SizeOfRawData`.
8. Return `(peData, rsrcOffset, rsrcSize, nil)`.

Alternatively, import `wcorefx/pe` for its `PEFile` struct and add the resource directory navigation to wcorefx. **Recommended: keep msgdb-dump `pe/` self-contained** to avoid modifying wcorefx.

**Helper structs (private):**
```go
type imageResourceDirectory struct {
    Characteristics uint32
    TimeDateStamp    uint32
    MajorVersion     uint16
    MinorVersion     uint16
    NumberOfNamedEntries  uint16
    NumberOfIdEntries     uint16
}

type imageResourceDirectoryEntry struct {
    NameID   uint32 // high bit = named entry, low 31 bits = ID or offset to name
    DataEntryOffset uint32 // high bit = subdirectory, low 31 bits = offset
}

type imageResourceDataEntry struct {
    DataRVA  uint32
    Size     uint32
    CodePage uint32
    Reserved uint32
}
```

**Test cases:**
1. Read `C:\Windows\System32\adtschema.dll` (Windows-gated) → returns data, finds `.rsrc` section.
2. Nonexistent path → error.
3. Invalid PE (not a PE file) → error.

---

### 1.2: `pe/resource.go` — Resource directory traversal

**Functions:**
```go
// ResourceDataEntry represents a leaf PE resource.
type ResourceDataEntry struct {
    Data []byte   // raw resource data bytes
    Lang uint16   // language ID
}

// GetResourceByTypeID enumerates all resources of a given type ID.
// typeID: e.g. 11 = RT_MESSAGETABLE, 16 = RT_VERSION.
func GetResourceByTypeID(peData []byte, rsrcOffset uint32, rsrcSize uint32, typeID uint32) (map[uint32][]ResourceDataEntry, error)

// GetResourceByTypeName enumerates all resources of a given named type.
// typeName: e.g. "WEVT_TEMPLATE".
func GetResourceByTypeName(peData []byte, rsrcOffset uint32, rsrcSize uint32, typeName string) (map[uint32][]ResourceDataEntry, error)
```

**Rust reference:** `extractor.rs` lines 110-175 (`extract_messages_from_res`) and 254-301 (`extract_crim_blobs_from_res`).

**PE resource tree structure (three levels):**
- Level 1 (Type): entry ID = resource type number (e.g. 11) or name string (e.g. "WEVT_TEMPLATE").
- Level 2 (Name): entry ID = resource name/number.
- Level 3 (Language): entry ID = language (e.g. 1033). Points to `IMAGE_RESOURCE_DATA_ENTRY`.

**Entry dispatch rules:**
- `NameID & 0x80000000 != 0` → named entry. Low 31 bits are an offset into the resource section data. At that offset: 2-byte length prefix + wide chars (UTF-16LE).
- `NameID & 0x80000000 == 0` → numeric ID entry. Low 31 bits are the ID value.
- `DataEntryOffset & 0x80000000 != 0` → subdirectory. Low 31 bits are offset to another `IMAGE_RESOURCE_DIRECTORY`.
- `DataEntryOffset & 0x80000000 == 0` → leaf. Low 31 bits are offset to `IMAGE_RESOURCE_DATA_ENTRY`.

**Implementation pattern for `GetResourceByTypeID`:**
1. Read `IMAGE_RESOURCE_DIRECTORY` at `rsrcOffset` (first level).
2. Find entry whose `NameID == typeID` (numeric). If entry is subdirectory → descend.
3. At level 2 (Name directory), iterate entries. For each:
   - Descend to Level 3 (Language directory).
   - For each leaf, read `IMAGE_RESOURCE_DATA_ENTRY` at `rsrcOffset + DataEntryOffset`.
   - Resolve `DataRVA` to file offset: `dataOffset = rsrcOffset + (DataRVA - rvaBase)`. Note: `DataRVA` is NOT relative to resource section — it is a true RVA. Convert via `RVAtoOffset` or check if the RVA falls within the `.rsrc` section span.

**CRITICAL: RVA resolution.** Unlike sections, `IMAGE_RESOURCE_DATA_ENTRY.DataRVA` is a full RVA, NOT relative to the resource section. You must convert it to a file offset. The simplest safe method: for each resource `DataRVA`, scan all sections to find the containing section (as `wcorefx/pe.PEFile.RVAtoOffset` does). OR use a simpler heuristic: if the data is entirely within `.rsrc`, compute `DataRVA - rsrcVirtualAddress` as the relative offset. Implement a helper:

```go
func resolveRVAtoFileOffset(peData []byte, rva uint32) (uint32, error)
```

This scans section headers to find the containing section (using the same section header array already parsed in `OpenPE`).

**Return value:**
- `map[uint32][]ResourceDataEntry` — keyed by resource name ID (the level-2 entry's numeric ID). For RT_MESSAGETABLE, the name ID is typically the event source or just 1. For the Lang level, the entry's Lang ID is stored in each `ResourceDataEntry.Lang`.

**Test cases:**
1. Enumerate RT_MESSAGETABLE from `adtschema.dll` → find at least 1 data entry, bytes are non-empty.
2. Enumerate "WEVT_TEMPLATE" from `Microsoft-Windows-System-Events.dll` → verify blob starts with `b"CRIM"`.
3. Invalid PE data → empty map / error.

---

### 1.3: `pe/msgtable.go` — MESSAGE_RESOURCE_DATA parser

**Function: `ParseMessageTable`**

```go
// ParseMessageTable parses MESSAGE_RESOURCE_DATA from raw resource bytes.
// Returns map of event_id → message template (still has %1, %2 placeholders).
func ParseMessageTable(data []byte) map[uint32]string
```

**Rust reference:** `extractor.rs` lines 1074-1186, `parse_message_resource_data`.

**Binary format:**
```
MESSAGE_RESOURCE_DATA:
+0:4  NumberOfBlocks (u32)

For each block:
+0:4  LowId (u32)
+4:4  HighId (u32)
+8:4  OffsetToEntries (u32) — relative to start of resource data

For each entry in a block:
+0:2  Length (u16) — total entry length including header
+2:2  Flags (u16) — bit 0 = MESSAGE_RESOURCE_UNICODE (0x0001)
+4:   Text data — UTF-16LE (if flags & 0x0001) or ANSI
```

Each entry is padded to DWORD boundary: `(Length + 3) & ~3`.
Text is null-terminated; trim at first null.

**Edge cases (match Rust exactly):**
- `NumberOfBlocks == 0` or > 1024 → return nil.
- `LowId > HighId` → skip block.
- `OffsetToEntries` out of bounds → skip block.
- Entry with `Length < 4` → break (malformed — propagate no further).
- Text decode: UTF-16LE via `unicode/utf16.Decode` (with lossy fallback for invalid surrogates). ANSI via `string(text)` assuming `windows-1252` but for safety just treat as `string(data)`.
- Empty message after trimming → skip entry (don't return it).

**Test cases:**
1. Synthetic: 1 block, 1 UTF-16LE entry, event ID 100 → `{100: "Hi"}`.
2. ANSI entry (flags=0) → decode as bytes/string.
3. Multiple blocks with multiple entries → verify all.
4. Empty data → nil.
5. `NumberOfBlocks=0` → nil.
6. Truncated entry → stops at valid entries.

---

### 1.4: `pe/version.go` — PE version info

**Function: `PEVersion`**

```go
// PEVersion extracts version string from PE version info resource.
// Returns formatted version (e.g. "10.0.22621.1") or "0.0.0.0".
func PEVersion(peData []byte, rsrcOffset uint32, rsrcSize uint32) string
```

**Rust reference:** `extractor.rs` lines 188-218, `extract_pe_version_from_res`.

**Logic:**
1. Find RT_VERSION (type ID = 16) resources via `GetResourceByTypeID`.
2. If found, parse the version resource data as `VS_VERSIONINFO`:
   - The version resource contains a `VS_FIXEDFILEINFO` structure with `dwSignature = 0xFEEF04BD`.
   - `dwFileVersionMS` → `major.minor`
   - `dwFileVersionLS` → `patch.build`
   - Format: `"major.minor.patch.build"`.
3. Also try to find `StringFileInfo` → read `FileVersion` string value (if present, prefer this).
4. If no version resource, return `"0.0.0.0"`.

**Simplified approach:** Skip `StringFileInfo` parsing. Use only `VS_FIXEDFILEINFO` from the version resource, as the Rust code does. The Rust code tries `FileVersion` string first (via `version_info.value(lang, "FileVersion")`) then falls back to `dwFileVersion`. In Go, implement the same two-pass approach but with binary parsing.

**Test cases:**
1. Read from `adtschema.dll` → returns non-empty, matches `"\d+\.\d+\.\d+\.\d+"` (Windows-gated).
2. Synthetic `VS_FIXEDFILEINFO` with known version → verify parsed correctly.
3. No version resource → returns `"0.0.0.0"`.
4. Empty/malformed PE → returns `"0.0.0.0"`.

---

### 1.5: `pe/wevt.go` — WEVT_TEMPLATE XML parser

**Function: `ParseWEVTTemplate`**

```go
// ParseWEVTTemplate parses WEVT_TEMPLATE XML from raw resource bytes.
// Returns map of event_id_string → {param_index → param_name}.
// e.g. "4624" → {"1": "SubjectUserSid", "2": "SubjectUserName"}
func ParseWEVTTemplate(data []byte) map[string]map[string]string
```

**Rust reference:** `extractor.rs` lines 1258-1346, `parse_wevt_template_xml` and `parse_wevt_xml_str`.

**Logic:**
1. Try UTF-8 decode first. If clean, treat as XML string.
2. If UTF-8 fails, check for UTF-16LE BOM (`0xFF, 0xFE`). If present or the data looks like UTF-16LE (even bytes are ASCII), decode via `unicode/utf16.Decode`.
3. Line-by-line scan (split on `\n` or `\r\n`):
   - Line containing `<event value="N"` or `<event value='N'` → extract N as current event ID, reset parameter counter.
   - Line containing `<data name="X"` or `<data name='X'` → record `param_index → X`, increment `param_index`.
   - Line containing `</event>` or `</template>` → clear current event ID.
4. Return accumulated map.

**Helper: `extractAttrValue(line, attrName, tagPrefix) string`** — find attr value with double or single quotes, same as Rust.

**Edge cases:**
- UTF-16LE without BOM: try decoding as UTF-16LE, check if result starts with `<`.
- Malformed XML (missing quotes, truncation) → best effort, return what was parsed.
- Self-closing `<data ... />` → still process the attributes.

**Test cases:**
1. Synthetic XML: `<event value="4624">` with 2 `<data>` elements → `{"4624": {"1": "SubjectUserSid", "2": "SubjectUserName"}}`.
2. UTF-16LE encoded XML → same result.
3. Empty/malformed → empty map.
4. Multiple events → both present.
5. Real WEVT_TEMPLATE from `adtschema.dll` (Windows-gated) → non-empty result.

---

### 1.6: `pe/pe.go` — `ExtractAllFromPE` (combined extraction)

**Struct: `CombinedPEData`**

```go
type CombinedPEData struct {
    Messages  map[uint32]string  // event_id → message template (with %N)
    Version   string             // PE version string like "10.0.22621.1"
    CrimBlobs [][]byte           // raw WEVT_TEMPLATE CRIM blob bytes
}
```

**Rust reference:** `extractor.rs` lines 59-70, `CombinedPeData`. Note: Rust version also has `version: String` and `crim_blobs: Vec<Vec<u8>>`. Missing from the Rust CombinedPeData: there is NO `ParamMsgs` field — parameter messages come from ParameterMessageFile, a separate DLL.

**Function: `ExtractAllFromPE`**

```go
// ExtractAllFromPE opens a PE file once and extracts messages, version, and CRIM blobs.
func ExtractAllFromPE(dllPath string) (*CombinedPEData, error)
```

**Rust reference:** `extractor.rs` lines 76-89, `extract_all_from_pe`.

**Flow:**
1. `OpenPE(dllPath)` → `(peData, rsrcOffset, rsrcSize, err)`.
2. Locate `.rsrc` section (already done in OpenPE).
3. `GetResourceByTypeID(peData, rsrcOffset, rsrcSize, RT_MESSAGETABLE=11)` → message resource entries.
   For each entry, call `ParseMessageTable(entry.Data)`.
   Merge all results into `map[uint32]string` (last write wins on duplicate event IDs).
4. `PEVersion(peData, rsrcOffset, rsrcSize)` → version string.
5. `GetResourceByTypeName(peData, rsrcOffset, rsrcSize, "WEVT_TEMPLATE")` → WEVT_TEMPLATE entries.
   Collect each entry's raw bytes into `[][]byte`.
6. **WEVT_TEMPLATE enrichment:** For each CRIM blob, `ParseWEVTTemplate(blob)` gives per-event parameter maps. Merge these into the `Messages` result via the `parameters` field. **However**, since `CombinedPEData.Messages` is `map[uint32]string`, the parameter data is NOT merged here. It is merged later at the `DLLResult` level where full `PeMessage` objects are built.
7. Return `CombinedPEData{Messages, Version, CrimBlobs}`.

**Test cases:**
1. Extract from `adtschema.dll` (Windows-gated) → messages non-empty, version non-empty.
2. Extract from nonexistent path → error.
3. Extract from a DLL with only CRIM blobs (e.g., `system-events.dll`) → Messages empty, CrimBlobs non-empty.

---

## Phase 2: SQLite Schema (System DB + DLL DB)

**Status:** Empty directory `schema/`, no files.

**Dependency:** `modernc.org/sqlite` (already in go.mod).

### 2.1: `schema/schema.go` — DDL constants and helpers

**Constants (exact match Rust v4 schema):**

```go
// SchemaV4DDL returns all CREATE TABLE statements.
func SchemaV4DDL() string

// SchemaV4Indexes returns CREATE INDEX statements (called after bulk insert).
func SchemaV4Indexes() string

// BulkInsertPragmas returns PRAGMA statements for fast bulk write.
func BulkInsertPragmas() string
```

**Rust reference:** `writer_sys.rs` lines 32-97, 226-235.

**Tables:**
```sql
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
```

**Indexes (deferred until after bulk insert):**
```sql
CREATE INDEX IF NOT EXISTS idx_dll_messages_eid ON dll_messages(event_id);
CREATE INDEX IF NOT EXISTS idx_dll_messages_dll ON dll_messages(dll_id);
CREATE INDEX IF NOT EXISTS idx_providers_dll ON providers(dll_id);
```

**Pragmas (before bulk insert):**
```sql
PRAGMA synchronous=OFF;
PRAGMA journal_mode=MEMORY;
PRAGMA cache_size=-64000;
PRAGMA page_size=65536;
```

**DLL DB schema:** (from `writer_dll.rs` lines 17-41)
```sql
CREATE TABLE IF NOT EXISTS messages (
    lang       TEXT NOT NULL DEFAULT 'en-US',
    event_id   INTEGER NOT NULL,
    message    TEXT NOT NULL,
    level      INTEGER,
    task       TEXT,
    opcode     TEXT,
    keywords   TEXT,
    parameters TEXT,
    PRIMARY KEY (lang, event_id)
);

CREATE TABLE IF NOT EXISTS metadata (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
);
```

DLL DB indexes:
```sql
CREATE INDEX IF NOT EXISTS idx_messages_event_id ON messages(event_id);
```

---

### 2.2: `schema/writer.go` — INSERT helpers

**Functions (all use `database/sql` with `"sqlite"` driver):**

```go
// InsertDLLEntry inserts or ignores a DLL entry, returns dll_id.
// Idempotent: same dll_path → same dll_id.
func InsertDLLEntry(db *sql.DB, dllName, dllPath, peVersion string) (int64, error)

// InsertProvidersBatch inserts providers for a DLL using multi-row VALUES syntax.
func InsertProvidersBatch(db *sql.DB, dllID int64, providers []ProviderInfo) error

// InsertDLLMessagesBatch inserts messages for a DLL+lang combination.
// Uses chunked INSERT with OR IGNORE (chunk size: 500).
func InsertDLLMessagesBatch(db *sql.DB, dllID int64, lang string, messages []PeMessage) error

// InsertParameterRef inserts a single %%N parameter reference.
func InsertParameterRef(db *sql.DB, providerName string, paramID int, message, lang string) error

// InsertValueMap inserts a single value map entry (is_bitmap=false).
func InsertValueMap(db *sql.DB, providerName, mapName, entryValue, displayName string, isBitmap bool) error
```

**SQL escaping (match Rust `writer_sys.rs` exactly):**
- Strings: single quotes `'` → `''` (double).
- `nil` Go values → SQL `NULL`.
- `PeMessage.Parameters` (`*map[string]string`) → JSON serialize via `encoding/json.Marshal`, store as TEXT. If nil, store NULL.

**Chunking for `InsertDLLMessagesBatch`:** Same as Rust `CHUNK_SIZE = 500`. Build `INSERT OR IGNORE INTO dll_messages (...) VALUES (...)` with multiple value tuples.

**Test cases (all in-memory SQLite):**
1. `SchemaV4DDL()` produces all 6 table names.
2. Insert DLL entry → idempotent (same path → same dll_id).
3. Insert 2 providers for same dll_id → verify both present.
4. Insert messages → no per-provider duplication.
5. Multi-language messages → verify both rows.
6. Insert with `PeMessage.Parameters` → verify JSON stored and retrievable.
7. Insert empty message list → no error.
8. Chunked insert of 501 messages → all present.

---

### 2.3: `schema/system_db.go` — System DB creation

**Function: `CreateSystemDB`**

```go
// CreateSystemDB creates the system-level messages database in a single transaction.
func CreateSystemDB(dbPath string, dllGroups []DllGroup, osInfo OsInfo, langCodes []string) error
```

**Rust reference:** `writer_sys.rs` lines 137-176, `create_system_db_v4`.

**Transaction flow (exact same order as Rust):**
```
1. Open/Create dbPath
2. Execute BulkInsertPragmas
3. BEGIN
4. Execute SchemaV4DDL
5. For each DllGroup:
   a. dllID = InsertDLLEntry(db, group.DLLName, group.DLLPath, group.PEVersion)
   b. InsertProvidersBatch(db, dllID, group.Providers)
   c. For each (lang, messages) in group.MessagesByLang:
      InsertDLLMessagesBatch(db, dllID, lang, messages)
6. Insert metadata:
   - "product_name" → osInfo.ProductName
   - "display_version" → osInfo.DisplayVersion
   - "build_number" → osInfo.BuildNumber
   - "architecture" → osInfo.Architecture (if non-nil)
   - "created_at" → time.Now().UTC().Format(time.RFC3339)
   - "schema_version" → "4"
   - "langs" → strings.Join(langCodes, ",")
7. COMMIT
8. Execute SchemaV4Indexes
9. ANALYZE
```

**Test cases:**
1. Full roundtrip: `CreateSystemDB` → verify all tables + expected rows.
2. Empty dll_groups → creates DB with metadata only.
3. Realistic data: 2 DLLs, 3 providers, 10 events, 2 languages → verify counts.

---

### 2.4: `schema/dll_db.go` — DLL-level DB

**Functions:**
```go
// CreateDLLDB creates a per-DLL messages database.
// Uses WAL journal mode (match Rust: PRAGMA journal_mode=WAL).
func CreateDLLDB(dbPath, dllName, lang, peVersion string, messages []PeMessage, msgLang string) error

// MergeDLLMessagesForLang merges messages for a different language into an existing DLL db.
func MergeDLLMessagesForLang(dbPath string, messages []PeMessage, msgLang string) error
```

**Rust reference:** `writer_dll.rs` lines 67-116.

**DLL DB metadata keys:** `dll_name`, `lang`, `pe_version`, `msg_lang`, `created_at`, `schema_version` (value `"2"`).

**Test cases:**
1. Create DLL DB with 2 messages → verify schema + data.
2. Create DLL DB with empty messages → verify metadata present.
3. Create + merge (en-US then zh-CN) → verify both languages present.
4. Idempotent: create twice → no error.
5. DB filename generation:
   - `DLLDBFilename("adtschema.dll", "1033", "10.0.22621.1")` → `"adtschema.1033.10.0.22621.1.db"`.
   - Lowercase, strips `.dll` extension.

---

## Phase 3: dump Package — Types, Registry Scanner, MUI, OS Info

**Status:** Empty directory `dump/`, no files.

### 3.1: `dump/types.go` — Shared types

**Rust references:** `extractor.rs` lines 12-39 (PeMessage), `scanner.rs` lines 12-21 (ProviderInfo), `writer_sys.rs` lines 179-187 (DllGroup), `writer_sys.rs` lines 15-25 (OsInfo).

```go
package dump

// PeMessage represents a single message extracted from a DLL's RT_MESSAGETABLE.
// All optional fields use *T to match Rust's Option<T>.
type PeMessage struct {
    EventID       uint32
    Message       string               // template with %1, %2 placeholders
    Level         *uint8               // event level (0=Info, 2=Error, etc.)
    Task          *string              // task name (from CRIM TASK block)
    Opcode        *string              // opcode name (from CRIM OPCO block)
    Keywords      *string              // hex keywords string (e.g. "0x8020000000000000")
    Parameters    *map[string]string   // parameter names indexed by %N
    ProviderName  *string              // filled by caller
    LevelName     *string              // human-readable level (from CRIM LEVL)
    KeywordsName  *string              // human-readable keyword(s) (from CRIM KEYW)
}

// ProviderInfo describes one event provider from registry scan.
type ProviderInfo struct {
    Name          string
    GUID          *string
    DLLPath       string
    Channel       *string
    ParameterFile *string
}

// DllGroup groups providers that share the same DLL, with messages per language.
type DllGroup struct {
    DLLName        string
    DLLPath        string
    PEVersion      string
    Providers      []ProviderInfo
    MessagesByLang map[string][]PeMessage  // lang code → messages (NO per-provider duplication)
}

// OsInfo identifies the operating system for DB metadata.
type OsInfo struct {
    ProductName    string
    DisplayVersion string
    BuildNumber    string
    Architecture   *string
}

// SystemDBFilename generates the system DB filename from OS info.
// "Windows 11 Pro" + "24H2" + "22631.1" → "hotech-msg-Windows_11_Pro-24H2-22631.1.db"
func SystemDBFilename(info *OsInfo) string

// DLLDBFilename generates the DLL DB filename.
// "adtschema.dll" + "1033" + "10.0.22621.1" → "adtschema.1033.10.0.22621.1.db"
func DLLDBFilename(dllName, lang, peVersion string) string
```

**Test cases:**
1. `SystemDBFilename`: spaces → underscores, non-alphanumeric → `"_"`.
2. `DLLDBFilename`: strips `.dll`, lowercases, joins with `.`.

---

### 3.2: `dump/scanner.go` — Registry ETW provider enumeration

**Build constraint:** `//go:build windows`

**Dependency:** `github.com/kitsch-9527/wcorefx/reg`.

**Function: `EnumETWProviders`**

```go
// EnumETWProviders enumerates all event providers from the Windows registry.
// Scans both HKLM\SYSTEM\...\EventLog and HKLM\SOFTWARE\...\WINEVT\Publishers.
// Deduplicates by (name, dll_path).
func EnumETWProviders() ([]ProviderInfo, error)
```

**Rust reference:** `scanner.rs` lines 33-56 (`enum_etw_providers`), lines 277-354 (`scan_eventlog`), lines 361-419 (`scan_winevt_publishers`).

**Implementation notes:**
- Use `reg.OpenKeyWithFlags(path, registry.QUERY_VALUE|reg.ENUMERATE_SUB_KEYS|reg.KEY_WOW64_64KEY)` for WoW64-safe access on 32-bit process.
- **EventLog scan (`scanEventLog`):**
  1. Open `HKLM\SYSTEM\CurrentControlSet\Services\EventLog`.
  2. Enumerate subkeys (channels: "Application", "Security", "System", etc.).
  3. For each channel key, read `EventMessageFile` (REG_SZ or REG_EXPAND_SZ, semicolon-separated).
  4. For each channel, enumerate subkeys (sources). For each source:
     - Read `EventMessageFile`, `ProviderGuid`, `ParameterMessageFile`.
     - Push a `ProviderInfo` per DLL path in `EventMessageFile`.
- **WINEVT Publishers scan (`scanWINEVTPublishers`):**
  1. Open `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers`.
  2. Enumerate subkeys (GUIDs).
  3. For each publisher key:
     - Read `FriendlyName` (or `ProviderName`, or fallback to GUID) → name.
     - Read `MessageFileName`, `ResourceFileName`, `ParameterFileName`.
     - Use `MessageFileName` as primary DLL, `ResourceFileName` as fallback.
     - Push `ProviderInfo` per DLL path.
- **Dedup:** Use `map[string]bool` keyed by `name + "|" + dllPath`.
- **Env var resolution:** For `REG_EXPAND_SZ` values:
  - Use `os.Expand(os.Getenv, s)` with a custom mapper that knows `%SystemRoot%`, `%windir%`, `%SystemDrive%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%CommonProgramFiles%`.
  - Or use the Windows API `ExpandEnvironmentStringsW` via `golang.org/x/sys/windows`.

**Test cases:**
1. `EnumETWProviders()` returns non-empty list on Windows.
2. No duplicate `(name, dll_path)` pairs.
3. Each provider has non-empty `Name` and `DLLPath`.
4. `hcmon` provider (if exists) has both `IoLogMsg.dll` and `.sys` paths.
5. Standard channels present (Application, Security, System).
6. Non-Windows: stub returns empty list (use build tag or runtime.GOOS check).

---

### 3.3: `dump/osinfo.go` — OS identification

**Function: `GetOSInfo`**

```go
// GetOSInfo reads OS identification from the registry.
func GetOSInfo() OsInfo
```

**Rust reference:** `writer_sys.rs` lines 498-605.

**Registry path:** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
- `ProductName` → `OsInfo.ProductName`
- `DisplayVersion` → `OsInfo.DisplayVersion`
- `CurrentBuild` → base build number
- `UBR` (DWORD) → append as `.UBR` suffix (if UBR > 0)
- `CurrentArchitecture` → `OsInfo.Architecture`

**Fallback (non-Windows or registry read failure):**
- `ProductName` from `os.Getenv("OS")` → `"Windows_NT"` typically.
- `DisplayVersion` → `"0.0"`.
- `BuildNumber` → `"0"`.
- `Architecture` → `runtime.GOARCH`.

---

### 3.4: `dump/mui.go` — MUI companion file resolution

**Functions:**
```go
// Known language codes and their LCIDs.
var LangMap = map[string]string{
    "en-US": "1033",
    "zh-CN": "2052",
    "zh-TW": "1028",
    "ja-JP": "1041",
    "ko-KR": "1042",
}

// FindMUICompanion finds the MUI companion file for a DLL + language code.
// Returns nil if no .mui file exists.
// DLL: C:\Windows\System32\foo.dll  Lang: en-US → C:\Windows\System32\en-US\foo.dll.mui
func FindMUICompanion(dllPath, langCode string) *string

// FindAllMUICompanions returns all available MUI companions for a DLL.
func FindAllMUICompanions(dllPath string) []struct{ Lang string; Path string }

// LCIDToLangCode maps LCID to language code ("1033" → "en-US"). Falls back to "en-US".
func LCIDToLangCode(lcid string) string

// LangCodeToLCID maps language code to LCID ("en-US" → "1033"). Falls back to "1033".
func LangCodeToLCID(langCode string) string
```

**Rust reference:** `mui_helper.rs` lines 11-71.

**Test cases:**
1. `FindMUICompanion(system-events.dll, "en-US")` → valid path ending in `.mui` (Windows-gated).
2. `FindMUICompanion(nonexistent.dll, "en-US")` → nil.
3. `LCIDToLangCode("1033")` → `"en-US"`.
4. `LangCodeToLCID("en-US")` → `"1033"`.
5. Unknown LCID `"0000"` → `"en-US"` (fallback).
6. `FindAllMUICompanions` on system DLL → at least en-US present.

---

## Phase 4: dump Package — Extractor + Orchestration

### 4.1: `dump/extractor.go` — Per-DLL extraction + CRIM+MUI fallback

**Struct: `DLLResult`**

```go
type DLLResult struct {
    DLLName        string
    DLLPath        string
    Version        string
    MessagesByLang map[string][]PeMessage     // lang → full PeMessage objects
    Providers      []ProviderInfo
    CrimBlobs      [][]byte
    ParamMessages  map[uint32]string          // from ParameterMessageFile (%%N expansion)
    ValueMaps      map[string]map[string]string // string→string for DB (converted from CRIM u32/u64)
}
```

**Rust reference:** `cmd_dump.rs` lines 31-51, `DllResult`. Note: `MessagesByLang` is `HashMap<String, Vec<PeMessage>>` in Rust (NOT just strings). The plan's earlier version was wrong.

---

**Function: `ExtractSingleDLL`**

```go
func ExtractSingleDLL(dllPath string, providers []ProviderInfo, langLCIDs, langCodes []string) *DLLResult
```

**Rust reference:** `cmd_dump.rs` lines 368-501, `extract_single_dll`.

**Full flow (matching Rust exactly):**

1. **Parameter messages:** For each provider, if `parameter_file` is set and file exists, `extractMessages(paramFilePath)` (a private helper that calls `OpenPE` + `ParseMessageTable`). Dedup by path via `map[string]bool`. Collect all into `paramMessages map[uint32]string`.

2. **Main PE extraction:** `ExtractAllFromPE(dllPath)` → `CombinedPEData`.
   - If PE fails to open: return `DLLResult{ParamMessages: paramMessages}` (carry parameter messages).
   - On success, populate all fields.

3. **RT_MESSAGETABLE branch (messages non-empty):**
   a. Convert `CombinedPEData.Messages` (flat `map[uint32]string`) to `[]PeMessage` with metadata from WEVT_TEMPLATE + CRIM enrichment.
   b. Insert as `"en-US"` → messages (DLL's default system language).
   c. For each non-English language in `langCodes`:
      - `FindMUICompanion(dllPath, code)` → if exists, `ExtractAllFromPE(muiPath)` → MUI messages.
      - Insert as code → MUI messages.
   d. **LEVL/KEYW enrichment** (critical step, matches Rust lines 441-488):
      - For each CRIM blob + provider GUID, call `crim.ParseProviderData(blob, guid)`.
      - For each event in `crim.Events`:
        - Look up `level` from `crim.Levels[event.Level]` or `crim.LevelsByOffset[event.LevelOffset]`.
        - Look up `keywords_name` by iterating `crim.KeywordsMap`, checking `event.Keywords & mask != 0`.
        - Apply `level_name` and `keywords_name` to matching PeMessage objects in ALL languages.
      - Extract `ValueMaps` via `crim.ValueMaps` and `crim.BitMaps`.
   e. If `crim_blobs` non-empty but messages empty → flag for CRIM+MUI fallback.

4. **CRIM+MUI fallback (messages empty, crim blobs non-empty):**
   - For each provider, call `extractMUICRIMFromBlobs`.

5. Return `DLLResult`.

---

**Function: `extractMUICRIMFromBlobs`**

```go
func extractMUICRIMFromBlobs(dllPath string, crimBlobs [][]byte, providerName string, providerGUID *string, langLCID string) ([]PeMessage, error)
```

**Rust reference:** `cmd_dump.rs` lines 511-624, `extract_mui_crim_from_blobs`.

**Flow:**
1. For each CRIM blob:
   - If `providerGUID` is non-nil: `ParseProviderData(blob, *providerGUID)` → get full ProviderData.
   - If `providerGUID` is nil: `ParseCRIMUnfilteredEVNT(blob)` → get events, construct ProviderData with only Events populated (tasks/opcodes empty).
2. If no events found → return error.
3. Find MUI companion: `FindMUICompanion(dllPath, LCIDToLangCode(langLCID))`.
4. Extract MUI messages: `ExtractAllFromPE(muiPath)` → MUI messages.
5. Build inverted lookup: `message_identifier → []EventEntry`.
6. For each MUI message, match by `message_identifier`:
   - Resolve task name, opcode name, level name, keywords name from ProviderData.
   - Build `PeMessage` with full metadata.
7. Return `[]PeMessage` (deduped by event_id — first match wins, matching Rust).

---

**Function: `GlobMatch`**

```go
// GlobMatch checks if name matches a simple glob pattern (* and ? only).
func GlobMatch(pattern, name string) bool
```

**Rust reference:** `cmd_dump.rs` lines 632-667.

**Test cases:** exact match, `*` wildcard, prefix `Microsoft-*`, `?` single char, substring `*Security*`, multiple wildcards `*a*b*`.

---

### 4.2: `dump/run.go` — Pipeline orchestration

**Struct: `DumpArgs`**

```go
type DumpArgs struct {
    OutDir    string   // output directory (default ".")
    Lang      string   // comma-separated LCIDs ("1033,2052")
    Providers string   // comma-separated glob patterns (empty = all providers)
    SplitDLLs bool     // write per-DLL databases
    WithWELM  string   // path to WELM seed database ("" = skip)
}
```

**Function: `RunDump`**

```go
func RunDump(args *DumpArgs) error
```

**Rust reference:** `cmd_dump.rs` lines 56-358, `run_dump`.

**Pipeline (matching Rust order exactly):**

```
1. Non-Windows check: if runtime.GOOS != "windows", return error.
2. Create output directory: os.MkdirAll(args.OutDir)
3. Parse langs: split args.Lang by ",", convert each LCID via LCIDToLangCode.
   - Require at least one lang. primaryLang = langs[0], primaryCode = langCodes[0].
4. EnumETWProviders() → allProviders.
5. Filter providers by --providers glob patterns (if non-empty providers filter).
   - If filter active and no match → return error.
6. Group by unique DLL (dedup by PathBuf). Skip non-existent DLL paths.
   - map[string][]ProviderInfo keyed by dllPath.
7. For each unique DLL group (SERIAL, no parallel in Go):
   - result = ExtractSingleDLL(dllPath, providers, langs, langCodes)
   - Collect result.MessagesByLang into DllGroup.
   - Collect param_messages → allParamRefs []{ProviderName, map[uint32]string}
   - Collect value_maps → allValueMaps []{ProviderName, map[string]map[string]string}
   - If messages_by_lang empty AND crim_blobs non-empty:
       For each provider, call extractMUICRIMFromBlobs → add messages.
8. Check total messages > 0, else return error.
9. GetOSInfo().
10. CreateSystemDB(dbPath, dllGroups, osInfo, langCodes).
11. If WithWELM non-empty: import WELM seed data (ATTACH DATABASE + INSERT).
12. Write parameter_refs:
    - Open same system DB, BEGIN, for each paramRef insert, COMMIT.
13. Write value_maps:
    - Open same system DB, BEGIN, for each entry insert, COMMIT.
14. If SplitDLLs:
    - Create dlldb/ subdirectory.
    - For each DLL group:
      a. Build per-DLL db path.
      b. CreateDLLDB with primary language messages.
      c. For each additional language, MergeDLLMessagesForLang.
15. Print completion message.
```

**Key differences from Rust:**
- **No `rayon` parallel extraction** — Go version loops serially. Rust used `rayon::par_iter` for parallel PE extraction. This is the one significant performance trade-off; if needed later, use `errgroup` (golang.org/x/sync).
- **No `WELM import` in Phase 4** — defer to Phase 7 (lower priority). The import path is: `ATTACH DATABASE 'welm.db' AS seed; INSERT INTO ... SELECT * FROM seed...; DETACH seed;`.
- **Same error handling** — errors returned, not panicked.

**Test cases:**
1. Smoke: `RunDump` with `--providers=*Security*` produces valid SQLite DB.
2. Empty filter → error "no providers matched".
3. Invalid lang (empty) → error.
4. Non-Windows → error message mentioning Windows requirement.

---

## Phase 5: CLI Entry Point

**File: `cmd/msgdb-dump/main.go`** (not in root `main.go` — follows Go convention of `cmd/`).

**Rust reference:** `hotech-evtx/src/cmd_dump.rs` (the `DumpArgs` struct and CLI parsing context).

```go
package main

import (
    "flag"
    "fmt"
    "os"
    "github.com/kitsch-9527/msgdb-dump/dump"
)

func main() {
    outDir := flag.String("out-dir", ".", "output directory for generated database files")
    lang := flag.String("lang", "1033", "comma-separated list of LCIDs (e.g. 1033,2052)")
    providers := flag.String("providers", "", "comma-separated glob patterns to filter providers (empty = all)")
    splitDLLs := flag.Bool("split-dlls", false, "write per-DLL databases in dlldb/ subdirectory")
    withWELM := flag.String("with-welm", "", "path to WELM seed database for import")
    flag.Parse()

    args := dump.DumpArgs{
        OutDir:    *outDir,
        Lang:      *lang,
        Providers: *providers,
        SplitDLLs: *splitDLLs,
        WithWELM:  *withWELM,
    }

    if err := dump.RunDump(&args); err != nil {
        fmt.Fprintf(os.Stderr, "error: %v\n", err)
        os.Exit(1)
    }
}
```

**Build for XP 32-bit:**
```bash
GOARCH=386 GOOS=windows go build -ldflags="-s -w -H=windowsgui" -o msgdb-dump.exe ./cmd/msgdb-dump/
```

---

## Phase 6: WELM Seed Import

**File: `schema/welm.go`**

```go
// ImportWELMSeed imports data from a WELM seed database.
// Returns the number of dll_messages imported.
func ImportWELMSeed(db *sql.DB, welmPath string) (uint64, error)
```

**Rust reference:** `writer_sys.rs` lines 614-675, `import_welm_seed`.

**Flow:**
1. Open the seed DB file at `welmPath`.
2. Check if `dll_messages` table exists in seed.
3. If not, return `(0, nil)`.
4. Count rows in seed's `dll_messages`.
5. `ATTACH DATABASE welmPath AS seed`.
6. `BEGIN`.
7. `INSERT OR IGNORE INTO dll_entries ... SELECT ... FROM seed.dll_entries`.
8. `INSERT OR IGNORE INTO providers ... SELECT ... FROM seed.providers`.
9. `INSERT OR IGNORE INTO dll_messages ... SELECT ... FROM seed.dll_messages`.
10. `COMMIT`.
11. `DETACH DATABASE seed`.
12. Return row count.

**Test cases:**
1. Non-existent welm_path → returns (0, nil).
2. Valid WELM DB with known data → verify imported rows.
3. WELM DB with no `dll_messages` table → returns (0, nil).

---

## Phase 7: Verification

### 7.1. Cross-platform unit tests (no Windows required)
- All synthetic binary construction tests
- CRIM block parsers (all synthetic data)
- `ParseMessageTable` with synthetic data
- `ParseWEVTTemplate` with synthetic XML
- Type filename generation
- Glob matching
- Schema DDL string

### 7.2. Windows-gated tests (at function body, not build tags)
- Real CRIM blobs from `C:\Windows\System32\Microsoft-Windows-System-Events.dll`
- Real messages from `adtschema.dll`
- Real MUI resolution from `system-events.dll`
- `EnumETWProviders` returns non-empty
- `GetOSInfo` returns real OS data

### 7.3. Integration: compare output with Rust dumper
1. Run Rust dumper on system with `--out-dir rust-out --lang 1033 --providers *Security*`.
2. Run Go dumper with same flags → `go-out/`.
3. Compare:
   - Same table schemas (column names, types, constraints).
   - Same row counts per table.
   - Same message text for 100 random event IDs.
   - Same metadata values.

### 7.4. Edge case verification
- DLL with only CRIM (no RT_MESSAGETABLE) → CRIM+MUI fallback works.
- Provider with `ParameterMessageFile` → %%N messages in `parameter_refs` table.
- Provider with `ParameterFileName` → same.
- Provider with empty `EventMessageFile` → skipped.
- Multiple languages (`--lang 1033,2052`) → both `en-US` and `zh-CN` message rows.
- `--split-dlls` → per-DLL databases with correct filename.

---

## Dependency Summary

| Go Package | External Dependency | Purpose |
|---|---|---|
| `crim` | none | CRIM binary format parsing |
| `pe` | none | PE resource traversal, message table parsing, version extraction |
| `schema` | `modernc.org/sqlite` | SQLite v4 DDL + writers |
| `dump` | `golang.org/x/sys/windows/registry`, `wcorefx/reg` | Registry enumeration |
| `cmd/msgdb-dump` | `flag` (stdlib) | CLI flag parsing |

**Note: `wcorefx/reg` wraps `golang.org/x/sys/windows/registry`** which is already a dependency of `wcorefx`. Using `wcorefx/reg` is preferred for consistency with the existing ecosystem.

**wcorefx APIs used:**
- `reg.OpenKeyWithFlags(path, access)` — open registry key with WoW64 flag
- `reg.EnumSubKeys(path)` — enumerate subkey names
- `reg.GetValue(path, key)` — read REG_SZ/REG_EXPAND_SZ value

---

## Complete Rust-to-Go Function Mapping

| Rust Function | Go Package.Function | Notes |
|---|---|---|
| `extract_all_from_pe` | `pe.ExtractAllFromPE` | Single PE open, 3 outputs |
| `extract_messages` | (inlined in `ExtractAllFromPE`) | Calls `ParseMessageTable` internally |
| `extract_pe_version` | `pe.PEVersion` | Same |
| `extract_wevt_templates` | `pe.ParseWEVTTemplate` | Same XML-ish parser |
| `extract_raw_crim_blobs` | (inlined in `ExtractAllFromPE`) | Via `GetResourceByTypeName("WEVT_TEMPLATE")` |
| `parse_message_resource_data` | private in `pe/msgtable.go` | `ParseMessageTable` |
| `parse_wevt_template_xml` | `pe.ParseWEVTTemplate` | Same |
| `extract_messages_from_res` | (inlined) | Resource traversal |
| `parse_crim_provider_data` | `crim.ParseProviderData` | Full WEVT dispatch |
| `parse_crim_evnt_blocks` | `crim.ParseCRIMUnfilteredEVNT` | Scan for all EVNT blocks |
| `parse_crim_evnt_blocks_by_guid` | `crim.ParseCRIMEventBlocksByGUID` | Provider-specific EVNT |
| `parse_single_evnt_block` | `crim.ParseEVNTBlock` | Single block at offset |
| `parse_task_block` | `crim.ParseTASKBlock` | Done |
| `parse_opcode_block` | `crim.ParseOPCOBlock` | Done |
| `parse_level_block` | `crim.ParseLEVLBlock` | Done |
| `parse_keyword_block` | `crim.ParseKEYWBlock` | Done |
| `parse_vmap_block` | `crim.ParseVMAPBlock` | Done |
| `parse_bmap_block` | `crim.ParseBMAPBlock` | Done |
| `parse_template_table` | `crim.ParseTTBLBlock` | **Phase 0** |
| `read_crim_utf16_string` | `crim.readCRIMString` | Done (private) |
| `guid_bytes_to_string` | `crim.GUIDBytesToString` | Done |
| `enum_etw_providers` | `dump.EnumETWProviders` | Uses wcorefx/reg |
| `scan_eventlog` | `dump.scanEventLog` | Private, called by EnumETWProviders |
| `scan_winevt_publishers` | `dump.scanWINEVTPublishers` | Private, called by EnumETWProviders |
| `get_os_info` | `dump.GetOSInfo` | Registry or fallback |
| `mui_helper::find_mui_companion` | `dump.FindMUICompanion` | Same |
| `mui_helper::find_all_mui_companions` | `dump.FindAllMUICompanions` | Same |
| `mui_helper::lcid_to_lang_code` | `dump.LCIDToLangCode` | Same |
| `mui_helper::lang_code_to_lcid` | `dump.LangCodeToLCID` | Same |
| `create_system_db_v4` | `schema.CreateSystemDB` | Same transaction flow |
| `create_dll_db` | `schema.CreateDLLDB` | Same |
| `merge_dll_messages_for_lang` | `schema.MergeDLLMessagesForLang` | Same |
| `system_db_filename` | `dump.SystemDBFilename` | Same |
| `dll_db_filename` | `dump.DLLDBFilename` | Same |
| `finalize_db` | `schema.SchemaV4Indexes` (called inline) | Same |
| `insert_dll_entry` | `schema.InsertDLLEntry` | Same idempotent |
| `insert_providers_v4_batch` | `schema.InsertProvidersBatch` | Multi-row VALUES |
| `insert_dll_messages_batch` | `schema.InsertDLLMessagesBatch` | Chunked 500 |
| `insert_parameter_refs` | `schema.InsertParameterRef` (iterated) | Per-row |
| `insert_value_maps` | `schema.InsertValueMap` (iterated) | Per-row |
| `insert_bit_maps` | `schema.InsertValueMap(isBitmap=true)` (iterated) | Per-row |
| `import_welm_seed` | `schema.ImportWELMSeed` | Phase 6 |
| `run_dump` | `dump.RunDump` | Serial, same pipeline |
| `extract_single_dll` | `dump.ExtractSingleDLL` | Per-DLL logic |
| `extract_mui_crim_from_blobs` | `dump.extractMUICRIMFromBlobs` | Private |
| `glob_match` | `dump.GlobMatch` | Same |

---

## Implementation Order

```
Phase 0 (CRIM completion):
  └── 0.1 ParseTTBLBlock + TTBLParam
  └── 0.2 ParseCRIMUnfilteredEVNT
  └── 0.3 ParseCRIMEventBlocksByGUID
  └── 0.4 ProviderData struct
  └── 0.5 ParseProviderData (WEVT dispatch)

Phase 1 (PE package):
  └── 1.1 OpenPE (PE raw bytes + .rsrc section locate)
  └── 1.2 resource.go (resource directory tree traversal)
  └── 1.3 msgtable.go (ParseMessageTable)
  └── 1.4 version.go (PEVersion)
  └── 1.5 wevt.go (ParseWEVTTemplate)
  └── 1.6 CombinedPEData + ExtractAllFromPE

Phase 2 (Schema package):
  └── 2.1 schema.go (DDL, indexes, pragmas)
  └── 2.2 writer.go (INSERT helpers)
  └── 2.3 system_db.go (CreateSystemDB)
  └── 2.4 dll_db.go (CreateDLLDB, MergeDLLMessagesForLang)

Phase 3 (Dump types + registry + MUI):
  └── 3.1 types.go (PeMessage, ProviderInfo, DllGroup, OsInfo, filenames)
  └── 3.2 scanner.go (EnumETWProviders + EventLog/WINEVT scans)
  └── 3.3 osinfo.go (GetOSInfo)
  └── 3.4 mui.go (MUI resolution)

Phase 4 (Dump extractor + orchestration):
  └── 4.1 extractor.go (ExtractSingleDLL, extractMUICRIMFromBlobs, GlobMatch)
  └── 4.2 run.go (DumpArgs, RunDump pipeline)

Phase 5 (CLI):
  └── cmd/msgdb-dump/main.go

Phase 6 (WELM import):
  └── schema/welm.go

Phase 7 (Verification):
  └── Cross-platform unit tests
  └── Windows-gated integration tests
  └── Output comparison with Rust dumper
```
