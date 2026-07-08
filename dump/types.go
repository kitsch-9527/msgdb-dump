package dump

// PeMessage represents a single message extracted from a DLL's RT_MESSAGETABLE
// or CRIM blob. All optional fields use *T to match Rust's Option<T>.
type PeMessage struct {
	EventID    uint32             `json:"event_id"`
	Message    string             `json:"message"`
	Level      *uint8             `json:"level,omitempty"`
	Task       *string            `json:"task,omitempty"`
	Opcode     *string            `json:"opcode,omitempty"`
	Keywords   *string            `json:"keywords,omitempty"`
	Parameters *map[string]string `json:"parameters,omitempty"`
	// ProviderName is set by the caller to associate this message with a provider.
	ProviderName *string `json:"provider_name,omitempty"`
	LevelName    *string `json:"level_name,omitempty"`
	KeywordsName *string `json:"keywords_name,omitempty"`
}

// ProviderInfo describes one event provider from a registry scan.
type ProviderInfo struct {
	Name          string  `json:"name"`
	GUID          *string `json:"guid,omitempty"`
	DLLPath       string  `json:"dll_path"`
	Channel       *string `json:"channel,omitempty"`
	ParameterFile *string `json:"parameter_file,omitempty"`
}

// DllGroup groups providers that share the same DLL, with messages per language.
type DllGroup struct {
	DLLName        string                `json:"dll_name"`
	DLLPath        string                `json:"dll_path"`
	PEVersion      string                `json:"pe_version"`
	Providers      []ProviderInfo        `json:"providers"`
	MessagesByLang map[string][]PeMessage `json:"messages_by_lang"`
}

// OsInfo identifies the operating system for DB metadata.
type OsInfo struct {
	ProductName    string  `json:"product_name"`
	DisplayVersion string  `json:"display_version"`
	BuildNumber    string  `json:"build_number"`
	Architecture   *string `json:"architecture,omitempty"`
}

// DLLResult holds all data extracted from a single DLL.
type DLLResult struct {
	DLLName        string                      `json:"dll_name"`
	DLLPath        string                      `json:"dll_path"`
	Version        string                      `json:"version"`
	MessagesByLang map[string][]PeMessage      `json:"messages_by_lang"`
	Providers      []ProviderInfo              `json:"providers"`
	CrimBlobs      [][]byte                    `json:"crim_blobs"`
	ParamMessages  map[uint32]string           `json:"param_messages"`
	ValueMaps      map[string]map[string]string `json:"value_maps"`
}
