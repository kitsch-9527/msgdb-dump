package dump

import (
	"fmt"
	"runtime"

	"github.com/kitsch-9527/wcorefx/reg"
	"golang.org/x/sys/windows/registry"
)

// GetOSInfo reads OS identification from the Windows registry.
//
// Registry path: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
//   - ProductName   -> OsInfo.ProductName
//   - DisplayVersion -> OsInfo.DisplayVersion
//   - CurrentBuild   -> base build number
//   - UBR (DWORD)    -> append as .UBR suffix
//   - CurrentArchitecture -> OsInfo.Architecture
func GetOSInfo() OsInfo {
	info := OsInfo{
		ProductName:    "Windows",
		DisplayVersion: "0.0",
		BuildNumber:    "0",
	}
	arch := runtime.GOARCH
	info.Architecture = &arch

	const ntvPath = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	k, err := reg.OpenKeyWithFlags(ntvPath, registry.QUERY_VALUE|reg.KEY_WOW64_64KEY)
	if err != nil {
		return info
	}
	defer k.Close()

	if v, _, err := k.GetStringValue("ProductName"); err == nil && v != "" {
		info.ProductName = v
	}
	if v, _, err := k.GetStringValue("DisplayVersion"); err == nil && v != "" {
		info.DisplayVersion = v
	}
	if v, _, err := k.GetStringValue("CurrentBuild"); err == nil && v != "" {
		info.BuildNumber = v
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil && ubr > 0 {
			info.BuildNumber = fmt.Sprintf("%s.%d", v, ubr)
		}
	}
	if v, _, err := k.GetStringValue("CurrentArchitecture"); err == nil && v != "" {
		info.Architecture = &v
	}

	return info
}
