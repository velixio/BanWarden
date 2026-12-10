package main

import "golang.org/x/sys/windows"

// secretFileSDDL: full control for Administrators and SYSTEM, nobody else,
// and nothing inherited from the data folder (which lets Users read).
// It is what "icacls <file> /inheritance:r /grant:r *S-1-5-32-544:F
// *S-1-5-18:F" does, but set directly, so no program has to be started and
// nothing depends on the language of Windows.
const secretFileSDDL = "D:P(A;;FA;;;BA)(A;;FA;;;SY)"

// restrictFile limits the access to a file to Administrators and SYSTEM.
func restrictFile(path string) error {
	sd, err := windows.SecurityDescriptorFromString(secretFileSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
