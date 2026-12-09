; BanWarden EXE installer (NSIS). Built by build.sh:
;   makensis -DVERSION=1.0.0 -DEXE=/path/banwarden.exe -DOUT=/path/setup.exe banwarden.nsi
;
; Silent install:    BanWarden-<version>-x64-setup.exe /S
; Silent uninstall:  "C:\Program Files\BanWarden\uninstall.exe" /S
; The exit code is 0 on success and 1 if the service could not be installed.

Unicode true
!include "LogicLib.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef PUBLISHER
  !define PUBLISHER "BanWarden"
!endif
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\BanWarden"

Name "BanWarden ${VERSION}"
OutFile "${OUT}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\BanWarden"
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "BanWarden"
VIAddVersionKey "FileDescription" "BanWarden setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "LegalCopyright" "MIT licence"

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Function .onInit
  ${IfNot} ${RunningX64}
    ${IfNot} ${IsNativeARM64}
      MessageBox MB_OK|MB_ICONSTOP "BanWarden needs 64-bit Windows." /SD IDOK
      SetErrorLevel 1
      Quit
    ${EndIf}
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section "BanWarden"
  SetShellVarContext all

  ; an update: the running service locks the exe, stop it first
  ${If} ${FileExists} "$INSTDIR\banwarden.exe"
    DetailPrint "Stopping the running service"
    nsExec::ExecToLog '"$INSTDIR\banwarden.exe" stop'
    Pop $0
  ${EndIf}

  SetOutPath "$INSTDIR"
  File "/oname=banwarden.exe" "${EXE}"
  File "/oname=LICENSE-EvlWatcher.txt" "..\..\LICENSE-EvlWatcher"
  File "/oname=README.md" "..\..\README.md"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${ARP}" "DisplayName" "BanWarden"
  WriteRegStr HKLM "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${ARP}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${ARP}" "DisplayIcon" "$INSTDIR\banwarden.exe"
  WriteRegStr HKLM "${ARP}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${ARP}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${ARP}" "NoModify" 1
  WriteRegDWORD HKLM "${ARP}" "NoRepair" 1

  ; Start menu entry that opens the web UI
  CreateShortcut "$SMPROGRAMS\BanWarden.lnk" "$INSTDIR\banwarden.exe" "ui" "$INSTDIR\banwarden.exe" 0 SW_SHOWMINIMIZED

  DetailPrint "Installing and starting the service"
  nsExec::ExecToLog '"$INSTDIR\banwarden.exe" install'
  Pop $0
  ${If} $0 != 0
    DetailPrint "banwarden.exe install failed with exit code $0"
    MessageBox MB_OK|MB_ICONEXCLAMATION "The files are installed, but the BanWarden service could not be started (code $0). See banwarden.log in $INSTDIR." /SD IDOK
    SetErrorLevel 1
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetShellVarContext all

  DetailPrint "Removing the service and its firewall rules"
  nsExec::ExecToLog '"$INSTDIR\banwarden.exe" uninstall'
  Pop $0

  Delete "$SMPROGRAMS\BanWarden.lnk"
  Delete "$INSTDIR\banwarden.exe"
  Delete "$INSTDIR\LICENSE-EvlWatcher.txt"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\uninstall.exe"
  ; config.xml, state.json and the log are kept on purpose. The folder is
  ; only removed if it is empty.
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${ARP}"
SectionEnd
