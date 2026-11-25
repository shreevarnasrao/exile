; Lockdown Windows installer (R49, R22, R36, R33). Per-machine install.
;
; Built with NSIS on a Linux test VM, never on the laptop (docs/DECISIONS.md, 19 Nov 2026:
; no installer tool may be installed on the laptop). Build from the repository root:
;
;   makensis -V2 -DVERSION=<version> -DEXES_SRC=<dir with the three exes> \
;            -DOUTPUT_FILE=<path of the built installer> packaging/windows/lockdown.nsi
;
; The installer is unsigned, so the name and the first page say so (R49).
; Install: copies lockdown.exe (the Slint UI), lockdownd.exe (the service) and
; lockdownctl.exe (the CLI), then runs `lockdownd install`, which creates the service,
; the watchdog tasks, the Safe Mode keys and the data dir ACLs, and starts the service
; (R33, R36). HKLM Run value "Lockdown" starts `lockdown --background` at login (R36, R38).
; Uninstall (R22): runs `lockdownd uninstall` first; any non-zero exit means cannot remove
; (3: a block is active or scheduled; 4: the service does not answer), and the uninstaller
; aborts with the plain message.

Unicode true
; The 64-bit stub: `file` then reports PE32+ (R49's own check asserts this), and the
; HKLM Run value and the uninstall key land in the native (not Wow6432Node) view.
Target amd64-unicode
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

; --- Parameters passed with makensis -D ---
!ifndef VERSION
  !define VERSION "0.0.0-unknown"
!endif
!ifndef EXES_SRC
  !error "pass -DEXES_SRC=<directory holding lockdown.exe, lockdownd.exe, lockdownctl.exe>"
!endif
!ifndef OUTPUT_FILE
  !error "pass -DOUTPUT_FILE=<path of the built installer>"
!endif

Name "Lockdown ${VERSION} (unsigned)"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\Lockdown"
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" "InstallLocation"
RequestExecutionLevel admin

!include "MUI2.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "lockdown.ico"
!define MUI_UNICON "lockdown.ico"
!define MUI_WELCOMEPAGE_TITLE "Lockdown ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "This installer is not signed. Windows SmartScreen may warn you.$\r$\n$\r$\nLockdown blocks apps you choose on a schedule. It installs a Windows service, so it needs administrator rights.$\r$\n$\r$\nClick Next to continue."
!define MUI_TEXT_ABORT_TITLE "Install aborted"
!define MUI_TEXT_ABORT_SUBTITLE "Lockdown is not installed."

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

;; Move a file of a running install aside (rename is allowed while it runs).
!macro MoveAside NAME
  Delete "$INSTDIR\${NAME}.old"
  IfFileExists "$INSTDIR\${NAME}" 0 +3
    Rename "$INSTDIR\${NAME}" "$INSTDIR\${NAME}.old"
    Delete /REBOOTOK "$INSTDIR\${NAME}.old"
!macroend

; --- Install section ---
Section "Install"
  SetShellVarContext all
  SetOutPath "$INSTDIR"

  ; An update over a running Lockdown: Windows lets a running exe be renamed but not
  ; overwritten, so each running file moves aside first (the old copy goes at the next
  ; restart). The running service restarts into the new lockdownd.exe by itself.
  ; The old window and background UI (tray) close, so the service's UI watchdog starts the
  ; new lockdown.exe --background in the user's session within 10 s (R36).
  nsExec::Exec '"$SYSDIR\taskkill.exe" /f /im lockdown.exe'
  Pop $0
  !insertmacro MoveAside "lockdown.exe"
  !insertmacro MoveAside "lockdownd.exe"
  !insertmacro MoveAside "lockdownctl.exe"

  File "/oname=lockdown.exe" "${EXES_SRC}/lockdown.exe"
  File "/oname=lockdownd.exe" "${EXES_SRC}/lockdownd.exe"
  File "/oname=lockdownctl.exe" "${EXES_SRC}/lockdownctl.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; The service, the watchdog tasks, the Safe Mode keys, the data dir ACLs; starts the
  ; service when it succeeds (R33, R36).
  DetailPrint "Installing the Lockdown service (this can take a moment)..."
  ExecWait '"$INSTDIR\lockdownd.exe" install' $R0
  DetailPrint "lockdownd install exit code: $R0"
  StrCmp "$R0" "0" install_service_ok
    MessageBox MB_ICONEXCLAMATION \
      "The Lockdown service could not be installed (exit code $R0).$\nLockdown will not enforce anything until it is installed.$\nRun install-service.cmd in $INSTDIR as administrator, or run the installer again." /SD IDOK
  install_service_ok:

  ; Start the hidden UI with the session (R36, R38).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Lockdown" \
    '"$INSTDIR\lockdown.exe" --background'

  ; Start Menu folder (all users: per-machine install).
  CreateDirectory "$SMPROGRAMS\Lockdown"
  CreateShortCut "$SMPROGRAMS\Lockdown\Lockdown.lnk" "$INSTDIR\lockdown.exe"
  CreateShortCut "$SMPROGRAMS\Lockdown\Lockdown control (lockdownctl).lnk" "$INSTDIR\lockdownctl.exe"
  ; No "Uninstall Lockdown" shortcut (owner, 25 Nov 2026); an old one goes.
  Delete "$SMPROGRAMS\Lockdown\Uninstall Lockdown.lnk"

  ; Add/Remove Programs (R49).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "DisplayName" "Lockdown (unsigned)"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "Publisher" "Lockdown"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "DisplayIcon" "$INSTDIR\lockdown.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" \
    "QuietUninstallString" "$INSTDIR\uninstall.exe /S"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" "NoRepair" 1
  ; Owner rule (25 Nov 2026): never removed. Settings and Control Panel show no Uninstall
  ; button; the uninstaller itself refuses too (lockdownd uninstall exits 3).
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown" "NoRemove" 1
SectionEnd

; --- Uninstall section: a release lockdownd always refuses (owner, 25 Nov 2026) ---
Section "Uninstall"
  SetShellVarContext all
  DetailPrint "Asking lockdownd to uninstall itself..."
  ExecWait '"$INSTDIR\lockdownd.exe" uninstall' $R0
  DetailPrint "lockdownd uninstall exit code: $R0"
  StrCmp "$R0" "0" un_ok
  StrCmp "$R0" "3" un_locked
  StrCmp "$R0" "4" un_unreachable
    ; Any other non-zero exit (or the file could not run): cannot remove, fail closed.
    MessageBox MB_ICONSTOP \
      "Lockdown cannot be removed right now (exit code $R0).$\nStart the Lockdown service and try again." /SD IDOK
    Abort
  un_locked:
    MessageBox MB_ICONSTOP \
      "Lockdown cannot be removed, with or without a block." /SD IDOK
    Abort
  un_unreachable:
    MessageBox MB_ICONSTOP \
      "The Lockdown service does not answer. Start it and try again.$\n(When it is stopped by hand, run install-service.cmd in $INSTDIR as administrator.)" /SD IDOK
    Abort
  un_ok:

  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Lockdown"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lockdown"
  Delete "$SMPROGRAMS\Lockdown\Lockdown.lnk"
  Delete "$SMPROGRAMS\Lockdown\Lockdown control (lockdownctl).lnk"
  Delete "$SMPROGRAMS\Lockdown\Uninstall Lockdown.lnk"
  RMDir "$SMPROGRAMS\Lockdown"
  ; The notification name the window registered for this user.
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\Lockdown.App"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\lockdownctl.exe"
  Delete "$INSTDIR\lockdownd.exe"
  Delete "$INSTDIR\lockdown.exe"
  Delete "$INSTDIR\*.old"
  RMDir "$INSTDIR"
SectionEnd
