; Exile Windows installer (R49, R22, R36, R33). Per-machine install.
;
; Built with NSIS on a Linux test VM, never on the laptop (docs/DECISIONS.md, 19 Nov 2026:
; no installer tool may be installed on the laptop). Build from the repository root:
;
;   makensis -V2 -DVERSION=<version> -DEXES_SRC=<dir with the three exes> \
;            -DOUTPUT_FILE=<path of the built installer> packaging/windows/exile.nsi
;
; The installer is unsigned, so the name and the first page say so (R49).
; Install: copies exile.exe (the Slint UI), exiled.exe (the service) and
; exilectl.exe (the CLI), then runs `exiled install`, which creates the service,
; the watchdog tasks, the Safe Mode keys and the data dir ACLs, and starts the service
; (R33, R36). HKLM Run value "Exile" starts `exile --background` at login (R36, R38).
; Uninstall (R22): runs `exiled uninstall` first; any non-zero exit means cannot remove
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
  !error "pass -DEXES_SRC=<directory holding exile.exe, exiled.exe, exilectl.exe>"
!endif
!ifndef OUTPUT_FILE
  !error "pass -DOUTPUT_FILE=<path of the built installer>"
!endif

Name "Exile ${VERSION} (unsigned)"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\Exile"
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" "InstallLocation"
RequestExecutionLevel admin

!include "MUI2.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "exile.ico"
!define MUI_UNICON "exile.ico"
!define MUI_WELCOMEPAGE_TITLE "Exile ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "This installer is not signed. Windows SmartScreen may warn you.$\r$\n$\r$\nExile blocks apps you choose on a schedule. It installs a Windows service, so it needs administrator rights.$\r$\n$\r$\nClick Next to continue."
!define MUI_TEXT_ABORT_TITLE "Install aborted"
!define MUI_TEXT_ABORT_SUBTITLE "Exile is not installed."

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

  ; An update over a running Exile: Windows lets a running exe be renamed but not
  ; overwritten, so each running file moves aside first (the old copy goes at the next
  ; restart). The running service restarts into the new exiled.exe by itself.
  ; The old window and background UI (tray) close, so the service's UI watchdog starts the
  ; new exile.exe --background in the user's session within 10 s (R36).
  nsExec::Exec '"$SYSDIR\taskkill.exe" /f /im exile.exe'
  Pop $0
  !insertmacro MoveAside "exile.exe"
  !insertmacro MoveAside "exiled.exe"
  !insertmacro MoveAside "exilectl.exe"

  File "/oname=exile.exe" "${EXES_SRC}/exile.exe"
  File "/oname=exiled.exe" "${EXES_SRC}/exiled.exe"
  File "/oname=exilectl.exe" "${EXES_SRC}/exilectl.exe"
  ; The MIT license and the licenses of the libraries inside the programs.
  File "/oname=LICENSE.txt" "${EXES_SRC}/LICENSE.txt"
  File "/oname=THIRD-PARTY-NOTICES.html" "${EXES_SRC}/THIRD-PARTY-NOTICES.html"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; The service, the watchdog tasks, the Safe Mode keys, the data dir ACLs; starts the
  ; service when it succeeds (R33, R36).
  DetailPrint "Installing the Exile service (this can take a moment)..."
  ExecWait '"$INSTDIR\exiled.exe" install' $R0
  DetailPrint "exiled install exit code: $R0"
  StrCmp "$R0" "0" install_service_ok
    MessageBox MB_ICONEXCLAMATION \
      "The Exile service could not be installed (exit code $R0).$\nExile will not enforce anything until it is installed.$\nRun install-service.cmd in $INSTDIR as administrator, or run the installer again." /SD IDOK
  install_service_ok:

  ; Start the hidden UI with the session (R36, R38).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Exile" \
    '"$INSTDIR\exile.exe" --background'

  ; Start Menu folder (all users: per-machine install).
  CreateDirectory "$SMPROGRAMS\Exile"
  CreateShortCut "$SMPROGRAMS\Exile\Exile.lnk" "$INSTDIR\exile.exe"
  CreateShortCut "$SMPROGRAMS\Exile\Exile control (exilectl).lnk" "$INSTDIR\exilectl.exe"
  ; No "Uninstall Exile" shortcut (owner, 25 Nov 2026); an old one goes.
  Delete "$SMPROGRAMS\Exile\Uninstall Exile.lnk"

  ; Add/Remove Programs (R49).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "DisplayName" "Exile (unsigned)"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "Publisher" "Exile"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "DisplayIcon" "$INSTDIR\exile.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" \
    "QuietUninstallString" "$INSTDIR\uninstall.exe /S"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" "NoRepair" 1
  ; Owner rule (25 Nov 2026): never removed. Settings and Control Panel show no Uninstall
  ; button; the uninstaller itself refuses too (exiled uninstall exits 3).
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile" "NoRemove" 1
SectionEnd

; --- Uninstall section: a release exiled always refuses (owner, 25 Nov 2026) ---
Section "Uninstall"
  SetShellVarContext all
  DetailPrint "Asking exiled to uninstall itself..."
  ExecWait '"$INSTDIR\exiled.exe" uninstall' $R0
  DetailPrint "exiled uninstall exit code: $R0"
  StrCmp "$R0" "0" un_ok
  StrCmp "$R0" "3" un_locked
  StrCmp "$R0" "4" un_unreachable
    ; Any other non-zero exit (or the file could not run): cannot remove, fail closed.
    MessageBox MB_ICONSTOP \
      "Exile cannot be removed right now (exit code $R0).$\nStart the Exile service and try again." /SD IDOK
    Abort
  un_locked:
    MessageBox MB_ICONSTOP \
      "Exile cannot be removed, with or without a block." /SD IDOK
    Abort
  un_unreachable:
    MessageBox MB_ICONSTOP \
      "The Exile service does not answer. Start it and try again.$\n(When it is stopped by hand, run install-service.cmd in $INSTDIR as administrator.)" /SD IDOK
    Abort
  un_ok:

  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Exile"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Exile"
  Delete "$SMPROGRAMS\Exile\Exile.lnk"
  Delete "$SMPROGRAMS\Exile\Exile control (exilectl).lnk"
  Delete "$SMPROGRAMS\Exile\Uninstall Exile.lnk"
  RMDir "$SMPROGRAMS\Exile"
  ; The notification name the window registered for this user.
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\Exile.App"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\exilectl.exe"
  Delete "$INSTDIR\exiled.exe"
  Delete "$INSTDIR\exile.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.html"
  Delete "$INSTDIR\*.old"
  RMDir "$INSTDIR"
SectionEnd
