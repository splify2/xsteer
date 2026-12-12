Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
Name "xsteer"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\xsteer"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
!define MUI_ICON "..\..\cmd\xsteer-gui\xsteer.ico"
!define APPKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\xsteer"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Function .onInit
!if "${ARCH}" == "amd64"
 ${IfNot} ${IsNativeAMD64}
!else
 ${IfNot} ${IsNativeARM64}
!endif
  MessageBox MB_ICONSTOP "Этот установщик предназначен для Windows ${ARCH}."
  Abort
 ${EndIf}
FunctionEnd

!macro Service action
 ClearErrors
 nsExec::ExecToLog '"$INSTDIR\xsteer-service.exe" ${action}'
 Pop $0
 ${If} $0 != 0
  MessageBox MB_ICONSTOP "Не удалось изменить состояние службы xsteer. Подробности в журнале установки."
  Abort
 ${EndIf}
!macroend

Section
 SetRegView 64
 SetShellVarContext all
 StrCpy $INSTDIR "$PROGRAMFILES64\xsteer"
 SetOutPath "$INSTDIR"
 ${If} ${FileExists} "$INSTDIR\xsteer-service.exe"
  !insertmacro Service "--stop"
 ${EndIf}
 File "${SOURCE}/xsteer-gui.exe"
 File "${SOURCE}/xsteer-service.exe"
 File "${SOURCE}/xsteer.exe"
 File "${SOURCE}/wintun.dll"
 File "${SOURCE}/Wintun-LICENSE.txt"
!if "${ARCH}" == "amd64"
 File "${SOURCE}/WinDivert.dll"
 File "${SOURCE}/WinDivert64.sys"
 File "${SOURCE}/WinDivert-LICENSE.txt"
!endif
 WriteUninstaller "$INSTDIR\uninstall.exe"
 WriteRegStr HKLM "${APPKEY}" "DisplayName" "xsteer"
 WriteRegStr HKLM "${APPKEY}" "DisplayVersion" "${BUILD}"
 WriteRegStr HKLM "${APPKEY}" "DisplayIcon" "$INSTDIR\xsteer-gui.exe"
 WriteRegStr HKLM "${APPKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
 !insertmacro Service "--install"
 CreateShortcut "$SMPROGRAMS\xsteer.lnk" "$INSTDIR\xsteer-gui.exe"
SectionEnd

Section "Uninstall"
 SetRegView 64
 SetShellVarContext all
 StrCpy $INSTDIR "$PROGRAMFILES64\xsteer"
 !insertmacro Service "--remove"
 Delete "$SMPROGRAMS\xsteer.lnk"
 DeleteRegKey HKLM "${APPKEY}"
 DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "xsteer"
 Delete /REBOOTOK "$INSTDIR\xsteer-gui.exe"
 Delete /REBOOTOK "$INSTDIR\xsteer-service.exe"
 Delete /REBOOTOK "$INSTDIR\xsteer.exe"
 Delete /REBOOTOK "$INSTDIR\wintun.dll"
 Delete "$INSTDIR\Wintun-LICENSE.txt"
!if "${ARCH}" == "amd64"
 Delete /REBOOTOK "$INSTDIR\WinDivert.dll"
 Delete /REBOOTOK "$INSTDIR\WinDivert64.sys"
 Delete "$INSTDIR\WinDivert-LICENSE.txt"
!endif
 Delete "$INSTDIR\uninstall.exe"
 RMDir "$INSTDIR"
SectionEnd
