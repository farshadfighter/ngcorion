Unicode True
RequestExecutionLevel admin
Name "NGCorion Inventory Agent"
OutFile "${SETUP_EXE}"
InstallDir "$PROGRAMFILES64\NGCorion Agent"
ShowInstDetails show
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NGCorionAgent"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_TITLE "NGCorion Inventory Agent is installed"
!define MUI_FINISHPAGE_TEXT "The Windows service is running and starts automatically when Windows boots. Open the Agent page in NGCorion to see this machine's reports."

!insertmacro MUI_PAGE_WELCOME
Page custom SetupPage CheckConnection
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var ServerField
Var TokenField
Var CAField
Var SetupServer
Var SetupToken
Var SetupCA
Var HelperStatus
Var HelperOutput

Function .onInit
    IfSilent 0 +2
        Quit
    ${IfNot} ${RunningX64}
        MessageBox MB_OK|MB_ICONSTOP "This setup requires 64-bit Windows."
        Quit
    ${EndIf}
    StrCpy $INSTDIR "$PROGRAMFILES64\NGCorion Agent"
    SetRegView 64
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File /oname=ngcorion-agent.exe "${AGENT_EXE}"
FunctionEnd

Function SetupPage
    !insertmacro MUI_HEADER_TEXT "Connect to NGCorion" "Setup installs the agent only after verifying the HTTPS connection and the registration token."
    nsDialogs::Create 1018
    Pop $0
    ${If} $0 == error
        Abort
    ${EndIf}
    ${NSD_CreateLabel} 0 0 100% 11u "NGCorion HTTPS address (e.g. https://ngcorion.example.com):"
    Pop $0
    ${NSD_CreateText} 0 13u 100% 14u "$SetupServer"
    Pop $ServerField
    ${NSD_CreateLabel} 0 34u 100% 11u "One-time token from the Agent page:"
    Pop $0
    ${NSD_CreatePassword} 0 47u 100% 14u "$SetupToken"
    Pop $TokenField
    ${NSD_CreateLabel} 0 68u 100% 11u "CA certificate (PEM, only if not trusted by Windows):"
    Pop $0
    ${NSD_CreateText} 0 81u 76% 14u "$SetupCA"
    Pop $CAField
    ${NSD_CreateBrowseButton} 78% 81u 22% 14u "Browse..."
    Pop $0
    ${NSD_OnClick} $0 SelectCA
    ${NSD_CreateLabel} 0 104u 100% 22u "Select Check && Install to test the connection and, if successful, start the Windows service."
    Pop $0
    GetDlgItem $0 $HWNDPARENT 1
    SendMessage $0 ${WM_SETTEXT} 0 "STR:Check && Install"
    nsDialogs::Show
FunctionEnd

Function SelectCA
    Pop $0
    nsDialogs::SelectFileDialog open "$SetupCA" "PEM certificates|*.pem;*.crt;*.cer|All files|*.*"
    Pop $0
    ${If} $0 != ""
        ${NSD_SetText} $CAField $0
    ${EndIf}
FunctionEnd

Function CheckConnection
    ${NSD_GetText} $ServerField $SetupServer
    ${NSD_GetText} $TokenField $SetupToken
    ${NSD_GetText} $CAField $SetupCA
    Push "--windows-check"
    Call RunSetupHelper
    ${If} $HelperStatus != "0"
        MessageBox MB_OK|MB_ICONEXCLAMATION "Nothing was installed.$\r$\n$HelperOutput"
        Abort
    ${EndIf}
FunctionEnd

Function RunSetupHelper
    Pop $2
    ClearErrors
    StrCpy $HelperStatus "error"
    StrCpy $HelperOutput "Setup could not start the agent helper."
    ; Pass data only to the child, never in the command line or installation log.
    StrCpy $0 $SetupServer
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_SERVER", w r0) i.r1'
    ${If} $1 == 0
        Goto clearEnvironment
    ${EndIf}
    StrCpy $0 $SetupCA
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_CA", w r0) i.r1'
    ${If} $1 == 0
        Goto clearEnvironment
    ${EndIf}
    StrCpy $0 $SetupToken
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_TOKEN", w r0) i.r1'
    StrCpy $0 ""
    ${If} $1 != 0
        nsExec::ExecToStack '"$PLUGINSDIR\ngcorion-agent.exe" $2'
        Pop $HelperStatus
        Pop $HelperOutput
    ${EndIf}
clearEnvironment:
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_TOKEN", p 0)'
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_CA", p 0)'
    System::Call 'kernel32::SetEnvironmentVariableW(w "NGCORION_SETUP_SERVER", p 0)'
FunctionEnd

Section "NGCorion Inventory Agent"
    DetailPrint "Registering the machine and starting the NGCorion Windows service..."
    Push "--windows-install"
    Call RunSetupHelper
    StrCpy $SetupToken ""
    ${If} $HelperStatus != "0"
        MessageBox MB_OK|MB_ICONSTOP "Installation did not complete.$\r$\n$HelperOutput"
        Abort
    ${EndIf}
    ClearErrors
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "NGCorion Inventory Agent"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
    WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "NGCorion"
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
    ${If} ${Errors}
        nsExec::ExecToStack '"$PLUGINSDIR\ngcorion-agent.exe" --windows-uninstall'
        Pop $HelperStatus
        Pop $HelperOutput
        ${If} $HelperStatus == "0"
            Delete "$INSTDIR\ngcorion-agent.exe"
            Delete "$INSTDIR\Uninstall.exe"
            RMDir "$INSTDIR"
            DeleteRegKey HKLM "${UNINSTALL_KEY}"
        ${EndIf}
        MessageBox MB_OK|MB_ICONSTOP "Could not add the Windows uninstall entry. The registration token was already used.$\r$\n$HelperOutput"
        Abort
    ${EndIf}
SectionEnd

Function un.onInit
    StrCpy $INSTDIR "$PROGRAMFILES64\NGCorion Agent"
    SetRegView 64
FunctionEnd

Section "Uninstall"
    nsExec::ExecToStack '"$INSTDIR\ngcorion-agent.exe" --windows-uninstall'
    Pop $HelperStatus
    Pop $HelperOutput
    ${If} $HelperStatus != "0"
        MessageBox MB_OK|MB_ICONSTOP "Could not remove the Windows service.$\r$\n$HelperOutput"
        Abort
    ${EndIf}
    ClearErrors
    Delete "$INSTDIR\ngcorion-agent.exe"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    ${If} ${Errors}
        MessageBox MB_OK|MB_ICONSTOP "The Windows service was removed, but some files could not be deleted."
    ${EndIf}
    DeleteRegKey HKLM "${UNINSTALL_KEY}"
SectionEnd
