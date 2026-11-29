; installer.iss — скрипт Inno Setup для CHECK_WIN / Win11Fix
; Компилируется через ISCC (Inno Setup Compiler) в GitHub Actions

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

[Setup]
; AppId — КРИТИЧЕСКИ ВАЖНО: никогда не меняйте его.
; Именно по нему Inno Setup понимает, что новая версия должна обновить старую,
; а не установиться рядом.
AppId={{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}
AppName=CHECK_WIN Win11 Fix
AppVersion={#MyAppVersion}
AppPublisher=CHECK_WIN
DefaultDirName={autopf}\CHECK_WIN
DefaultGroupName=CHECK_WIN
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=Win11Fix-Setup-{#MyAppVersion}
SetupIconFile=app.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Установка для всех пользователей (нужны права администратора,
; так как программа выполняет системные исправления)
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

; ---- ЦИФРОВАЯ ПОДПИСЬ ----
; SignTool будет вызываться для setup.exe и для uninstaller'а.
; Имя "mysigntool" должно совпадать с тем, что вы настроите в Inno Setup
; или передадите через параметр /S в ISCC.
SignTool=mysigntool
SignedUninstaller=yes

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; Основной EXE, собранный PyInstaller (см. workflow)
Source: "dist\Win11Fix.exe"; DestDir: "{app}"; Flags: ignoreversion
; При необходимости добавьте README, иконки и т.д.
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme

[Icons]
Name: "{group}\CHECK_WIN Win11 Fix"; Filename: "{app}\Win11Fix.exe"
Name: "{group}\Удалить CHECK_WIN Win11 Fix"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CHECK_WIN Win11 Fix"; Filename: "{app}\Win11Fix.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные значки:"

[Run]
Filename: "{app}\Win11Fix.exe"; Description: "Запустить CHECK_WIN Win11 Fix"; Flags: nowait postinstall skipifsilent