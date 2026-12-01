; installer.iss — CHECK_WIN Win11 Fix
; Сборка: iscc /DMyAppVersion=1.7.0 /Smysigntool="signtool.exe sign ..." installer.iss
; Локально без подписи: iscc /DNoSign /DMyAppVersion=1.7.0 installer.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.7.0"
#endif

#define MyAppName "CHECK_WIN Win11 Fix"
#define MyAppExe "Win11Fix.exe"
#define MyAppCliExe "Win11FixCLI.exe"
#define MyAppPublisher "CHECK_WIN"
#define MyAppURL "https://github.com/elistratovalexey/CHECK_WIN"

[Setup]
; ФИКСИРОВАННЫЙ AppId — никогда не меняйте его, чтобы обновление ставилось поверх
AppId={{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\CHECK_WIN
DefaultGroupName=CHECK_WIN
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=Win11Fix-Setup-{#MyAppVersion}
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Установка для всех пользователей + права администратора (нужны самой программе)
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}.0
; Подпись включается workflow через /Smysigntool=... ; для локальной сборки: /DNoSign
#ifndef NoSign
SignTool=mysigntool
SignedUninstaller=yes
#endif

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные значки:"

[Files]
; Основной GUI EXE, собранный PyInstaller
Source: "dist\{#MyAppExe}"; DestDir: "{app}"; Flags: ignoreversion
; Консольная версия (--cli / --report / --monitor / --tray); собирается опционально
Source: "dist\{#MyAppCliExe}"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
; Иконка и документация
Source: "icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme

[Icons]
Name: "{group}\CHECK_WIN Win11 Fix"; Filename: "{app}\{#MyAppExe}"
Name: "{group}\CHECK_WIN (консоль)"; Filename: "{app}\{#MyAppCliExe}"; Flags: createonlyiffileexists
Name: "{group}\Удалить CHECK_WIN"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CHECK_WIN Win11 Fix"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Run]
; Запуск программы после установки
Filename: "{app}\{#MyAppExe}"; Description: "Запустить CHECK_WIN Win11 Fix"; Flags: nowait postinstall skipifsilent