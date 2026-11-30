; installer.iss
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

[Setup]
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\Win11Fix.exe
; ФИКСИРОВАННЫЙ AppId — никогда не меняйте его, чтобы обновление ставилось поверх
AppId={{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}
AppName=CHECK_WIN Win11 Fix
AppVersion={#MyAppVersion}
AppPublisher=CHECK_WIN
DefaultDirName={autopf}\CHECK_WIN
DefaultGroupName=CHECK_WIN
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=Win11Fix-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Установка для всех пользователей + права администратора (нужны для certutil и самой программы)
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Подпись установщика (настроим в workflow)
SignTool=mysigntool
SignedUninstaller=yes

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
; Основной EXE, собранный PyInstaller
Source: "dist\Win11Fix.exe"; DestDir: "{app}"; Flags: ignoreversion
; Публичный сертификат для установки в доверенные
Source: "CHECK_WIN.cer"; DestDir: "{tmp}"; Flags: deleteafterinstall
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme

[Icons]
Name: "{group}\CHECK_WIN Win11 Fix"; Filename: "{app}\Win11Fix.exe"
Name: "{autodesktop}\CHECK_WIN Win11 Fix"; Filename: "{app}\Win11Fix.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные значки:"

[Run]
; АВТОМАТИЧЕСКАЯ УСТАНОВКА СЕРТИФИКАТА В ДОВЕРЕННЫЕ КОРНЕВЫЕ
Filename: "certutil.exe"; Parameters: "-addstore -f Root ""{tmp}\CHECK_WIN.cer"""; StatusMsg: "Установка сертификата CHECK_WIN в доверенные..."; Flags: runhidden waituntilterminated
; Запуск программы после установки
Filename: "{app}\Win11Fix.exe"; Description: "Запустить CHECK_WIN Win11 Fix"; Flags: nowait postinstall skipifsilent