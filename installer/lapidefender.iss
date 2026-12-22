; Instalador de LapiDefender (Inno Setup 6). Instala por usuario en
; %LOCALAPPDATA%\Programs\LapiDefender, sin pedir permisos de administrador.

#define MyAppName "LapiDefender"
#define MyAppVersion "1.6.0"
#define MyAppPublisher "GonzaCass"
#define MyAppURL "https://github.com/GonzaCass/LapiDefender"
#define MyAppExeName "LapiDefender.exe"

[Setup]
AppId={{5F7F9153-E2AF-4959-BFE8-4AAD196E46A0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
VersionInfoVersion={#MyAppVersion}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=LapiDefender-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile=..\LICENSE
SetupIconFile=..\ui\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=force
RestartApplications=no

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\target\release\LapiDefender.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\signatures\LICENSE-ESET.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\LICENSE-NOTATIN.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\LICENSE-BOREAL.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\LICENSE-UREQ.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; La app crea el «Analizar con LapiDefender» del clic derecho al abrirse instalada; al desinstalar se quita.
Root: HKCU; Subkey: "Software\Classes\*\shell\LapiDefender"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\LapiDefender"; Flags: uninsdeletekey dontcreatekey

[UninstallDelete]
Type: filesandordirs; Name: "{app}\LapiDefender.exe.WebView2"

[Run]
; Sin skipifsilent: después de una actualización silenciosa LapiDefender se vuelve a abrir solo.
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall
