#define MyAppName "PQRA"
#define MyAppVersion "1.0.1"
#define MyAppPublisher "PQRA Project"

[Setup]
SetupIconFile=assets\pqra.ico
AppId={{A7B3C9D1-5E42-4F68-9A21-8D6C3B7E1F50}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\PQRA
DefaultGroupName=PQRA
UninstallDisplayIcon={app}\PQRA.exe
OutputDir=installer
OutputBaseFilename=PQRA_Setup_v1.0.1
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "dist\PQRA\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\PQRA"; Filename: "{app}\PQRA.exe"
Name: "{autodesktop}\PQRA"; Filename: "{app}\PQRA.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\PQRA.exe"; Description: "Launch PQRA"; Flags: postinstall nowait skipifsilent

