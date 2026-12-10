[Setup]
AppName=CoreFixKit
AppVersion=0.3.6
UninstallDisplayName=CoreFixKit
AppPublisher=akiyorm
DefaultDirName={autopf}\CoreFixKit
DefaultGroupName=CoreFixKit
OutputDir=bin\Release\installer
OutputBaseFilename=CoreFixKit_v0.3.6-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=C:\Projects\CoreFixKit\Icon\icon1.ico
UninstallDisplayIcon={app}\CoreFixKit.exe

[Files]
Source: "bin\Release\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\CoreFixKit"; Filename: "{app}\CoreFixKit.exe"
Name: "{autodesktop}\CoreFixKit"; Filename: "{app}\CoreFixKit.exe"

[Run]
Filename: "{app}\CoreFixKit.exe"; Description: "CoreFixKit uygulamasini baslat"; Flags: nowait postinstall skipifsilent
