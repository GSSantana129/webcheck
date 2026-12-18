; Instalador do webcheck para Windows (Inno Setup 6 — https://jrsoftware.org/isinfo.php)
;
; Gerado automaticamente pelo workflow de release. Para gerar à mão:
;   pyinstaller --onedir ... (veja .github/workflows/release.yml)
;   iscc /DMyAppVersion=2.0.2 empacotamento\webcheck.iss
;
; Instala por usuário (sem pedir administrador), cria atalho no Menu Iniciar, coloca o comando
; "webcheck" no PATH (opcional) e registra um desinstalador em Configurações → Aplicativos.

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\webcheck"
#endif

[Setup]
AppId={{7C1E5A3B-6F2D-4B8E-9A41-2D5C8F0B1E77}
AppName=webcheck
AppVersion={#MyAppVersion}
AppVerName=webcheck {#MyAppVersion}
AppPublisher=GSSantana129
AppPublisherURL=https://github.com/GSSantana129/webcheck
AppSupportURL=https://github.com/GSSantana129/webcheck/issues
AppUpdatesURL=https://github.com/GSSantana129/webcheck/releases
AppComments=Check-up de segurança não destrutivo para o seu próprio site
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription=Instalador do webcheck
DefaultDirName={autopf}\webcheck
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=webcheck-setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
UninstallDisplayIcon={app}\webcheck.exe
UninstallDisplayName=webcheck {#MyAppVersion}

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Adicionar ao PATH (usar o comando ""webcheck"" em qualquer terminal)"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
; Os relatórios HTML são salvos na pasta de trabalho do atalho: Documentos.
Name: "{autoprograms}\webcheck"; Filename: "{app}\webcheck.exe"; WorkingDir: "{userdocs}"; \
  Comment: "Check-up de segurança para o seu site"
Name: "{autodesktop}\webcheck"; Filename: "{app}\webcheck.exe"; WorkingDir: "{userdocs}"; Tasks: desktopicon

[Run]
Filename: "{app}\webcheck.exe"; WorkingDir: "{userdocs}"; Description: "Abrir o webcheck agora"; \
  Flags: nowait postinstall skipifsilent

[Code]
const
  ChaveAmbiente = 'Environment';

function NoPath(const Pasta, Paths: string): Integer;
begin
  Result := Pos(';' + Uppercase(Pasta) + ';', ';' + Uppercase(Paths) + ';');
end;

procedure AdicionarAoPath(const Pasta: string);
var
  Paths: string;
begin
  if not RegQueryStringValue(HKCU, ChaveAmbiente, 'Path', Paths) then
    Paths := '';
  if NoPath(Pasta, Paths) > 0 then
    exit;
  if (Paths <> '') and (Copy(Paths, Length(Paths), 1) <> ';') then
    Paths := Paths + ';';
  RegWriteExpandStringValue(HKCU, ChaveAmbiente, 'Path', Paths + Pasta);
end;

procedure RemoverDoPath(const Pasta: string);
var
  Paths: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKCU, ChaveAmbiente, 'Path', Paths) then
    exit;
  P := NoPath(Pasta, Paths);
  if P = 0 then
    exit;
  if P > 1 then
    Delete(Paths, P - 1, Length(Pasta) + 1)   { remove ";pasta" }
  else
    Delete(Paths, P, Length(Pasta) + 1);      { remove "pasta;" (primeiro item) }
  RegWriteExpandStringValue(HKCU, ChaveAmbiente, 'Path', Paths);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AdicionarAoPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoverDoPath(ExpandConstant('{app}'));
end;
