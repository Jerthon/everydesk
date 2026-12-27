# Roda na VM Windows do laboratório, em PowerShell elevado, buscado do host por HTTP (windows-msi.sh).
# Gera o MSI com o WiX 5 (o wix.exe para .NET Framework 4.7.2+, que o Windows 11 já traz, sem instalar
# .NET), instala, confere serviço, conta virtual, ACL da pasta de logs, heartbeat, diagnóstico e
# atualizador, desinstala e devolve ao host o MSI, os logs e um resumo. Nenhuma senha passa por aqui.
$ErrorActionPreference = 'Stop'
# A barra de progresso do Invoke-WebRequest no PowerShell 5.1 deixa o download dezenas de vezes mais lento.
$ProgressPreference = 'SilentlyContinue'
$Base = '__BASE__'
$Version = '__VERSION__'
$Work = Join-Path $env:SystemDrive 'everydesk-msi'
$InstallDir = Join-Path $env:ProgramFiles 'EveryDesk\Agent'
$DataDir = Join-Path $env:ProgramData 'EveryDesk'
$LogDir = Join-Path $DataDir 'Agent\logs'
# NT SERVICE\EveryDeskAgent: S-1-5-80 + SHA-1 do nome do serviço em maiúsculas (UTF-16LE).
$ServiceSid = 'S-1-5-80-793301205-2945710308-2866943539-4035406708-3673939155'
$Checks = [ordered]@{}

function Get-Input([string]$Name) {
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Name" -OutFile (Join-Path $Work $Name)
}

function Send-Output([string]$Path) {
    $name = Split-Path -Leaf $Path
    Invoke-WebRequest -UseBasicParsing -Method Put -InFile $Path -Uri "$Base/upload/$name" | Out-Null
}

function Test-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $Checks[$Name] = [ordered]@{ ok = $Ok; detail = $Detail }
    $mark = if ($Ok) { 'ok' } else { 'FALHA' }
    Write-Host ('[{0}] {1} {2}' -f $mark, $Name, $Detail)
}

function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host "== $Title"
}

# No PowerShell 5.1, stderr de programa nativo redirecionado vira ErrorRecord e, com 'Stop', aborta o roteiro.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-Host "  $_" }
    } finally {
        $ErrorActionPreference = $previous
    }
    return $LASTEXITCODE
}

function Get-NativeOutput([string]$Exe, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        return (& $Exe @Arguments 2>$null | Out-String)
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Get-SidOf($Identity) {
    try {
        return $Identity.Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        return "$Identity"
    }
}

Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Work | Out-Null
Start-Transcript -Path (Join-Path $Work 'report.txt') | Out-Null
try {
    Write-Section 'Entradas (SHA-256 conferido com o host)'
    Get-Input 'SHA256SUMS'
    foreach ($line in Get-Content (Join-Path $Work 'SHA256SUMS')) {
        $hash, $name = $line -split '\s+', 2
        $name = $name.TrimStart('*')
        Get-Input $name
        $got = (Get-FileHash -Algorithm SHA256 (Join-Path $Work $name)).Hash.ToLowerInvariant()
        if ($got -ne $hash) { throw "SHA-256 divergente: $name" }
        Write-Host "  $name"
    }

    Write-Section 'WiX 5.0.2 (.NET Framework)'
    foreach ($pkg in 'wixtoolset.sdk.5.0.2', 'wixtoolset.util.wixext.5.0.2') {
        $zip = Join-Path $Work "$pkg.zip"
        Copy-Item (Join-Path $Work "$pkg.nupkg") $zip
        Expand-Archive -Force $zip (Join-Path $Work $pkg)
    }
    $wix = Join-Path $Work 'wixtoolset.sdk.5.0.2\tools\net472\x64\wix.exe'
    $util = Join-Path $Work 'wixtoolset.util.wixext.5.0.2\wixext5\WixToolset.Util.wixext.dll'
    Invoke-Native $wix @('--version') | Out-Null
    $msi = Join-Path $Work "EveryDesk-Agent-$Version-x64.msi"
    $code = Invoke-Native $wix @('build', '-arch', 'x64', '-ext', $util,
        '-d', "AgentExe=$Work\everydesk-agent-win.exe", '-d', "UpdaterExe=$Work\everydesk-update.exe",
        '-o', $msi, (Join-Path $Work 'everydesk-agent.wxs'))
    Test-Check 'wix build' ($code -eq 0) "saída $code"
    if ($code -ne 0) { throw 'wix build falhou' }
    $code = Invoke-Native $wix @('msi', 'validate', $msi)
    Test-Check 'ICE (wix msi validate)' ($code -eq 0) "saída $code"
    Send-Output $msi

    Write-Section 'Instalação (msiexec /qn)'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
        '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$Work\install.log`"")
    Test-Check 'msiexec /i' ($p.ExitCode -eq 0) "saída $($p.ExitCode)"

    Write-Section 'Serviço EveryDeskAgent'
    Start-Sleep -Seconds 5
    $svc = Get-CimInstance Win32_Service -Filter "Name='EveryDeskAgent'"
    $svc | Format-List Name, DisplayName, State, StartMode, DelayedAutoStart, StartName, PathName | Out-Host
    Test-Check 'serviço registrado' ($null -ne $svc)
    Test-Check 'serviço rodando' ($svc.State -eq 'Running') "$($svc.State)"
    Test-Check 'conta virtual' ($svc.StartName -eq 'NT SERVICE\EveryDeskAgent') "$($svc.StartName)"
    Test-Check 'início automático atrasado' ($svc.StartMode -eq 'Auto' -and $svc.DelayedAutoStart) `
        "$($svc.StartMode), atrasado=$($svc.DelayedAutoStart)"
    # sc.exe sai traduzido (IRRESTRITO, REINICIAR...): a conferência usa o registro, que não muda com o idioma.
    foreach ($query in 'qsidtype', 'qprivs', 'qfailure') {
        Write-Host (Get-NativeOutput sc.exe @($query, 'EveryDeskAgent'))
    }
    $svcKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EveryDeskAgent'
    Test-Check 'SID do serviço irrestrito' ($svcKey.ServiceSidType -eq 1) "ServiceSidType=$($svcKey.ServiceSidType)"
    $granted = @($svcKey.RequiredPrivileges)
    Test-Check 'só SeChangeNotifyPrivilege' ($granted.Count -eq 1 -and $granted[0] -eq 'SeChangeNotifyPrivilege') `
        "$($granted -join ' ')"
    # FailureActions: cabeçalho de 5 DWORDs (o 4º é a quantidade) e pares (tipo, espera); tipo 1 = reiniciar.
    $actions = [byte[]]$svcKey.FailureActions
    $count = if ($actions) { [int][BitConverter]::ToUInt32($actions, 12) } else { 0 }
    $restarts = 0
    for ($i = 0; $i -lt $count; $i++) {
        if ([BitConverter]::ToUInt32($actions, 20 + 8 * $i) -eq 1) { $restarts++ }
    }
    Test-Check 'reinício em falha' ($restarts -ge 2) "$restarts de $count ações reiniciam"
    if ($svc.ProcessId) {
        $proc = Get-Process -IncludeUserName -Id $svc.ProcessId
        Test-Check 'processo com a conta do serviço' ($proc.UserName -eq 'NT SERVICE\EveryDeskAgent') "$($proc.UserName)"
    }

    Write-Section 'ACL da pasta de logs'
    $acl = Get-Acl $LogDir
    Write-Host $acl.Sddl
    Invoke-Native icacls.exe @($LogDir) | Out-Null
    $broad = $acl.Access | Where-Object { (Get-SidOf $_.IdentityReference) -in 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-3-0' }
    $svcRule = $acl.Access | Where-Object { (Get-SidOf $_.IdentityReference) -eq $ServiceSid }
    Test-Check 'herança de ProgramData cortada' $acl.AreAccessRulesProtected
    Test-Check 'Usuários, Autenticados, Todos e CREATOR OWNER sem acesso' ($null -eq $broad)
    Test-Check 'conta do serviço pode gravar' ($null -ne $svcRule) "$($svcRule.FileSystemRights)"

    Write-Section 'ACL de %ProgramData%\EveryDesk (update.toml e cache do atualizador)'
    $dataAcl = Get-Acl $DataDir
    Write-Host $dataAcl.Sddl
    $others = $dataAcl.Access | Where-Object { (Get-SidOf $_.IdentityReference) -notin 'S-1-5-18', 'S-1-5-32-544' }
    Test-Check 'herança cortada em ProgramData\EveryDesk' $dataAcl.AreAccessRulesProtected
    Test-Check 'só SYSTEM e Administradores em ProgramData\EveryDesk' ($null -eq $others) `
        "$(($others | ForEach-Object { $_.IdentityReference }) -join ', ')"

    Write-Section 'Heartbeat no log'
    $deadline = (Get-Date).AddSeconds(90)
    $hit = $null
    while (-not $hit -and (Get-Date) -lt $deadline) {
        $hit = Get-ChildItem $LogDir -Filter 'agent*.log' -ErrorAction SilentlyContinue |
            Select-String -SimpleMatch 'agent.heartbeat' | Select-Object -First 1
        if (-not $hit) { Start-Sleep -Seconds 3 }
    }
    Test-Check 'heartbeat gravado pelo serviço' ($null -ne $hit) "$($hit.Line)"
    $logFile = Get-ChildItem $LogDir -Filter 'agent*.log' | Select-Object -First 1
    if ($logFile) {
        Test-Check 'log criado pela conta do serviço' ((Get-Acl $logFile.FullName).Owner -eq 'NT SERVICE\EveryDeskAgent') `
            "$((Get-Acl $logFile.FullName).Owner)"
    }

    Write-Section 'Diagnóstico (administrador)'
    $agent = Join-Path $InstallDir 'everydesk-agent-win.exe'
    Invoke-Native $agent @('--version') | Out-Null
    $code = Invoke-Native $agent @('diagnose')
    Write-Host "diagnose: saída $code (1 = há achados de erro)"
    $report = (Get-NativeOutput $agent @('diagnose', '--json')) | ConvertFrom-Json
    Test-Check 'diagnose --json' ($null -ne $report.schema_version) `
        "schema $($report.schema_version); códigos: $(($report.findings | ForEach-Object { $_.code }) -join ' ')"
    $code = Invoke-Native $agent @('diagnose', '--user', 'labuser')
    Write-Host "diagnose --user labuser: saída $code"

    Write-Section 'Atualizador'
    $updater = Join-Path $InstallDir 'everydesk-update.exe'
    Invoke-Native $updater @('--version') | Out-Null
    $cfg = Join-Path $Work 'update.toml'
    @(
        'product = "everydesk-agent-win"',
        'channel = "stable"',
        'platform = "windows-x86_64"',
        'kind = "msi"',
        "manifest_url = `"$Base/manifest.json`"",
        "state_dir = '$Work\update-state'",
        "version_command = ['$agent', '--version']"
    ) | Set-Content -Encoding ascii $cfg
    $code = Invoke-Native $updater @('--config', $cfg, '--json', 'status')
    Test-Check 'everydesk-update status' ($code -eq 0) "saída $code"
    # Manifesto fora de HTTPS (e fora do loopback) tem de ser recusado antes de qualquer download.
    $code = Invoke-Native $updater @('--config', $cfg, 'check')
    Test-Check 'manifesto HTTP recusado' ($code -ne 0) "saída $code"

    Write-Section 'Microsoft Defender'
    $detections = Get-MpThreatDetection -ErrorAction SilentlyContinue |
        Where-Object { "$($_.Resources)" -match 'everydesk' }
    Test-Check 'sem detecções nos binários' ($null -eq $detections)

    Write-Section 'Desinstalação (msiexec /x /qn)'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
        '/x', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$Work\uninstall.log`"")
    Test-Check 'msiexec /x' ($p.ExitCode -eq 0) "saída $($p.ExitCode)"
    Test-Check 'serviço removido' ($null -eq (Get-Service EveryDeskAgent -ErrorAction SilentlyContinue))
    Test-Check 'Program Files limpo' (-not (Test-Path (Join-Path $env:ProgramFiles 'EveryDesk')))
    Test-Check 'ProgramData limpo' (-not (Test-Path $DataDir))
} catch {
    Write-Host "ERRO: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
    Test-Check 'roteiro sem exceção' $false $_.Exception.Message
} finally {
    $Checks | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $Work 'summary.json')
    Stop-Transcript | Out-Null
    foreach ($file in 'report.txt', 'summary.json', 'install.log', 'uninstall.log') {
        $path = Join-Path $Work $file
        if (Test-Path $path) {
            try { Send-Output $path } catch { Write-Host "falha ao enviar $file" }
        }
    }
    Set-Content -Encoding ascii (Join-Path $Work 'done.txt') 'done'
    Send-Output (Join-Path $Work 'done.txt')
}
