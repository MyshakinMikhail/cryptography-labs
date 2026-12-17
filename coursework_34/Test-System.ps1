#requires -Version 7.0
param([string]$SamplePath, [string]$ResultsDirectory)
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = $OutputEncoding
$runDir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($runDir)
if (!$ResultsDirectory) { $ResultsDirectory = $runDir }
[void][IO.Directory]::CreateDirectory($ResultsDirectory)
if (!$SamplePath) {
    $SamplePath = Join-Path $runDir 'sample.txt'
    [IO.File]::WriteAllText($SamplePath, "Контрольный пример МАИ", $OutputEncoding)
}
$SamplePath = (Resolve-Path -LiteralPath $SamplePath).Path
$oldHome = $env:VAULT_HOME
$oldPort = $env:VAULT_PORT
$env:VAULT_HOME = Join-Path $runDir 'server'
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$env:VAULT_PORT = [string]$listener.LocalEndpoint.Port
$listener.Stop()
$bin = 'bin/Release/net10.0'
$clientDll = Join-Path $PSScriptRoot "Client/$bin/Client.dll"
$testDll = Join-Path $PSScriptRoot "Tests/$bin/Tests.dll"
$serverDll = Join-Path $PSScriptRoot "Server/$bin/Server.dll"
$pass = [guid]::NewGuid().ToString('N')
$keyFile = Join-Path $runDir 'demo.key'
$wrongKey = Join-Path $runDir 'wrong.key'
[IO.File]::WriteAllBytes($wrongKey, [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
function Start-Vault {
    $proc = Start-Process dotnet -ArgumentList ('"' + $serverDll + '"') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runDir 'server.out') -RedirectStandardError (Join-Path $runDir 'server.err')
    try {
        for ($i=0; $i -lt 100; $i++) {
            if ($proc.HasExited) { throw (Get-Content (Join-Path $runDir 'server.err') -Raw) }
            $tcp = [Net.Sockets.TcpClient]::new()
            try { $tcp.Connect('localhost', [int]$env:VAULT_PORT); return $proc }
            catch [Net.Sockets.SocketException] { Start-Sleep -Milliseconds 100 }
            finally { $tcp.Dispose() }
        }
        throw 'Сервер не запустился вовремя.'
    } catch { if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }; throw }
}
function Run-Client([string[]]$Lines, [string]$Log) {
    $result = (($Lines -join [Environment]::NewLine) | & dotnet $clientDll) -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) { throw "Ошибка запуска клиента: $LASTEXITCODE" }
    [IO.File]::WriteAllText((Join-Path $ResultsDirectory $Log), $result, $OutputEncoding)
    return $result
}
function Assert-Check([bool]$Value, [string]$Label) {
    if (!$Value) { throw "FAIL $Label" }; Write-Output "PASS $Label"
}
try {
    & dotnet build (Join-Path $PSScriptRoot 'Vault.slnx') -c Release
    if ($LASTEXITCODE) { throw 'Сборка не прошла.' }
    & dotnet $testDll
    if ($LASTEXITCODE) { throw 'Ошибка модульных испытаний.' }
    $proc = Start-Vault
    & dotnet $testDll --api "https://localhost:$env:VAULT_PORT" (Join-Path $env:VAULT_HOME 'localhost.cer')
    if ($LASTEXITCODE) { throw 'Ошибка испытаний API.' }

    $cases = @(
        @{ Name = 'rc6-cbc'; Cipher = '1'; Mode = '1' },
        @{ Name = 'rc6-ctr'; Cipher = '1'; Mode = '2' },
        @{ Name = 'serpent-cbc'; Cipher = '2'; Mode = '1' },
        @{ Name = 'serpent-ctr'; Cipher = '2'; Mode = '2' }
    )
    $upload = @('1','student',$pass,'2','student',$pass)
    foreach ($case in $cases) {
        $upload += @('2',$SamplePath,('/docs/' + $case.Name + '.pdf'),$case.Cipher,$case.Mode,$keyFile)
        if ($case -eq $cases[0]) { $upload += 'да' }
    }
    $log = Run-Client ($upload + @('1','0')) 'upload.txt'
    Assert-Check ([regex]::Matches($log, 'Файл загружен\.').Count -eq $cases.Count) 'CLI all four uploads'
    $proc.Kill(); $proc.WaitForExit(); $proc = $null
    $proc = Start-Vault
    $bad = Join-Path $runDir 'bad-output'
    $download = @('2','student',$pass,'3','1',$wrongKey,$bad)
    for ($i = 0; $i -lt $cases.Count; $i++) {
        $target = Join-Path $runDir ('restored-' + $cases[$i].Name)
        $download += @('3',[string]($i + 1),$keyFile,$target)
    }
    foreach ($case in $cases) { $download += @('4','1','да') }
    $log = Run-Client ($download + @('1','0')) 'download.txt'
    Assert-Check ($log.Contains('Неверный ключ') -and !(Test-Path -LiteralPath $bad)) 'CLI wrong key leaves no file'
    $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $SamplePath).Hash
    foreach ($case in $cases) {
        $target = Join-Path $runDir ('restored-' + $case.Name)
        Assert-Check ((Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -eq $digest) "CLI $($case.Name) restored after restart"
    }
    Assert-Check ($log.Contains('Хранилище пусто.')) 'CLI delete and empty list'
    $proc.Kill(); $proc.WaitForExit(); $proc = $null
    $log = Run-Client @('2','student',$pass,'0') 'offline.txt'
    Assert-Check ($log.Contains('Нет связи с сервером')) 'CLI offline handling'
    Write-Output "SHA256 $digest"
    Write-Output "Logs: $ResultsDirectory"
}
finally {
    if ($proc -and !$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
    $env:VAULT_HOME = $oldHome
    $env:VAULT_PORT = $oldPort
}
