param(
    [ValidateSet('build', 'server', 'client')]
    [string]$Mode = 'build',
    [string]$Url = 'http://127.0.0.1:5080/',
    [string]$Data = 'data'
)

$ErrorActionPreference = 'Stop'

try {
    $dotnetCandidates = @()
    if ($env:USERPROFILE) {
        $dotnetCandidates += Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
    }
    $dotnetCommand = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($dotnetCommand) { $dotnetCandidates += $dotnetCommand.Source }

    $projectDotnet = $null
    foreach ($candidate in ($dotnetCandidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $candidate) {
            $installedSdks = & $candidate --list-sdks
            if ($installedSdks -match '^10\.') {
                $projectDotnet = $candidate
                break
            }
        }
    }
    if (-not $projectDotnet) {
        throw 'Для сборки требуется .NET SDK 10. Установите SDK и повторите запуск.'
    }

    Push-Location -LiteralPath $PSScriptRoot
    try {
        $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
        & $projectDotnet build CGCP.sln -c Release --nologo -m:1 -nodeReuse:false -p:RestoreDisableParallel=true -p:UseSharedCompilation=false
        if ($LASTEXITCODE -ne 0) { throw 'Сборка не выполнена.' }

        switch ($Mode) {
            'server' { & $projectDotnet 'src/bin/Release/net10.0/CGCP.dll' server $Url $Data }
            'client' { & $projectDotnet 'src/bin/Release/net10.0/CGCP.dll' client $Url }
        }
        $result = $LASTEXITCODE
    }
    finally { Pop-Location }
    exit $result
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
