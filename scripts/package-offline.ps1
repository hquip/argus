# Builds an air-gapped release bundle: dist/argus-<version>-<target>-airgap.{zip,tar.gz}
[CmdletBinding()]
param(
    [string]$Target,      # Rust target (default: this machine)
    [string]$Binary,      # package an already built argus binary instead of building
    [string]$OsvDb,       # offline vulnerability database, stored as offline-osv/osv.db
    [string]$Cfr,         # CFR (or Vineflower) jar, stored as tools/cfr/cfr.jar
    [string]$Out          # output directory (default: dist)
)
$ErrorActionPreference = 'Stop'

function Invoke-Step([scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "failed ($LASTEXITCODE): $Command" }
}

function Resolve-Input([string]$Path) {
    if ($Path) { (Resolve-Path -LiteralPath $Path).Path }
}

$Binary = Resolve-Input $Binary
$OsvDb = Resolve-Input $OsvDb
$Cfr = Resolve-Input $Cfr
if ($Out) { $Out = (New-Item -ItemType Directory -Force $Out).FullName }

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $Out) { $Out = (New-Item -ItemType Directory -Force (Join-Path $root 'dist')).FullName }
    if (-not $Target) {
        $Target = (rustc -vV | Select-String '^host: ').Line.Substring(6)
    }
    $version = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"' | Select-Object -First 1).Matches.Groups[1].Value
    $exe = if ($Target -like '*windows*') { '.exe' } else { '' }

    if (-not $Binary) {
        Push-Location web
        try {
            Invoke-Step { npm ci }
            Invoke-Step { npm run build }
        }
        finally { Pop-Location }
        Invoke-Step { cargo build --release --locked -p argus --target $Target }
        $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
        $Binary = Join-Path $targetDir "$Target/release/argus$exe"
    }

    $name = "argus-$version-$Target-airgap"
    $stage = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    $bundle = Join-Path $stage $name
    try {
        foreach ($dir in 'offline-osv', 'tools/cfr', 'workspace') {
            New-Item -ItemType Directory -Force (Join-Path $bundle $dir) | Out-Null
        }
        Copy-Item -LiteralPath $Binary (Join-Path $bundle "argus$exe")
        Copy-Item scripts/offline/README.md $bundle
        if ($exe) {
            $lines = Get-Content scripts/offline/start-airgap.bat
            [IO.File]::WriteAllText((Join-Path $bundle 'start-airgap.bat'), ($lines -join "`r`n") + "`r`n")
        }
        else {
            Copy-Item scripts/offline/start-airgap.sh $bundle
            Invoke-Step { chmod 755 (Join-Path $bundle 'argus') (Join-Path $bundle 'start-airgap.sh') }
        }
        if ($OsvDb) { Copy-Item -LiteralPath $OsvDb (Join-Path $bundle 'offline-osv/osv.db') }
        else { Set-Content (Join-Path $bundle 'offline-osv/README.txt') 'Put the database from "argus osv sync --output osv.db" here.' }
        if ($Cfr) { Copy-Item -LiteralPath $Cfr (Join-Path $bundle 'tools/cfr/cfr.jar') }
        else { Set-Content (Join-Path $bundle 'tools/cfr/README.txt') 'Optional: put a CFR or Vineflower jar here as cfr.jar.' }
        Set-Content (Join-Path $bundle 'workspace/README.txt') 'Projects placed here can be scanned by local path.'

        $sums = Get-ChildItem $bundle -Recurse -File | ForEach-Object {
            $relative = $_.FullName.Substring($bundle.Length + 1).Replace('\', '/')
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $relative
        }
        [IO.File]::WriteAllText((Join-Path $bundle 'SHA256SUMS'), ($sums -join "`n") + "`n")

        if ($exe) {
            $archive = "$name.zip"
            Compress-Archive -Path $bundle -DestinationPath (Join-Path $Out $archive) -Force
        }
        else {
            $archive = "$name.tar.gz"
            Invoke-Step { tar -C $stage -czf (Join-Path $Out $archive) $name }
        }
        $hash = (Get-FileHash (Join-Path $Out $archive) -Algorithm SHA256).Hash.ToLower()
        [IO.File]::WriteAllText((Join-Path $Out "$archive.sha256"), "$hash  $archive`n")
        Write-Output (Join-Path $Out $archive)
    }
    finally {
        if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    }
}
finally { Pop-Location }
