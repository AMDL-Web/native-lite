<#  soak-windows.ps1 - M6 soak driver for the Windows backend.

    Starts the server with the lease-rotation and stats knobs, waits for GET /status,
    then runs windows/groundtruth -soak against it and prints the process/wall-clock
    numbers the docs quote.  Everything it writes stays under C:\Users\LYJW\native-lite-test.

    Example (32 minutes, a forced lease rotation every 5 minutes):
      powershell -ExecutionPolicy Bypass -File soak-windows.ps1 -Seconds 1900 -RotateMs 300000
#>
param(
  [int]$Port = 12346,
  [int]$Seconds = 1900,
  [string]$Songs = '1720704575,535824738',
  [string]$Tag = 'soak',
  [int]$SleepMs = 1500,
  [int]$RotateMs = 0,
  [int]$StatsMs = 20000
)
$ErrorActionPreference = 'Stop'
$root = 'C:\Users\LYJW\native-lite-test'
$msys = Join-Path $root 'toolchain\msys64'
$env:PATH = (Join-Path $msys 'ucrt64\bin') + ';' + (Join-Path $msys 'usr\bin') + ';' + $env:PATH
$runtime = Join-Path $root 'runtime'
$out = Join-Path $root ("out-$Tag.log")
$err = Join-Path $root ("err-$Tag.log")
$transcript = Join-Path $root ("transcript-$Tag.log")
if (Test-Path $transcript) { Move-Item $transcript ($transcript + '.prev') -Force }
Start-Transcript -Path $transcript | Out-Null
foreach ($f in @($out, $err)) { if (Test-Path $f) { Move-Item $f ($f + '.prev') -Force } }

# one live session per account: stop anything already serving this account
Get-Process native-lite-server -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force }
Start-Sleep -Seconds 2

$env:NATIVE_STATS_INTERVAL_MS = "$StatsMs"
if ($RotateMs -gt 0) { $env:NATIVE_ROTATE_LEASE_MS = "$RotateMs" } else { Remove-Item Env:\NATIVE_ROTATE_LEASE_MS -ErrorAction SilentlyContinue }

$argList = @('--runtime-dir', $runtime, '--base-dir', (Join-Path $root 'session'), '--host', '127.0.0.1', '--port', "$Port")
$startWall = Get-Date
$p = Start-Process -FilePath (Join-Path $runtime 'native-lite-server.exe') -ArgumentList $argList -WorkingDirectory $runtime -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
$ready = $false
$deadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Milliseconds 500
  try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri "http://127.0.0.1:$Port/status"; if ($r.StatusCode -eq 200) { $ready = $true; break } } catch { }
  if ($p.HasExited) { break }
}
$startupSeconds = [math]::Round(((Get-Date) - $startWall).TotalSeconds, 2)
Write-Output "ready=$ready startupSeconds=$startupSeconds pid=$($p.Id) rotateMs=$RotateMs"
if (-not $ready) {
  if (Test-Path $err) { Get-Content $err -Tail 20 }
  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
  exit 1
}
$p.Refresh()
$rssStart = [math]::Round($p.WorkingSet64 / 1KB, 0)
$handlesStart = $p.HandleCount
$cpuStart = $p.TotalProcessorTime.TotalSeconds
$soakStart = Get-Date
$exe = Join-Path $root 'verifygo-win-nlverify.exe'
$work = Join-Path $root "probes\soak-$Tag"
$soakOut = Join-Path $root ("soak-$Tag.jsonl")
if (Test-Path $soakOut) { Move-Item $soakOut ($soakOut + '.prev') -Force }
& $exe -base "http://127.0.0.1:$Port" -work $work -soak $Seconds -soaksongs $Songs -soaksleep $SleepMs -soakbatch 3 |
  ForEach-Object { $line = "$_"; Add-Content -Path $soakOut -Value $line -Encoding ascii; $line }
$soakRc = $LASTEXITCODE
$soakWall = [math]::Round(((Get-Date) - $soakStart).TotalSeconds, 1)
$alive = -not $p.HasExited
if ($alive) {
  $p.Refresh()
  $rssEnd = [math]::Round($p.WorkingSet64 / 1KB, 0)
  $handlesEnd = $p.HandleCount
  $rssPeak = [math]::Round($p.PeakWorkingSet64 / 1KB, 0)
  $cpuEnd = $p.TotalProcessorTime.TotalSeconds
  $threads = $p.Threads.Count
  $exitCode = $null
} else {
  $rssEnd = $null; $handlesEnd = $null; $rssPeak = $null; $cpuEnd = $null; $threads = $null
  $exitCode = $p.ExitCode
}
Write-Output ("SOAK rc={0} wallSeconds={1} alive={2} exitCode={3}" -f $soakRc, $soakWall, $alive, $exitCode)
Write-Output ("RSS startKb={0} endKb={1} peakKb={2} handlesStart={3} handlesEnd={4} threads={5}" -f $rssStart, $rssEnd, $rssPeak, $handlesStart, $handlesEnd, $threads)
if ($null -ne $cpuEnd) {
  $cpuSeconds = [math]::Round($cpuEnd - $cpuStart, 2)
  $cpuPct = [math]::Round(100.0 * $cpuSeconds / $soakWall, 2)
  Write-Output ("CPU seconds={0} percentOfWall={1}" -f $cpuSeconds, $cpuPct)
}
if ($alive) { Stop-Process -Id $p.Id -Force; Write-Output "stopped pid=$($p.Id)" }
if (Test-Path $err) {
  $log = Get-Content $err
  Write-Output ("LOG forcedRotations={0} refreshOk={1} refreshFail={2} guardAborts={3} deferrals={4} retries={5}" -f `
    (($log | Select-String -SimpleMatch 'forcing a lease rotation').Count), `
    (($log | Select-String -SimpleMatch 'REFRESH_SUCCESS').Count), `
    (($log | Select-String -SimpleMatch 'REFRESH_FAILED').Count), `
    (($log | Select-String -SimpleMatch 'guest abort() intercepted').Count), `
    (($log | Select-String -SimpleMatch 'deferred: lease recovery in progress').Count), `
    (($log | Select-String -SimpleMatch 'retried after lease recovery').Count))
  Get-Content $err -Tail 8
}
Stop-Transcript | Out-Null
