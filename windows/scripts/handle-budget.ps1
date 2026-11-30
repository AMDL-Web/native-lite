<#  handle-budget.ps1 - where the RSS/handle growth comes from.

    Three phases against one server: idle, host-only /status traffic, then guest
    work (/key).  Nothing is released afterwards, which is why wrapper-manager needs
    an RSS/handle ceiling rather than a leak fix in the wrapper.
#>
param([int]$Port = 12353, [string]$Tag = 'handles')
$ErrorActionPreference = 'Stop'
$root = 'C:\Users\LYJW\native-lite-test'
$msys = Join-Path $root 'toolchain\msys64'
$env:PATH = (Join-Path $msys 'ucrt64\bin') + ';' + (Join-Path $msys 'usr\bin') + ';' + $env:PATH
$runtime = Join-Path $root 'runtime'
$out = Join-Path $root ("out-$Tag.log"); $err = Join-Path $root ("err-$Tag.log")
$transcript = Join-Path $root ("transcript-$Tag.log")
foreach ($f in @($out,$err,$transcript)) { if (Test-Path $f) { Move-Item $f ($f + '.prev') -Force } }
Start-Transcript -Path $transcript | Out-Null
Get-Process native-lite-server -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force }
Start-Sleep -Seconds 2
$env:NATIVE_STATS_INTERVAL_MS = '60000'   # keep the stats thread out of the way
Remove-Item Env:\NATIVE_ROTATE_LEASE_MS -ErrorAction SilentlyContinue
$argList = @('--runtime-dir', $runtime, '--base-dir', (Join-Path $root 'session'), '--host', '127.0.0.1', '--port', "$Port")
$p = Start-Process -FilePath (Join-Path $runtime 'native-lite-server.exe') -ArgumentList $argList -WorkingDirectory $runtime -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
$deadline = (Get-Date).AddSeconds(180); $ready = $false
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Milliseconds 500
  try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri "http://127.0.0.1:$Port/status"; if ($r.StatusCode -eq 200) { $ready = $true; break } } catch { }
  if ($p.HasExited) { break }
}
Write-Output "ready=$ready pid=$($p.Id)"
if (-not $ready) { Get-Content $err -Tail 20; exit 1 }
function Snap([string]$label) {
  $p.Refresh()
  Write-Output ("SNAP {0} rssKb={1} handles={2} threads={3}" -f $label, [math]::Round($p.WorkingSet64/1KB,0), $p.HandleCount, $p.Threads.Count)
}
Snap 'start'
Write-Output '--- phase 1: idle 90 s (no requests) ---'
for ($i=1; $i -le 6; $i++) { Start-Sleep -Seconds 15; Snap ("idle+" + ($i*15) + "s") }
Write-Output '--- phase 2: 200 x /status (no guest work) ---'
$sw = [Diagnostics.Stopwatch]::StartNew()
for ($i=1; $i -le 200; $i++) { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Uri "http://127.0.0.1:$Port/status" | Out-Null } catch { } }
$sw.Stop(); Write-Output ("200 status requests in " + $sw.ElapsedMilliseconds + " ms")
Snap 'afterStatus'
Write-Output '--- phase 3: 30 x /key + 60 x /decrypt-sample (guest work) ---'
$sw = [Diagnostics.Stopwatch]::StartNew()
$uri = [uri]::EscapeDataString('skd://itunes.apple.com/p1494587610/c6')
for ($i=1; $i -le 30; $i++) { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri ("http://127.0.0.1:$Port/key?adamId=1720704575&uri=" + $uri) | Out-Null } catch { } }
$sw.Stop(); Write-Output ("30 key captures in " + $sw.ElapsedMilliseconds + " ms")
Snap 'afterKey'
Start-Sleep -Seconds 5
Snap 'afterKeySettle'
Write-Output '--- phase 4: idle again 60 s ---'
for ($i=1; $i -le 4; $i++) { Start-Sleep -Seconds 15; Snap ("idle2+" + ($i*15) + "s") }
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; Write-Output "stopped pid=$($p.Id)" }
Stop-Transcript | Out-Null
