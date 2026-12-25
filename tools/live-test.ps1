# Live check of a built engine against the real network and driver. Run elevated.
#
# Side effects: stops the installed GoodbyeDPI service for about a minute, runs
# dist\x86_64\goodbyedpi.exe from a temporary admin-owned folder, adds a temporary firewall
# rule, temporary firewall blocks on the DoH servers and a temporary service. Everything is
# undone in the finally block and the service is started again if it was running.
#
# Checks: starts quickly, opens blocked sites, DNS falls back fast while DoH is blocked and
# comes back by itself, DNS over TCP works; as a service it stops cleanly, fails at once with
# a wrong option and is restarted (or not) as the panel sets it.
param([string]$Log = "$env:TEMP\goodbyedpi-live-test.txt",
      [string]$Mode = '-9 --frag-by-sni',
      # Seconds per load phase: the engine only runs and the log says "HOLD <phase>", so that
      # split-probe.py (not elevated, kind "whole") can make many connections meanwhile.
      [int]$Hold = 0,
      # An engine built with -DRECSPLIT_NO_LIST: a phase in which it has to learn the hosts.
      [string]$LearnExe = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$dir = Join-Path $env:ProgramFiles 'GoodbyeDPI-livetest'
$exe = Join-Path $dir 'goodbyedpi.exe'
$out = Join-Path $dir 'out.txt'
$rule = 'GoodbyeDPI livetest'
$tsvc = 'GoodbyeDPILiveTest'   # an own-process service may have any name
$sc = "$env:SystemRoot\System32\sc.exe"
$doh = '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4'
$lines = New-Object System.Collections.Generic.List[string]
$failed = 0
function Add-Line($t) { $lines.Add("$(Get-Date -Format HH:mm:ss) $t"); $lines | Out-File $Log -Encoding utf8 }
function Test-Step($name, $ok, $detail) {
    if (-not $ok) { $script:failed++ }
    Add-Line ("{0} {1}: {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $detail)
}
function Read-Out { if (Test-Path $out) { $f = [IO.File]::Open($out, 'Open', 'Read', 'ReadWrite'); $r = New-Object IO.StreamReader $f; $t = $r.ReadToEnd(); $r.Dispose(); $t } else { '' } }
function Wait-Text($text, $sec) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $sec) { if ((Read-Out).Contains($text)) { return $sw.Elapsed.TotalSeconds }; Start-Sleep -Milliseconds 100 }
    return -1
}
function Resolve-Timed($name, [switch]$Tcp) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { $a = Resolve-DnsName $name -Type A -DnsOnly -TcpOnly:$Tcp -ErrorAction Stop | Where-Object IPAddress | Select-Object -First 1 -ExpandProperty IPAddress } catch { $a = $null }
    [pscustomobject]@{ Ip = $a; Sec = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
}
function Start-Engine { Start-Process $exe "$Mode --doh cloudflare,google --dns-verb" -WindowStyle Hidden -RedirectStandardOutput $out -PassThru }

$svc = Get-Service GoodbyeDPI -ErrorAction SilentlyContinue
$wasRunning = $svc -and $svc.Status -eq 'Running'
$p = $null
try {
    if ($wasRunning) { Stop-Service GoodbyeDPI; Start-Sleep 1 }
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item "$root\dist\x86_64\*" $dir -Force
    New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Any | Out-Null

    $p = Start-Engine
    $t = Wait-Text 'GoodbyeDPI is now running' 15
    Test-Step 'start' ($t -ge 0 -and $t -lt 6) "$([math]::Round($t,1)) s"
    ipconfig /flushdns | Out-Null
    $r = Resolve-Timed 'discord.com'
    Test-Step 'DNS over UDP' ($r.Ip -and $r.Ip -ne '195.175.254.2') "$($r.Ip) in $($r.Sec) s"
    $r = Resolve-Timed 'pastebin.com' -Tcp
    Test-Step 'DNS over TCP' ($r.Ip -and $r.Ip -ne '195.175.254.2') "$($r.Ip) in $($r.Sec) s"

    $sites = 'discord.com', 'gateway.discord.gg', 'cdn.discordapp.com', 'www.roblox.com', 'wattpad.com', 'pastebin.com', 'www.isbank.com.tr', 'www.turkiye.gov.tr'
    $jobs = foreach ($s in $sites) { foreach ($n in 1..3) {
        $f = Join-Path $dir "c-$s-$n.txt"
        [pscustomobject]@{ Site = $s; File = $f; P = Start-Process "$env:SystemRoot\System32\curl.exe" "-s -o NUL -m 10 -w %{http_code} https://$s/" -WindowStyle Hidden -RedirectStandardOutput $f -PassThru } } }
    $jobs | ForEach-Object { $_.P.WaitForExit(12000) | Out-Null }
    foreach ($g in $jobs | Group-Object Site) {
        $ok = @($g.Group | Where-Object { (Get-Content $_.File -Raw) -match '^[1-5]\d\d' }).Count
        Test-Step "site $($g.Name)" ($ok -ge 2) "$ok/3"
    }

    if ($Hold) {
        $p.Kill(); $p.WaitForExit()
        $phases = @(@('split', $exe, '--dns-verb'), @('off', $exe, '--no-tls-split'))
        if ($LearnExe) { $l = Join-Path $dir 'learn.exe'; Copy-Item $LearnExe $l; $phases += , @('learn', $l, '--dns-verb') }
        foreach ($h in $phases) {
            $o = Join-Path $dir "$($h[0]).txt"
            $p = Start-Process $h[1] "$Mode --doh cloudflare,google $($h[2])" -WindowStyle Hidden -RedirectStandardOutput $o -PassThru
            Start-Sleep 3; ipconfig /flushdns | Out-Null
            Add-Line "HOLD $($h[0])"
            Start-Sleep $Hold
            Test-Step "engine alive ($($h[0]))" (-not $p.HasExited) ''
            if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }
            Get-Content $o | Select-String 'TLS split:' | Select-Object -First 12 | ForEach-Object { Add-Line "  $_" }
        }
        $p = Start-Engine; [void](Wait-Text 'GoodbyeDPI is now running' 15)
    }

    # DoH blackholed: the first lookup may be slow, later ones must not be
    New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Block -RemoteAddress $doh -Profile Any | Out-Null
    Start-Sleep 1; ipconfig /flushdns | Out-Null
    $a = Resolve-Timed "a$(Get-Random).example.com"; $b = Resolve-Timed 'www.wikipedia.org'; $c = Resolve-Timed 'www.debian.org'
    Test-Step 'DoH blocked, first lookup' ($a.Sec -lt 5) "$($a.Sec) s"
    Test-Step 'DoH blocked, later lookups' ($b.Ip -and $c.Ip -and $b.Sec -lt 2 -and $c.Sec -lt 2) "$($b.Sec) s, $($c.Sec) s"
    Get-NetFirewallRule -DisplayName $rule | Where-Object Direction -eq Outbound | Remove-NetFirewallRule
    $sw = [Diagnostics.Stopwatch]::StartNew(); $back = $false
    while (-not $back -and $sw.Elapsed.TotalSeconds -lt 20) {
        Start-Sleep -Milliseconds 700
        $n = "r$(Get-Random).example.com"; Resolve-Timed $n | Out-Null
        $back = (Read-Out) -match "DoH: $([regex]::Escape($n)) -> https"
    }
    Test-Step 'DoH comes back by itself' $back "$([math]::Round($sw.Elapsed.TotalSeconds,1)) s"
    $p.Kill(); $p.WaitForExit()
    Copy-Item $out "$Log.engine.txt" -Force

    # DoH unreachable at startup, reachable later (Wi-Fi comes up after the service)
    New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Block -RemoteAddress $doh -Profile Any | Out-Null
    Remove-Item $out; $p = Start-Engine
    $t = Wait-Text 'GoodbyeDPI is now running' 15
    Test-Step 'start without DoH' ($t -ge 0 -and $t -lt 6) "$([math]::Round($t,1)) s"
    Get-NetFirewallRule -DisplayName $rule | Where-Object Direction -eq Outbound | Remove-NetFirewallRule
    $sw.Restart(); $back = $false
    while (-not $back -and $sw.Elapsed.TotalSeconds -lt 20) {
        Start-Sleep -Milliseconds 700
        $n = "s$(Get-Random).example.com"; Resolve-Timed $n | Out-Null
        $back = (Read-Out) -match "DoH: $([regex]::Escape($n)) -> https"
    }
    Test-Step 'DoH starts later by itself' $back "$([math]::Round($sw.Elapsed.TotalSeconds,1)) s"
    $p.Kill(); $p.WaitForExit()

    # as a service: clean stop
    $out = Join-Path $dir 'goodbyedpi.log'
    & $sc create $tsvc binPath= "\`"$exe\`" $Mode --doh cloudflare,google" start= demand | Out-Null
    & $sc failure $tsvc reset= 86400 actions= restart/2000/restart/2000/restart/2000 | Out-Null
    & $sc start $tsvc | Out-Null
    $t = Wait-Text 'GoodbyeDPI is now running' 15
    Test-Step 'service start' ($t -ge 0) "$([math]::Round($t,1)) s"
    & $sc stop $tsvc | Out-Null
    Start-Sleep 4
    Test-Step 'service stop' ((Get-Service $tsvc).Status -eq 'Stopped' -and -not (Read-Out).Contains('Error')) "$((Get-Service $tsvc).Status)"

    # a failing engine: stops at once, is restarted, and stays stopped without failure actions
    & $sc config $tsvc binPath= "\`"$exe\`" $Mode --doh nobody" | Out-Null
    & $sc start $tsvc | Out-Null
    Start-Sleep -Milliseconds 1500
    $first = (Get-Item $out).LastWriteTime
    Test-Step 'failed service' ((Get-Service $tsvc).Status -eq 'Stopped' -and (Read-Out).Contains('Error')) "$((Get-Service $tsvc).Status)"
    Start-Sleep 3
    Test-Step 'restarted by Windows' ((Get-Item $out).LastWriteTime -gt $first) ''
    # the panel's command line, quotes included (Installer.RestartOnCrash)
    cmd /c "`"$sc`" failure $tsvc reset= 0 actions= `"`"" | Out-Null
    Start-Sleep 3
    & $sc start $tsvc | Out-Null
    Start-Sleep -Milliseconds 1500
    $first = (Get-Item $out).LastWriteTime
    Start-Sleep 4
    Test-Step 'not restarted when turned off' ((Get-Item $out).LastWriteTime -eq $first -and (Get-Service $tsvc).Status -eq 'Stopped') ''
}
catch { Test-Step 'script' $false $_.Exception.Message }
finally {
    if ($p -and -not $p.HasExited) { $p.Kill(); $p.WaitForExit() }
    if (Get-Service $tsvc -ErrorAction SilentlyContinue) { & $sc stop $tsvc | Out-Null; Start-Sleep 1; & $sc delete $tsvc | Out-Null }
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    ipconfig /flushdns | Out-Null
    if ($wasRunning) { Start-Service GoodbyeDPI }
    Add-Line "service after the test: $((Get-Service GoodbyeDPI -ErrorAction SilentlyContinue).Status)"
    Add-Line "DONE failed=$failed"
}
exit $failed
