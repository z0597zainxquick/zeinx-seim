# ZEINX Windows agent. Run as Administrator. Ctrl+C stops it.
param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Key,
    [int]$Port = 8001
)
# Audit logon success and failure (GUID works on any Windows language)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null

$ids = "EventID=4624 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=1102"
$hmac = New-Object System.Security.Cryptography.HMACSHA256
$hmac.Key = [Text.Encoding]::UTF8.GetBytes($Key)

function Get-Newest {
    $e = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
    return [long]$e.RecordId
}

function Convert-Event($ev) {
    $xml = [xml]$ev.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = $n.'#text' } }
    $user = $d['TargetUserName']; $type = $null
    switch ($ev.Id) {
        4625 { $type = 'win_failed_login' }
        4624 {
            if (@('2','3','7','10','11') -contains $d['LogonType'] -and $user -notmatch '\$$|^SYSTEM$|^ANONYMOUS LOGON$|^DWM-|^UMFD-') {
                $type = 'win_accepted_login'
            }
        }
        4720 { $type = 'win_user_created' }
        4732 { if ($d['TargetSid'] -eq 'S-1-5-32-544') { $type = 'win_admin_added'; $user = $d['MemberSid'] } }
        1102 { $type = 'win_log_cleared'; $user = $xml.Event.UserData.LogFileCleared.SubjectUserName }
    }
    if (-not $type) { return $null }
    return @{ type = $type; user = $user; ip = $d['IpAddress']
              message = "EventID=$($ev.Id) user=$user ip=$($d['IpAddress']) logontype=$($d['LogonType'])" }
}

function Send-Batch($events) {
    $body = [Text.Encoding]::UTF8.GetBytes((@{ events = @($events) } | ConvertTo-Json -Depth 4 -Compress))
    $stamp = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $signed = [byte[]]([Text.Encoding]::UTF8.GetBytes("$stamp`n") + $body)
    $sig = -join ($hmac.ComputeHash($signed) | ForEach-Object { $_.ToString('x2') })
    Invoke-RestMethod -Uri "http://${Server}:$Port/ingest" -Method Post -Body $body -TimeoutSec 10 `
        -ContentType 'application/json' -Headers @{ 'X-Agent' = $Name; 'X-Timestamp' = $stamp; 'X-Signature' = $sig } | Out-Null
}

try { $last = Get-Newest } catch { Write-Host "Cannot read the Security log. Run PowerShell as Administrator."; exit 1 }
Write-Host "ZEINX agent '$Name' -> ${Server}:$Port"
while ($true) {
    try {
        if ((Get-Newest) -lt $last) { $last = 0 }   # the log was cleared
        $found = @(Get-WinEvent -LogName Security -FilterXPath "*[System[($ids) and EventRecordID>$last]]" `
                   -Oldest -MaxEvents 200 -ErrorAction SilentlyContinue)
        $batch = @($found | ForEach-Object { Convert-Event $_ } | Where-Object { $_ })
        Send-Batch $batch    # an empty batch is the heartbeat
        if ($found.Count) { $last = [long]$found[-1].RecordId }
        if ($batch.Count) { Write-Host "$(Get-Date -Format T) sent $($batch.Count) event(s)" }
    } catch {
        Write-Host "$(Get-Date -Format T) not sent, will retry: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds 10
}
