# CipherVault WP5 soak daily check.
#
# One run = one dated line in the soak log: fleet versions/health and,
# unless -SkipVaultStatus, this vault's sync/offsite state from
# `ciphervault status --json --watcher`. Read-only except for whatever
# opening the local store already does; the fleet calls are GETs.
# Nothing secret is recorded: versions, build SHAs, health values,
# counts, ages and an 8-hex head prefix only.
#
# Usage (from the vault directory):
#   powershell -ExecutionPolicy Bypass -File scripts\soak\daily-check.ps1
#   ... -VaultRoot D:\path\to\vault -LogFile D:\logs\soak.csv -SkipVaultStatus
#
# Exit code is nonzero when any operator is unhealthy, off the expected
# build, or the oldest offsite row exceeds one hour (the TUI red line).
param(
    [string]$VaultRoot = ".",
    [string]$LogFile = "$HOME\ciphervault-soak\soak-log.csv",
    [string[]]$Operators = @("op1", "op2", "op3"),
    [string]$ExpectedSha = "",
    [switch]$SkipVaultStatus
)

$ErrorActionPreference = "Continue"
$now = Get-Date
$row = [ordered]@{ date_utc = $now.ToUniversalTime().ToString("o") }
$problems = @()

foreach ($op in $Operators) {
    try {
        $health = Invoke-RestMethod "https://$op.cipherv.online/healthz" -TimeoutSec 20
        $info = Invoke-RestMethod "https://$op.cipherv.online/v1/info" -TimeoutSec 20
        $row["${op}_health"] = $health.status
        $row["${op}_version"] = $info.binary_version
        $row["${op}_sha"] = $info.build_sha
        $row["${op}_push_v2"] = [bool]($info.features -contains "push-v2")
        if ($health.status -ne "ready") { $problems += "$op not ready" }
        if ($ExpectedSha -and $info.build_sha -ne $ExpectedSha) {
            $problems += "$op build $($info.build_sha) != expected $ExpectedSha"
        }
        if (-not $row["${op}_push_v2"]) { $problems += "$op does not advertise push-v2" }
    } catch {
        $row["${op}_health"] = "unreachable"
        $problems += "$op unreachable"
    }
}

if (-not $SkipVaultStatus) {
    Push-Location $VaultRoot
    try {
        $statusText = & ciphervault status --json --watcher 2>$null
        if ($LASTEXITCODE -ne 0) { throw "status exit $LASTEXITCODE" }
        $status = ($statusText -join "`n") | ConvertFrom-Json
        $row["active_head8"] = ([string]$status.active_head_hex).Substring(0, [Math]::Min(8, ([string]$status.active_head_hex).Length))
        # Pick any offsite counters the status payload exposes, by name,
        # so this keeps working as fields are added.
        function Find-Fields($node, $prefix) {
            if ($node -is [System.Management.Automation.PSCustomObject]) {
                foreach ($prop in $node.PSObject.Properties) {
                    $key = if ($prefix) { "$prefix.$($prop.Name)" } else { $prop.Name }
                    if ($prop.Name -match "offsite" -and $prop.Value -isnot [System.Management.Automation.PSCustomObject]) {
                        $row[$key] = $prop.Value
                    }
                    Find-Fields $prop.Value $key
                }
            }
        }
        Find-Fields $status ""
        $verify = $status.watcher_health.remote_verification
        if ($null -ne $verify) {
            $row["head_verified"] = [bool]$verify.head_verified
            $row["verified_replicas"] = $verify.verified_replicas
        }
        $oldest = $row.Keys | Where-Object { $_ -match "offsite.*oldest" } | Select-Object -First 1
        if ($oldest -and $row[$oldest]) {
            try {
                $ageMin = [math]::Round(($now.ToUniversalTime() - [DateTimeOffset]::FromUnixTimeSeconds([int64]$row[$oldest]).UtcDateTime).TotalMinutes, 1)
                $row["offsite_oldest_age_min"] = $ageMin
                if ($ageMin -gt 60) { $problems += "offsite backlog older than 1h ($ageMin min)" }
            } catch {}
        }
    } catch {
        $problems += "vault status failed: $($_.Exception.Message)"
    } finally {
        Pop-Location
    }
}

$row["verdict"] = if ($problems.Count -eq 0) { "OK" } else { "ATTENTION" }
$row["problems"] = $problems -join "; "

$logDir = Split-Path $LogFile
if ($logDir) { New-Item -ItemType Directory -Force $logDir | Out-Null }
$line = [PSCustomObject]$row | ConvertTo-Csv -NoTypeInformation
if (Test-Path $LogFile) {
    # Append without repeating the header; columns must stay stable, so
    # new fields only appear from the day the status payload grows them.
    $line | Select-Object -Skip 1 | Add-Content $LogFile
} else {
    $line | Set-Content $LogFile
}

Write-Output ("{0} verdict={1}" -f $row["date_utc"], $row["verdict"])
foreach ($op in $Operators) {
    Write-Output ("  {0}: health={1} version={2} sha={3} push_v2={4}" -f $op, $row["${op}_health"], $row["${op}_version"], $row["${op}_sha"], $row["${op}_push_v2"])
}
if ($row["offsite_oldest_age_min"]) {
    Write-Output ("  offsite oldest age: {0} min" -f $row["offsite_oldest_age_min"])
}
foreach ($p in $problems) { Write-Output "  PROBLEM: $p" }
Write-Output "logged to $LogFile"
if ($problems.Count -gt 0) { exit 1 }
