\
# Collect Windows security baseline signals for endpoint posture reviews
$hostname = $env:COMPUTERNAME
$bitlocker = Get-BitLockerVolume -MountPoint "C:" | Select-Object -ExpandProperty ProtectionStatus
$mp = Get-MpComputerStatus
$result = [PSCustomObject]@{
    Hostname                   = $hostname
    Timestamp                  = Get-Date
    RealTimeProtectionEnabled  = $mp.RealTimeProtectionEnabled
    AntivirusEnabled           = $mp.AMServiceEnabled
    DefenderSignatureAgeDays   = $mp.AntivirusSignatureAge
    DeviceHealthy              = $mp.OnAccessProtectionEnabled
    BitLockerProtectionEnabled = if ($bitlocker -eq 1) { $true } else { $false }
    FirewallEnabled            = (Get-NetFirewallProfile | Where-Object {$_.Enabled -eq "True"}).Count -gt 0
}
$result | Export-Csv -Path ".\\windows_security_baseline.csv" -NoTypeInformation
Write-Host "Baseline collection complete."
