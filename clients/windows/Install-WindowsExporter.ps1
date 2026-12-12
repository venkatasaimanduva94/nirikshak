<#
.SYNOPSIS
  Install-WindowsExporter.ps1 - GPO computer startup script (Nirikshak).
  Installs windows_exporter so the log server (Prometheus + Grafana) can read
  CPU, memory, disk and network from every Windows PC and server.

.PARAMETER Collector
  IP address of the log server. It is the only address allowed to read TCP 9182.

.PARAMETER Share
  UNC folder holding the windows_exporter MSI, e.g. \\corp.example.com\NETLOGON\windows_exporter

.NOTES
  ONE-TIME SETUP (on a domain controller, as a domain admin)
  1. Download the MSI once into NETLOGON (DCs replicate it to each other):
       $v = "0.32.0"
       $d = "\\<your-domain>\NETLOGON\windows_exporter"
       New-Item -ItemType Directory -Force $d | Out-Null
       Invoke-WebRequest "https://github.com/prometheus-community/windows_exporter/releases/download/v$v/windows_exporter-$v-amd64.msi" -OutFile "$d\windows_exporter-$v-amd64.msi"
       Copy-Item .\Install-WindowsExporter.ps1 $d\
  2. Group Policy Management -> new GPO "Monitoring - windows_exporter",
     linked to the OUs holding the workstations, member servers and DCs:
       Computer Configuration > Policies > Windows Settings > Scripts > Startup
       > Scripts tab (not the PowerShell tab, so execution policy cannot block it) > Add:
           Script name:       powershell.exe
           Script parameters: -NoProfile -ExecutionPolicy Bypass -File \\<your-domain>\NETLOGON\windows_exporter\Install-WindowsExporter.ps1 -Collector <log-server-ip> -Share \\<your-domain>\NETLOGON\windows_exporter
  3. Machines install it at their next restart (or run the script once by hand
     as administrator). Grafana shows them within 15 minutes.

  What it does: installs or upgrades only when the version differs, opens TCP
  9182 in Windows Firewall to the collector IP only, logs to
  C:\Windows\Temp\windows_exporter-install.log. Safe to run on every boot.
#>
param(
    [Parameter(Mandatory = $true)][string]$Collector,
    [Parameter(Mandatory = $true)][string]$Share,
    [string]$Version = "0.32.0"
)

$Msi      = Join-Path $Share "windows_exporter-$Version-amd64.msi"
$Log      = "C:\Windows\Temp\windows_exporter-install.log"

function Write-Log($m) { "$(Get-Date -Format s)  $m" | Add-Content -Path $Log }

$installed = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
                              "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" `
                              -ErrorAction SilentlyContinue |
             Where-Object { $_.DisplayName -like "windows_exporter*" } | Select-Object -First 1

if ($installed -and $installed.DisplayVersion -like "$Version*") {
    $svc = Get-Service windows_exporter -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Running") {
        Start-Service windows_exporter -ErrorAction SilentlyContinue
        Write-Log "service was $($svc.Status) - started"
    }
    exit 0
}

if (-not (Test-Path $Msi)) {
    Write-Log "MSI not found: $Msi"
    exit 1
}

$msiArgs = "/i `"$Msi`" /qn /norestart ADDLOCAL=FirewallException REMOTE_ADDR=$Collector " +
        "/l*v `"C:\Windows\Temp\windows_exporter-msi.log`""
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
Write-Log "install $Version (was: $($installed.DisplayVersion)) - msiexec exit $($p.ExitCode)"
exit $p.ExitCode
