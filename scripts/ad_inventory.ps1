# Inventory Windows / AD host: OS build, hotfixes, AD roles and domain info.
# Run locally on a DC/member server or via Invoke-Command:
#   Invoke-Command -ComputerName DC01 -FilePath .\ad_inventory.ps1
# Then compare the build / latest hotfix with MSRC advisories for each CVE
# (docs/cves/<CVE>.md, field NVD / MSRC link).
$ErrorActionPreference = 'Continue'

$os = Get-CimInstance Win32_OperatingSystem
$hotfixes = Get-HotFix | Sort-Object InstalledOn -Descending
$latest = $hotfixes | Select-Object -First 1

Write-Host '=== Windows / AD inventory ==='
[pscustomobject]@{
  Host             = $env:COMPUTERNAME
  OS               = $os.Caption
  Version          = $os.Version
  Build            = $os.BuildNumber
  LastBoot         = $os.LastBootUpTime
  LatestHotFix     = if ($latest) { $latest.HotFixID } else { 'n/a' }
  LatestHotFixDate = if ($latest) { $latest.InstalledOn } else { 'n/a' }
} | Format-List

Write-Host '=== Last 20 hotfixes / cumulative updates ==='
$hotfixes | Select-Object -First 20 HotFixID, Description, InstalledOn |
  Format-Table -AutoSize

Write-Host '=== Installed AD-related Windows features/roles ==='
try {
  Get-WindowsFeature -Name AD-Domain-Services, ADCS-Cert-Authority, ADCS-Web-Enrollment,
    ADFS-Federation, DNS, DHCP, Web-Server -ErrorAction Stop |
    Where-Object Installed | Select-Object Name, DisplayName | Format-Table -AutoSize
} catch { Write-Host "Get-WindowsFeature unavailable: $_" }

Write-Host '=== Active Directory domain / DC info ==='
try {
  Import-Module ActiveDirectory -ErrorAction Stop
  Get-ADDomain | Select-Object Name, DNSRoot, DomainMode, PDCEmulator, DistinguishedName |
    Format-List
  Get-ADDomainController -Filter * |
    Select-Object Name, IPv4Address, OperatingSystem, OperatingSystemVersion, Site |
    Format-Table -AutoSize
} catch { Write-Host "ActiveDirectory module unavailable or host is not domain-joined: $_" }

Write-Host '=== Auth / hardening settings (sample) ==='
$reg = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
try {
  Get-ItemProperty $reg -ErrorAction Stop |
    Select-Object LmCompatibilityLevel, NoLmHash, RestrictAnonymous, RestrictAnonymousSAM |
    Format-List
} catch { Write-Host "LSA registry read failed: $_" }

try {
  $ds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
  Get-ItemProperty $ds -ErrorAction Stop |
    Select-Object 'LDAPServerIntegrity', 'ds heuristic' -ErrorAction SilentlyContinue |
    Format-List
} catch { Write-Host "NTDS parameters unavailable (not a DC?): $_" }

Write-Host ''
Write-Host 'Next: for each CVE in docs/CATALOG.md open docs/cves/<CVE>.md,'
Write-Host 'verify the fixed build/update in MSRC advisory and install the latest CU.'
