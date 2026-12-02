[CmdletBinding(SupportsShouldProcess=$true)]
param()

$ErrorActionPreference = 'Stop'

$recPath = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'MiniACS\recovery.json'
if (-not (Test-Path -LiteralPath $recPath)) {
    Write-Host "No pending recovery file found at $recPath."
    exit 0
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Administrator privileges are required to restore network adapter and firewall settings.'
    exit 1
}

$st = Get-Content -LiteralPath $recPath -Raw | ConvertFrom-Json
Write-Host "Recovery state found for adapter '$($st.adapter_name)' (saved $($st.timestamp))"

foreach ($rule in @($st.firewall_rules)) {
    if ($rule) {
        if ($PSCmdlet.ShouldProcess($rule, 'Delete temporary MiniACS firewall rule')) {
            & netsh advfirewall firewall delete rule "name=$rule"
        }
    }
}

if ($st.adapter_name) {
    if ($st.original_dhcp_enabled) {
        if ($PSCmdlet.ShouldProcess($st.adapter_name, 'Restore DHCP IPv4 configuration')) {
            & netsh interface ipv4 set address "name=$($st.adapter_name)" source=dhcp
        }
    } elseif ($st.original_ipv4 -and $st.original_ipv4.Count -gt 0) {
        for ($i = 0; $i -lt $st.original_ipv4.Count; $i++) {
            $parts = $st.original_ipv4[$i] -split '/'
            $ip = $parts[0]
            $bits = [int]$parts[1]
            $maskInt = if ($bits -gt 0) { [uint32]::MaxValue -shl (32 - $bits) } else { [uint32]0 }
            $bytes = [BitConverter]::GetBytes([uint32]$maskInt)
            [Array]::Reverse($bytes)
            $mask = ($bytes | ForEach-Object { $_.ToString() }) -join '.'
            if ($i -eq 0) {
                $gwArgs = @()
                if ($st.original_gateways -and $st.original_gateways.Count -gt 0) {
                    $gwArgs = @($st.original_gateways[0])
                }
                if ($PSCmdlet.ShouldProcess($st.adapter_name, "Restore static IP $ip/$mask")) {
                    & netsh interface ipv4 set address "name=$($st.adapter_name)" static $ip $mask @gwArgs
                }
            } else {
                if ($PSCmdlet.ShouldProcess($st.adapter_name, "Add secondary static IP $ip/$mask")) {
                    & netsh interface ipv4 add address "name=$($st.adapter_name)" $ip $mask
                }
            }
        }
    }
}

if ($PSCmdlet.ShouldProcess($recPath, 'Remove recovery.json')) {
    Remove-Item -LiteralPath $recPath -Force
}
Write-Host 'Network recovery completed.'
