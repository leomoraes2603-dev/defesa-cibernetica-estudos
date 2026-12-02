<#
.SYNOPSIS
    Auditoria defensiva de postura de endpoint e aplicacao opcional de egress filtering SMTP.

.DESCRIPTION
    Consulta o status dos perfis do Windows Defender Firewall e das protecoes do Microsoft Defender
    (tempo real, monitoramento comportamental, Tamper Protection e Controlled Folder Access).
    Opcionalmente, quando acionado com -AplicarBloqueioSmtp, cria uma regra de saida bloqueando
    conexoes SMTP diretas (portas TCP 25, 465 e 587) para estacoes comuns.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$AplicarBloqueioSmtp,
    [string]$NomeRegra = "Defesa - Bloqueio SMTP Direto Saida"
)

Write-Output "=== Auditoria: Windows Defender Firewall ==="
Get-NetFirewallProfile |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
    Format-Table -AutoSize

Write-Output "=== Auditoria: Microsoft Defender Status ==="
Get-MpComputerStatus |
    Select-Object RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected |
    Format-Table -AutoSize

Write-Output "=== Auditoria: Preferencias de Superficie e Pastas ==="
Get-MpPreference |
    Select-Object EnableControlledFolderAccess, PUAProtection |
    Format-Table -AutoSize

if ($AplicarBloqueioSmtp) {
    $alvo = "Regra de firewall '$NomeRegra' (Saida TCP 25, 465, 587)"
    if ($PSCmdlet.ShouldProcess($alvo, "Criar bloqueio preventivo de egress filtering")) {
        $existente = Get-NetFirewallRule -DisplayName $NomeRegra -ErrorAction SilentlyContinue
        if ($existente) {
            Write-Output "Regra ja existente: $NomeRegra"
        } else {
            New-NetFirewallRule `
                -DisplayName $NomeRegra `
                -Direction Outbound `
                -Protocol TCP `
                -RemotePort 25, 465, 587 `
                -Action Block `
                -Profile Domain, Private, Public | Out-Null
            Write-Output "Regra criada com sucesso: $NomeRegra"
        }
    }
}
