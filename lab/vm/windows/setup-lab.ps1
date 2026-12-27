# Contas de teste da VM Windows (roda no passo specialize, como SYSTEM). Lê as senhas aleatórias que
# windows-new.sh gravou na mesma mídia; grupos por SID porque os nomes mudam com o idioma do Windows.
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
function Read-Secret($name) {
    ConvertTo-SecureString (Get-Content -Raw (Join-Path $dir $name)).Trim() -AsPlainText -Force
}
New-LocalUser -Name labadmin -Password (Read-Secret 'labadmin.txt') -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member labadmin
New-LocalUser -Name labuser -Password (Read-Secret 'labuser.txt') -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member labuser
# Usuários da área de trabalho remota: o cenário comum de quem acessa sem ser administrador (T-141).
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member labuser
