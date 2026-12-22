# Only for disposable GitHub-hosted Windows runners.
param([Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $dir | Out-Null
$cert = $null
$root = $null
try {
    if ($env:RELEASE_BUILD -eq 'true') {
        if (!$env:SIGNING_PASSWORD -or !$env:SIGNING_PFX -or $env:SIGNING_PIN -notmatch '^[a-f0-9]{64}$') {
            throw 'Configure windows-signing first (docs/windows-signing.md)'
        }
        $file = Join-Path $dir 'sign.pfx'
        [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($env:SIGNING_PFX))
        $password = ConvertTo-SecureString $env:SIGNING_PASSWORD -AsPlainText -Force
        $cert = Import-PfxCertificate -FilePath $file -Password $password -CertStoreLocation Cert:\CurrentUser\My
        Remove-Item $file
        if ($cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ne $env:SIGNING_PIN) {
            throw 'Unexpected signer'
        }
    } elseif ($env:RELEASE_BUILD -eq 'false' -and ($env:GITHUB_EVENT_NAME -eq 'pull_request' -or $env:GITHUB_REF -ne 'refs/heads/main' -or $env:GITHUB_REPOSITORY -ne 'jaqb76/CMDB')) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Disposable CI test' -CertStoreLocation Cert:\CurrentUser\My
    } else { throw 'Invalid release context' }
    $env:SIGNING_PFX = $null
    $env:SIGNING_PASSWORD = $null
    if (!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date)) { throw 'Invalid signing credential' }
    $cer = Join-Path $dir 'sign.cer'
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    $target = "Cert:\LocalMachine\Root\$($cert.Thumbprint)"
    if (!(Test-Path $target)) {
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        $root = $target
    }
    $out = Join-Path $PSScriptRoot '../dist/unified'
    & "$PSScriptRoot/build-agent.ps1" -OutputDir $out -Installer -SignCertThumbprint $cert.Thumbprint
    foreach ($name in @('cmdb-agent.exe', "CMDB-Agent-Setup-$Version.exe")) {
        $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $out $name)
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or !$sig.TimeStamperCertificate) {
            throw "Authenticode verification failed for $name ($($sig.Status))"
        }
        Write-Host "Verified $name $($cert.Thumbprint)"
    }
} finally {
    if ($root) { Remove-Item -LiteralPath $root }
    if ($cert) { Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey }
    Remove-Item -LiteralPath $dir -Recurse -Force
}
