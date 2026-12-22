# Run once in PowerShell 7 on a trusted Windows PC with an authenticated admin gh session.
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
$repo = 'jaqb76/CMDB'
$environment = 'windows-signing'
$api = "repos/$repo/environments/$environment"
$existing = gh api "repos/$repo/environments" --paginate --jq '.environments[].name'
if ($LASTEXITCODE) { throw 'Cannot list environments' }
# A main build can create an empty environment before the first setup.
$configure = @($existing) -notcontains $environment
if (!$configure) {
    $current = gh api $api | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot inspect environment' }
    $configure = $null -eq $current.deployment_branch_policy -and $current.protection_rules.Count -eq 0
}
if ($configure) {
    gh api $api -X PUT -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true' --silent
    if ($LASTEXITCODE) { throw 'Cannot create protected environment' }
    gh api "$api/deployment-branch-policies" -X POST -f name=main -f type=branch --silent
    if ($LASTEXITCODE) { throw 'Cannot restrict environment to main' }
}
$policy = gh api $api | ConvertFrom-Json
if ($LASTEXITCODE -or !$policy.deployment_branch_policy.custom_branch_policies) { throw 'Set selected branches first' }
$rules = gh api "$api/deployment-branch-policies" | ConvertFrom-Json
if ($LASTEXITCODE -or $rules.total_count -ne 1 -or $rules.branch_policies[0].name -ne 'main' -or $rules.branch_policies[0].type -ne 'branch') {
    throw 'Allow only the main branch'
}
$names = gh secret list -R $repo -e $environment --json name --jq '.[].name'
if ($LASTEXITCODE -or (@($names) -match '^NEXASSERT_')) { throw 'Check existing secrets before rotation' }
$path = Join-Path $PWD 'Nexassert-CodeSigning.cer'
if (Test-Path $path) { throw 'Public certificate already exists' }
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Nexassert Code Signing' -KeyLength 3072 -KeyAlgorithm RSA -HashAlgorithm SHA256 -KeyExportPolicy Exportable -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(3)
Export-Certificate -Cert $cert -FilePath $path -NoClobber | Out-Null
$pin = (Get-FileHash $path -Algorithm SHA256).Hash
Write-Host "Public certificate SHA256 $pin"
$bytes = [byte[]]::new(32)
[Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$password = [Convert]::ToBase64String($bytes)
try {
    $password | gh secret set NEXASSERT_PASSWORD -R $repo -e $environment
    if ($LASTEXITCODE) { throw 'Password upload failed' }
    [Convert]::ToBase64String($cert.Export('Pfx', $password)) | gh secret set NEXASSERT_PFX -R $repo -e $environment
    if ($LASTEXITCODE) { throw 'Certificate upload failed' }
    gh variable set NEXASSERT_SHA256 -R $repo -e $environment --body $pin
    if ($LASTEXITCODE) { throw 'Fingerprint upload failed' }
} finally {
    $password = $null
    [Array]::Clear($bytes, 0, $bytes.Length)
}