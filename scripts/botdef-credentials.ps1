# Dot-source this file, then wrap credentialed work:
#   . (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
#   Invoke-WithBotdefCredentials -Profile botdef -Body { terraform plan ... }
#
# Older Terraform AWS providers cannot read aws-login profiles directly, so this
# exports the profile's temporary credentials into this process only for the
# duration of -Body, then restores the previous values. Never prints or saves them.
function Invoke-WithBotdefCredentials {
    param(
        [Parameter(Mandatory = $true)][string]$Profile,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    $credentialNames = @('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_REGION')
    $previousEnvironment = @{}
    foreach ($name in $credentialNames) {
        $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    try {
        $exported = aws configure export-credentials --profile $Profile --region us-east-1 --format process | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or -not $exported.AccessKeyId) { throw "AWS login expired or unavailable. Run aws login --profile $Profile." }
        $env:AWS_ACCESS_KEY_ID = $exported.AccessKeyId
        $env:AWS_SECRET_ACCESS_KEY = $exported.SecretAccessKey
        $env:AWS_SESSION_TOKEN = $exported.SessionToken
        $env:AWS_REGION = 'us-east-1'
        $exported = $null
        & $Body
    } finally {
        foreach ($name in $credentialNames) {
            [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
        }
        $exported = $null
    }
}
