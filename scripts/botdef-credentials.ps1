# Dot-source this file, then wrap credentialed work:
#   . (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
#   Invoke-WithBotdefCredentials -Profile botdef -Body { terraform plan ... }
#
# Older Terraform AWS providers cannot read aws-login profiles directly, so this
# exports the profile's temporary credentials into this process only for the
# duration of -Body, then restores the previous values. Never prints or saves them.
# -Body runs in a child scope of this function and sees its variables, so they
# carry a __botdef prefix to avoid shadowing the caller's ($name, ...).
function Invoke-WithBotdefCredentials {
    param(
        [Parameter(Mandatory = $true)][string]$Profile,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    $__botdefCredentialNames = @('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_REGION')
    $__botdefPreviousEnvironment = @{}
    foreach ($__botdefName in $__botdefCredentialNames) {
        $__botdefPreviousEnvironment[$__botdefName] = [Environment]::GetEnvironmentVariable($__botdefName, 'Process')
    }
    try {
        $__botdefExported = aws configure export-credentials --profile $Profile --region us-east-1 --format process | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or -not $__botdefExported.AccessKeyId) { throw "AWS login expired or unavailable. Run aws login --profile $Profile." }
        $env:AWS_ACCESS_KEY_ID = $__botdefExported.AccessKeyId
        $env:AWS_SECRET_ACCESS_KEY = $__botdefExported.SecretAccessKey
        $env:AWS_SESSION_TOKEN = $__botdefExported.SessionToken
        $env:AWS_REGION = 'us-east-1'
        $__botdefExported = $null
        & $Body
    } finally {
        foreach ($__botdefName in $__botdefCredentialNames) {
            [Environment]::SetEnvironmentVariable($__botdefName, $__botdefPreviousEnvironment[$__botdefName], 'Process')
        }
        $__botdefExported = $null
    }
}
