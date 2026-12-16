param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('init', 'plan', 'apply', 'destroy', 'output')]
    [string]$Action,
    [string]$Profile = 'botdef-admin'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
$labRoot = Join-Path $PSScriptRoot '../infra/envs/lab'
if ($Action -notin @('init', 'output')) {
    if ($Profile -eq 'botdef') {
        throw "The botdef operator role cannot create the lab's unbounded roles or its budget. Use -Profile botdef-admin."
    }
}
$terraformAction = {
    # Success is terraform's exit code. Under 'Stop', a caller that redirects stderr
    # (2>&1, a log pipeline) turns any stderr line into a terminating error, which once
    # killed a destroy midway and left a stale state lock.
    $ErrorActionPreference = 'Continue'
    switch ($Action) {
        'init'    { terraform init -input=false -lockfile=readonly }
        'plan'    { terraform plan -input=false '-out=lab.tfplan' }
        'apply'   { terraform apply -input=false lab.tfplan }
        'destroy' { terraform destroy } # Interactive confirmation; only this local state.
        'output'  { terraform output }
    }
    if ($LASTEXITCODE -ne 0) { throw "Terraform $Action failed; inspect the output above." }
}
Push-Location $labRoot
try {
    # The lab uses local state: init and output need no AWS credentials.
    if ($Action -in @('init', 'output')) {
        & $terraformAction
    } else {
        Invoke-WithBotdefCredentials -Profile $Profile -Body $terraformAction
    }
} finally {
    Pop-Location
}
