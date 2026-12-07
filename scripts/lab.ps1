param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('init', 'plan', 'apply', 'destroy', 'output')]
    [string]$Action,
    [string]$Profile = 'botdef'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
$labRoot = Join-Path $PSScriptRoot '../infra/envs/lab'
$terraformAction = {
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
