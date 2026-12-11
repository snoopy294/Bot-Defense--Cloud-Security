<#
.SYNOPSIS
  Terraform wrapper for the dev root and the live defense experiment conditions.
.EXAMPLE
  ./scripts/dev.ps1 -Action init
  ./scripts/dev.ps1 -Action plan -Condition baseline
  ./scripts/dev.ps1 -Action apply
  ./scripts/dev.ps1 -Action destroy -Condition baseline
.NOTES
  The dev root uses the S3 backend, so every action (init and output included) runs
  with the profile's temporary credentials. destroy is scoped to the experiment stack
  (module.app, module.logging, module.waf). It keeps the Phase 0 resources in this
  root: the GitHub OIDC deploy role, the permissions boundary and the budget.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('init', 'plan', 'apply', 'destroy', 'output')]
    [string]$Action,
    [ValidateSet('baseline', 'enforced')]
    [string]$Condition,
    [string]$Profile = 'botdef'
)
$ErrorActionPreference = 'Stop'
if ($Action -in @('plan', 'destroy') -and -not $Condition) {
    throw "-Condition baseline|enforced is required for $Action."
}
. (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
$devRoot = Join-Path $PSScriptRoot '../infra/envs/dev'
$varFile = "-var-file=conditions/$Condition.tfvars"
$terraformAction = {
    # Success is terraform's exit code. Under 'Stop', a caller that redirects stderr
    # (2>&1, a log pipeline) turns any stderr line into a terminating error, which once
    # killed a destroy midway and left a stale state lock.
    $ErrorActionPreference = 'Continue'
    switch ($Action) {
        'init'    { terraform init -input=false '-backend-config=backend.hcl' -lockfile=readonly }
        'plan'    { terraform plan -input=false $varFile '-out=dev.tfplan' }
        'apply'   { terraform apply -input=false dev.tfplan }
        # Interactive confirmation. Targets only the experiment stack (see .NOTES).
        'destroy' { terraform destroy $varFile '-target=module.waf' '-target=module.app' '-target=module.logging' }
        'output'  { terraform output }
    }
    if ($LASTEXITCODE -ne 0) { throw "Terraform $Action failed; inspect the output above." }
}
Push-Location $devRoot
try {
    Invoke-WithBotdefCredentials -Profile $Profile -Body $terraformAction
} finally {
    Pop-Location
}
