<#
.SYNOPSIS
  Terraform wrapper for the dev and foundation roots and the live defense experiment conditions.
.EXAMPLE
  ./scripts/dev.ps1 -Action init
  ./scripts/dev.ps1 -Action plan -Condition baseline
  ./scripts/dev.ps1 -Action apply
  ./scripts/dev.ps1 -Action destroy -Condition baseline
  ./scripts/dev.ps1 -Root foundation -Action plan -Profile botdef-admin
.NOTES
  Both roots use the S3 backend, so every action (init and output included) runs with
  the profile's temporary credentials. -Root dev (the default) is the experiment stack;
  destroy removes all of it and leaves the foundation alone. -Root foundation holds the
  CI deploy role, the operator role, the permissions boundary and the budget. Only an
  admin can plan or apply it (the operator role is denied by design), and this wrapper
  refuses to destroy it.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('init', 'plan', 'apply', 'destroy', 'output')]
    [string]$Action,
    [ValidateSet('dev', 'foundation')]
    [string]$Root = 'dev',
    [ValidateSet('baseline', 'enforced')]
    [string]$Condition,
    [string]$Profile = 'botdef'
)
$ErrorActionPreference = 'Stop'
if ($Root -eq 'dev' -and $Action -in @('plan', 'destroy') -and -not $Condition) {
    throw "-Condition baseline|enforced is required for $Action."
}
if ($Root -eq 'foundation') {
    if ($Condition) { throw '-Condition applies only to -Root dev.' }
    if ($Action -eq 'destroy') {
        throw 'Refusing to destroy the foundation root: it holds the CI and operator roles. Do it by hand with terraform destroy if you mean it.'
    }
}
. (Join-Path $PSScriptRoot 'botdef-credentials.ps1')
$rootDir = Join-Path $PSScriptRoot "../infra/envs/$Root"
$planFile = "$Root.tfplan"
$planArgs = if ($Root -eq 'dev') { @('-var-file', "conditions/$Condition.tfvars") } else { @() }
$terraformAction = {
    # Success is terraform's exit code. Under 'Stop', a caller that redirects stderr
    # (2>&1, a log pipeline) turns any stderr line into a terminating error, which once
    # killed a destroy midway and left a stale state lock.
    $ErrorActionPreference = 'Continue'
    switch ($Action) {
        'init'    { terraform init -input=false '-backend-config=backend.hcl' -lockfile=readonly }
        'plan' {
            terraform plan -input=false @planArgs '-out' $planFile
            if ($LASTEXITCODE -eq 0 -and $Root -eq 'foundation') {
                terraform show -json $planFile | python (Join-Path $PSScriptRoot 'check_policy_sizes.py') -
                if ($LASTEXITCODE -ne 0) { throw "Policy size check failed; do not apply $planFile." }
            }
        }
        'apply'   { terraform apply -input=false $planFile }
        # Interactive confirmation. Dev only (refused for the foundation above).
        'destroy' { terraform destroy @planArgs }
        'output'  { terraform output }
    }
    if ($LASTEXITCODE -ne 0) { throw "Terraform $Action failed; inspect the output above." }
}
Push-Location $rootDir
try {
    Invoke-WithBotdefCredentials -Profile $Profile -Body $terraformAction
} finally {
    Pop-Location
}
