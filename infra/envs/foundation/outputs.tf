output "github_actions_role_arn" {
  description = "Set this as the AWS_ROLE_ARN variable in the GitHub repo (Settings → Variables)."
  value       = module.github_oidc.role_arn
}

output "boundary_policy_arn" {
  description = "Permissions boundary every botdef-* role carries. The dev root builds the same ARN by default (permissions_boundary_arn)."
  value       = aws_iam_policy.boundary.arn
}

output "operator_role_arn" {
  description = "Role the botdef-operator user assumes (with MFA) for local dev-root and experiment runs: set it as role_arn in the botdef AWS profile."
  value       = aws_iam_role.operator.arn
}

output "github_actions_plan_role_arn" {
  description = "Set this as the AWS_PLAN_ROLE_ARN variable in the GitHub repo: the read-only role deploy-dev's plan job assumes."
  value       = aws_iam_role.github_plan.arn
}
