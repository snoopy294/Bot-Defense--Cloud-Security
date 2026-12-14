# ---------------------------------------------------------------------------
# One-time adoption of the resources the dev root used to own. The dev root
# drops them from its state with `removed { lifecycle { destroy = false } }`,
# so apply this root first, then dev. After both applies these blocks are
# no-ops; delete them in a later change.
# ---------------------------------------------------------------------------
import {
  to = module.github_oidc.aws_iam_openid_connect_provider.github
  id = "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

import {
  to = module.github_oidc.aws_iam_role.github_deploy
  id = local.deploy_role_name
}

import {
  to = module.github_oidc.aws_iam_role_policy.deploy_permissions
  id = "${local.deploy_role_name}:${local.deploy_role_name}-permissions"
}

import {
  to = aws_iam_policy.boundary
  id = local.boundary_policy_arn
}

import {
  to = aws_budgets_budget.zero_spend
  id = "${local.account_id}:botdef-zero-spend-guard"
}
