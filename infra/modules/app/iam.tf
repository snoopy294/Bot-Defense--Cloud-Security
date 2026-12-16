data "aws_iam_policy_document" "lambda_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

# Each function writes only to its own log group. The groups are precreated in lambda.tf, so no
# role needs log-group creation rights or a wildcard resource.

# --- authorizer: PutItem/UpdateItem/GetItem on Sessions only ---
resource "aws_iam_role" "authorizer" {
  name                 = "botdef-fn-authorizer"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy" "authorizer" {
  name = "botdef-fn-authorizer-policy"
  role = aws_iam_role.authorizer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.sessions.arn
      },
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [
          aws_cloudwatch_log_group.authorizer.arn,
          "${aws_cloudwatch_log_group.authorizer.arn}:*",
        ]
      },
    ]
  })
}

# --- catalog: GetItem/Query on Products (+ its GSI) only ---
resource "aws_iam_role" "catalog" {
  name                 = "botdef-fn-catalog"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy" "catalog" {
  name = "botdef-fn-catalog-policy"
  role = aws_iam_role.catalog.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [
          aws_dynamodb_table.products.arn,
          "${aws_dynamodb_table.products.arn}/index/*",
        ]
      },
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [
          aws_cloudwatch_log_group.catalog.arn,
          "${aws_cloudwatch_log_group.catalog.arn}:*",
        ]
      },
    ]
  })
}

# --- cart: GetItem/UpdateItem on Products + PutItem/GetItem on Reservations (retry reads) + UpdateItem on Sessions
#     (per-session reservation_count, only written when the reservation cap is enabled) ---
resource "aws_iam_role" "cart" {
  name                 = "botdef-fn-cart"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy" "cart" {
  name = "botdef-fn-cart-policy"
  role = aws_iam_role.cart.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.products.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:GetItem"]
        Resource = aws_dynamodb_table.reservations.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.sessions.arn
      },
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [
          aws_cloudwatch_log_group.cart.arn,
          "${aws_cloudwatch_log_group.cart.arn}:*",
        ]
      },
    ]
  })
}

# --- checkout: GetItem/UpdateItem on Reservations + PutItem on Orders ---
resource "aws_iam_role" "checkout" {
  name                 = "botdef-fn-checkout"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy" "checkout" {
  name = "botdef-fn-checkout-policy"
  role = aws_iam_role.checkout.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.reservations.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:GetItem"]
        Resource = aws_dynamodb_table.orders.arn
      },
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [
          aws_cloudwatch_log_group.checkout.arn,
          "${aws_cloudwatch_log_group.checkout.arn}:*",
        ]
      },
    ]
  })
}

# --- admin: reseed Products; scan + batch-delete Reservations, Orders, Sessions and stale Products; read the admin secret ---
resource "aws_iam_role" "admin" {
  name                 = "botdef-fn-admin"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

resource "aws_iam_role_policy" "admin" {
  name = "botdef-fn-admin-policy"
  role = aws_iam_role.admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.products.arn
      },
      {
        Effect = "Allow"
        Action = ["dynamodb:Scan", "dynamodb:BatchWriteItem"]
        Resource = [
          aws_dynamodb_table.reservations.arn,
          aws_dynamodb_table.orders.arn,
          aws_dynamodb_table.products.arn,
          aws_dynamodb_table.sessions.arn,
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = "arn:aws:ssm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:parameter${var.admin_secret_param_name}"
      },
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [
          aws_cloudwatch_log_group.admin.arn,
          "${aws_cloudwatch_log_group.admin.arn}:*",
        ]
      },
    ]
  })
}
