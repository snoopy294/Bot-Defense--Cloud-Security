# Deploy can create botdef-* roles and change their trust. The boundary limits
# permissions but leaves trust decisions to the role policy. This free external
# access analyzer flags roles and buckets reachable from outside the account.
resource "aws_accessanalyzer_analyzer" "external" {
  analyzer_name = "botdef-external-access"
  type          = "ACCOUNT"
}
