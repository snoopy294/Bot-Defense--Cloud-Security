# Alerts on broken evidence: a delivery stream that stops landing data in S3 (stale or missing
# logs make the experiment join silently match nothing) and API 5xx bursts. One email topic.

# CKV_AWS_26 accepted: CloudWatch alarms cannot publish to a topic encrypted with the AWS-managed aws/sns key, and a CMK with a CloudWatch key policy adds cost for alert text that holds no secrets.
resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:Accepted — see note above.
  name = "botdef-alerts-${var.environment}"
}

resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  delivery_streams = {
    app   = aws_kinesis_firehose_delivery_stream.app_logs.name
    apigw = aws_kinesis_firehose_delivery_stream.apigw_logs.name
    waf   = var.waf_delivery_stream_name
  }
}

resource "aws_cloudwatch_metric_alarm" "delivery_freshness" {
  for_each = local.delivery_streams

  alarm_name          = "botdef-${each.key}-delivery-stale-${var.environment}"
  alarm_description   = "Firehose ${each.value} has held records for over 15 minutes without delivering them to S3."
  namespace           = "AWS/Firehose"
  metric_name         = "DeliveryToS3.DataFreshness"
  dimensions          = { DeliveryStreamName = each.value }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 900
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name          = "botdef-api-5xx-${var.environment}"
  alarm_description   = "API Gateway returned 5 or more 5xx responses in each of two consecutive 5-minute periods."
  namespace           = "AWS/ApiGateway"
  metric_name         = "5xx"
  dimensions          = { ApiId = var.api_id }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}
