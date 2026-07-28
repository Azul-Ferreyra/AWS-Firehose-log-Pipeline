output "lambda_function_arn" {
  value       = aws_lambda_function.log_processor.arn
  description = "ARN de la función Lambda transformadora."
}

output "security_events_table_arn" {
  value       = aws_dynamodb_table.security_events_table.arn
  description = "ARN de la tabla DynamoDB donde se registran los eventos de anomalía."
}

output "metrics_table_arn" {
  value       = aws_dynamodb_table.metrics_table.arn
  description = "ARN de la tabla DynamoDB de métricas consolidadas por tenant."
}

output "sqs_anomaly_queue_url" {
  value       = aws_sqs_queue.ai_anomaly_queue.id
  description = "URL de la cola SQS de anomalías para integraciones externas."
}