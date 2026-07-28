terraform {
  required_version = ">= 1.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# -----------------------------------------------------------------------------
# 1. TABLAS DYNAMODB (Mantenimiento de Esquemas y Multi-Tenant Support)


# Tabla de Métricas Consolidadas
resource "aws_dynamodb_table" "metrics_table" {
  name         = var.metrics_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "tenant_id"
  range_key    = "metric_key"

  attribute {
    name = "tenant_id"
    type = "S"
  }

  attribute {
    name = "metric_key"
    type = "S"
  }

  tags = var.common_tags
}

# Tabla de Eventos de Seguridad / Anomalías Registradas
resource "aws_dynamodb_table" "security_events_table" {
  name         = var.security_events_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "tenant_id"
  range_key    = "timestamp"

  attribute {
    name = "tenant_id"
    type = "S"
  }

  attribute {
    name = "timestamp"
    type = "S"
  }

  tags = var.common_tags
}

# Tabla de Firmas MITRE ATT&CK 
resource "aws_dynamodb_table" "mitre_matrix_table" {
  name         = var.mitre_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "signature_id"

  attribute {
    name = "signature_id"
    type = "S"
  }

  tags = var.common_tags
}

# -----------------------------------------------------------------------------
# 2. AUTOMATIZACIÓN: POBLAR MITRE ATT&CK DESDE GITHUB 

resource "null_resource" "seed_mitre_data" {
  depends_on = [aws_dynamodb_table.mitre_matrix_table]

  triggers = {
    table_name = aws_dynamodb_table.mitre_matrix_table.name
  }

  provisioner "local-exec" {
    command = "python3 ${path.module}/seed_mitre.py"
    environment = {
      MITRE_TABLE = aws_dynamodb_table.mitre_matrix_table.name
      AWS_REGION  = var.aws_region
    }
  }
}

# -----------------------------------------------------------------------------
# 3. COLA SQS PARA ESCALAMIENTO A IA


resource "aws_sqs_queue" "ai_anomaly_queue" {
  name                      = var.sqs_queue_name
  message_retention_seconds = 86400 # 1 día
  receive_wait_time_seconds = 10

  tags = var.common_tags
}

# -----------------------------------------------------------------------------
# 4. ROLES E IAM PERMISSIONS PARA LA LAMBDA


resource "aws_iam_role" "lambda_exec_role" {
  name = "core_log_processor_lambda_role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })

  tags = var.common_tags
}

# Políticas de acceso a DynamoDB, SQS y CloudWatch Logs
resource "aws_iam_policy" "lambda_policy" {
  name        = "core_log_processor_lambda_policy"
  description = "Permisos mínimos necesarios para procesamiento e inyección de datos"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:Scan",
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:BatchWriteItem",
          "dynamodb:UpdateItem"
        ]
        Resource = [
          aws_dynamodb_table.metrics_table.arn,
          aws_dynamodb_table.security_events_table.arn,
          aws_dynamodb_table.mitre_matrix_table.arn
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "sqs:SendMessage",
          "sqs:SendMessageBatch"
        ]
        Resource = aws_sqs_queue.ai_anomaly_queue.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_policy_attach" {
  role       = aws_iam_role.lambda_exec_role.name
  policy_arn = aws_iam_policy.lambda_policy.arn
}

# -----------------------------------------------------------------------------
# 5. RECURSO LAMBDA (TRANSFORMADOR KINESIS FIREHOSE)


data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/lambda_function.py"
  output_path = "${path.module}/lambda_function.zip"
}

resource "aws_lambda_function" "log_processor" {
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  function_name    = "core-log-processor"
  role             = aws_iam_role.lambda_exec_role.arn
  handler          = "lambda_function.lambda_handler"
  runtime          = "python3.11"
  timeout          = 60
  memory_size      = 512

  environment {
    variables = {
      SECURITY_EVENTS_PROD = aws_dynamodb_table.security_events_table.name
      METRICS_TABLE        = aws_dynamodb_table.metrics_table.name
      MITRE_TABLE          = aws_dynamodb_table.mitre_matrix_table.name
      AI_ANOMALY_QUEUE_URL = aws_sqs_queue.ai_anomaly_queue.id
    }
  }

  tags = var.common_tags

  # Garantiza que la tabla tenga datos antes de que la Lambda intente levantar su caché RAM
  depends_on = [null_resource.seed_mitre_data]
}