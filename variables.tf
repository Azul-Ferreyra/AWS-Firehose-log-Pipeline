# -----------------------------------------------------------------------------
# REGIONES Y PROVEEDOR
# -----------------------------------------------------------------------------

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Región de AWS donde se desplegarán todos los recursos de la canalización de seguridad."
}

# -----------------------------------------------------------------------------
# TABLAS DYNAMODB
# -----------------------------------------------------------------------------

variable "metrics_table_name" {
  type        = string
  default     = "sec_metrics"
  description = "Nombre de la tabla DynamoDB que almacena las métricas consolidadas por tenant_id."
}

variable "security_events_table_name" {
  type        = string
  default     = "sec_events_prod"
  description = "Nombre de la tabla DynamoDB que almacena los eventos de anomalías e incidentes."
}

variable "mitre_table_name" {
  type        = string
  default     = "sec_mitre_matrix"
  description = "Nombre de la tabla DynamoDB que contiene la matriz de firmas MITRE ATT&CK."
}

# -----------------------------------------------------------------------------
# COLA DE ALERTAS (SQS)
# -----------------------------------------------------------------------------

variable "sqs_queue_name" {
  type        = string
  default     = "sec-ai-anomaly-queue"
  description = "Nombre de la cola SQS dedicada a escalar eventos anómalos hacia servicios de IA o procesamiento secundario."
}

# -----------------------------------------------------------------------------
# ETIQUETAS Y METADATOS
# -----------------------------------------------------------------------------

variable "common_tags" {
  type        = map(string)
  description = "Mapa de etiquetas globales (tags) aplicadas a todos los recursos Terraform."
  default = {
    Environment = "production"
    ManagedBy   = "Terraform"
    Project     = "Core-Security-Pipeline"
  }
}