# AWS Kinesis Firehose Log Processor — Multi-Tenant & MITRE ATT&CK Enriched

Este módulo de Terraform despliega una canalización Serverless de alto rendimiento basada en **AWS Lambda** y **Amazon Data Firehose (Kinesis Firehose)**. Su objetivo principal es recibir, transformar, sanitizar y enriquecer flujos masivos de logs multicloud (*WAF, Cloudflare, NGINX, CloudTrail*) en tiempo real. 

Integra mapeo automatizado contra la matriz **MITRE ATT&CK**, consolidación de métricas de uso y aislamiento estricto de **`tenant_id`**, bajo normativas internacionales de cumplimiento y ciberseguridad como **ISO 27001** y **SOC 2 Type II**.

---

## Highlights de Ingeniería y Rendimiento

* **Reducción de Latencia (~80%):** Pasamos de procesar llamadas I/O síncronas individuales a escrituras en lote, reduciendo drásticamente el tiempo de ejecución en ejecución masiva.
* **Zero-Database-Lookup Enrichment:** Carga de la matriz MITRE ATT&CK en la memoria RAM durante el Cold Start, eliminando miles de peticiones de lectura a DynamoDB por minuto.
* **Compliance Multi-Tenant:** Validación estricta de `tenant_id` y aislamiento en cuarentena de logs huérfanos cumpliendo normativas SOC 2 Type II.

---

## Arquitectura del Flujo de Procesamiento

```text
 ┌──────────────────────────────────────────────┐
 │     Fuentes de Logs (WAF, APIs)              │
 └──────────────────────┬───────────────────────┘
                        │
                        ▼ 1. Streaming de Logs en Vivo
 ┌──────────────────────────────────────────────┐
 │     Amazon Data Firehose (Kinesis)           │
 └──────────────────────┬───────────────────────┘
                        │
                        ▼ 2. Batch Transformation Invocation
 ┌──────────────────────────────────────────────┐
 │   Lambda: Core Log Processor (Python 3.11)   │
 │   ┌──────────────────────────────────────┐   │
 │   │  RAM Cache: MITRE ATT&CK Matrix      │   │ ◄─── (Cold Start Load desde DynamoDB)
 │   └──────────────────────────────────────┘   │
 └──────┬──────────────────────┬─────────┬──────┘
        │                      │         │
        │ 3. Ingestion Normal  │         │ 4. Batch Write Anomalies
        ▼                      │         ▼
 ┌──────────────┐              │  ┌──────────────────────────────┐
 │ S3 Data Lake │              │  │ DynamoDB: Security Events    │
 │ (Parquet/JSON│              │  │ (sec_events_prod)            │
 └──────────────┘              │  └──────────────────────────────┘
                               │
            5. Batch Alerts    │         6. Aggregated Metrics
            ▼                  │         ▼
 ┌──────────────────────┐      │  ┌──────────────────────────────┐
 │ Amazon SQS Queue     │      │  │ DynamoDB: Tenant Metrics     │
 │ (AI Anomaly Queue)   │      │  │ (sec_metrics)                │
 └──────────────────────┘      │  └──────────────────────────────┘
```

---

## Estructura del Módulo

El módulo consta de los siguientes archivos en la raíz del repositorio:

* `lambda_function.py`: Código Python con lógica de procesamiento batch, validación multi-tenant, caché RAM e integración MITRE.
* `main.tf`: Declaración de infraestructura principal (Tablas DynamoDB, Cola SQS, Rol e Invocación Lambda).
* `variables.tf`: Definición de variables parametrizadas con valores por defecto y tipos estrictos.
* `outputs.tf`: Exportación de identificadores unívocos (ARNs de Lambda, Tablas DynamoDB y SQS).
* `terraform.tfvars.example`: Plantilla de variables de ejemplo para despliegues en entornos locales y producción.

---

## Requisitos Previos

* **Terraform:** `>= 1.3.0`
* **AWS Provider:** `>= 5.0`
* **Archive Provider:** `>= 2.0`
* **Python:** `3.11` (Runtime oficial de AWS Lambda)
* Credenciales de AWS configuradas con permisos para administrar funciones Lambda, roles IAM, colas SQS y tablas DynamoDB.

---

## Modo de Uso

Clona este módulo o inclúyelo en tu infraestructura existente como un módulo reutilizable.

### 1. Ejemplo de Configuración (`main.tf`)

```hcl
module "core_log_processor" {
  source = "./modules/log-processor"

  aws_region                  = "us-east-1"
  metrics_table_name          = "sec_metrics"
  security_events_table_name  = "sec_events_prod"
  mitre_table_name            = "sec_mitre_matrix"
  sqs_queue_name              = "sec-ai-anomaly-queue"

  common_tags = {
    Environment = "production"
    ManagedBy   = "Terraform"
    Project     = "Core-Security-Pipeline"
  }
}
```

### 2. Comandos de Despliegue

```bash
# 1. Inicializar el directorio de trabajo de Terraform
terraform init

# 2. Validar la sintaxis y tipos de variables
terraform validate

# 3. Inspeccionar el plan de ejecución de los recursos
terraform plan

# 4. Desplegar los recursos en AWS
terraform apply
```

---

## Entradas (Inputs)

| Nombre | Descripción | Tipo | Valor por Defecto | Obligatorio |
| :--- | :--- | :--- | :--- | :---: |
| `aws_region` | Región de AWS donde se desplegarán todos los recursos de la canalización. | `string` | `"us-east-1"` | No |
| `metrics_table_name` | Nombre de la tabla DynamoDB que almacena métricas consolidadas por tenant. | `string` | `"sec_metrics"` | No |
| `security_events_table_name` | Nombre de la tabla DynamoDB para registro de eventos de anomalías e incidentes. | `string` | `"sec_events_prod"` | No |
| `mitre_table_name` | Nombre de la tabla DynamoDB que contiene las firmas y matriz MITRE ATT&CK. | `string` | `"sec_mitre_matrix"` | No |
| `sqs_queue_name` | Nombre de la cola SQS dedicada a escalar eventos anómalos a motores de IA. | `string` | `"sec-ai-anomaly-queue"` | No |
| `common_tags` | Mapa de etiquetas globales (tags) aplicadas a todos los recursos Terraform. | `map(string)` | `{"Environment"="production", "ManagedBy"="Terraform", "Project"="Core-Security-Pipeline"}` | No |

---

## Salidas (Outputs)

| Nombre | Descripción |
| :--- | :--- |
| `lambda_function_arn` | ARN unívoco de la función Lambda para asociar como Transformador en Kinesis Firehose. |
| `security_events_table_arn` | ARN de la tabla DynamoDB de eventos y anomalías detectadas. |
| `metrics_table_arn` | ARN de la tabla DynamoDB de métricas agregadas por inquilino (`tenant_id`). |
| `sqs_anomaly_queue_url` | URL de la cola SQS de anomalías lista para integración con consumidores secundarios. |

---

## Prácticas de Ciberseguridad Aplicadas

1. **Principio de Menor Privilegio (IAM):** El rol de IAM asignado a la función Lambda limita el ámbito de acción estrictamente a las operaciones `BatchWriteItem`, `UpdateItem` y `Scan` sobre las tablas declaradas, y `SendMessageBatch` sobre la cola de anomalías.
2. **Resiliencia & Sanitización de Payloads:** Conversión segura de URIs y parámetros a minúsculas para evadir técnicas de ofuscación web en cadenas de ataque como SQL Injection (`SQLi`) o Cross-Site Scripting (`XSS`).
3. **Manejo de Memoria Optimizado:** Uso de variables globales fuera del handler de la Lambda para la reutilización de conexiones HTTP/TCP (*Boto3 SDK Context Reuse*) e inyección en caliente de tablas de referencia.
4. **Protección de Datos Sensibles:** Formateo automático de logs y sanitización de metadatos impidiendo la fuga de tokens o contraseñas en los logs de auditoría de Amazon CloudWatch.

---

## Descargo de Responsabilidad (Disclaimer)

Este código se proporciona "tal cual" (as-is), sin garantías explícitas o implícitas de ningún tipo.

* **Responsabilidad del Usuario:** El usuario es el único responsable de auditar y verificar la compatibilidad de los payloads de sus loggers antes de integrar este módulo en entornos de producción.
* **Costos en AWS:** La autora no se hace responsable de los costos derivados del volumen de datos ingeridos a través de Kinesis Firehose, escrituras en DynamoDB o invocaciones de la función AWS Lambda.

---

## Autoría y Licencia

* **Desarrollado por:** Azul Ferreyra | Anzur.Cloud — Cloud Security Engineer
* **Licencia:** MIT (Libre uso comercial, educativo y personal)