"""
Core Enterprise Log Processor
Flujo: High-Throughput Big Data Pipeline (Kinesis Firehose Transformation)
Compliance: SOC2 / ISO 27001 Multi-Tenant Enforcement
Feature: Cache RAM de MITRE ATT&CK Matrix & Safe OSINT Payload Preparation
"""
import json
import base64
import os
import boto3
import logging
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# 1. Inicialización de clientes (Fuera del handler para reutilizar conexiones TCP)
dynamodb = boto3.resource('dynamodb')
sqs = boto3.client('sqs')

# Variables de entorno con valores por defecto genéricos
SECURITY_EVENTS_PROD = os.environ.get("SECURITY_EVENTS_PROD", "sec_events_prod")
METRICS_TABLE = os.environ.get("METRICS_TABLE", "sec_metrics")
MITRE_TABLE_NAME = os.environ.get("MITRE_TABLE", "sec_mitre_matrix")
AI_ANOMALY_QUEUE_URL = os.environ.get("AI_ANOMALY_QUEUE_URL")

table_security_prod = dynamodb.Table(SECURITY_EVENTS_PROD)
table_metrics = dynamodb.Table(METRICS_TABLE)
table_mitre = dynamodb.Table(MITRE_TABLE_NAME)


MITRE_RAM_CACHE = {}

def load_mitre_matrix_into_ram():
    """Descarga la matriz MITRE en RAM durante la inicialización del contenedor Lambda"""
    global MITRE_RAM_CACHE
    try:
        logger.info("Instanciando contenedor. Cargando matriz MITRE ATT&CK desde DynamoDB a RAM...")
        response = table_mitre.scan()
        items = response.get('Items', [])
        
        for item in items:
            sig_id = item.get('signature_id')
            if sig_id:
                MITRE_RAM_CACHE[sig_id.lower()] = {
                    "tactic": item.get("tactic"),
                    "technique": item.get("technique"),
                    "analisis_humano": {
                        "que_intento": item.get("que_intento")
                    }
                }
        logger.info(f"Caché de MITRE lista. {len(MITRE_RAM_CACHE)} firmas cargadas en memoria.")
    except Exception as e:
        logger.error(f"CRITICAL ERROR: Fallo al inicializar caché de seguridad: {str(e)}")
        MITRE_RAM_CACHE = {}

# Se ejecuta al aprovisionar la instancia Lambda
load_mitre_matrix_into_ram()

ANOMALOUS_KEYWORDS = ["wp-admin", "xmlrpc.php", ".env", "config.php", "../", "select%20", "<script>"]

def lambda_handler(event, context):
    """
    Handler Principal para Kinesis Firehose.
    Normaliza logs multicloud, enriquece con MITRE y procesa I/O en lotes de alto rendimiento.
    """
    records = event.get('records', [])
    logger.info(f"Procesando lote de {len(records)} logs.")
    
    transformed_records = []
    
    # Acumuladores en memoria para optimizar I/O y eliminar el cuello de botella
    anomaly_items_to_persist = []
    sqs_messages_to_send = []
    aggregated_metrics = {}

    for record in records:
        record_id = record['recordId']
        try:
            # Decodificación del payload entrante
            payload = base64.b64decode(record['data']).decode('utf-8')
            log_json = json.loads(payload)
            
            # Validación Multi-Tenant
            tenant_id = log_json.get('tenant_id') or log_json.get('site_id') or log_json.get('ZoneID')
            
            if not tenant_id:
                logger.warning(f"COMPLIANCE ALERT: Log huérfano detectado en {record_id}. Reenrutando a Cuarentena.")
                log_json['engine_classification'] = "ORPHAN_LOG_QUARANTINE"
                log_json['processed_at'] = datetime.now(timezone.utc).isoformat()
                
                output_data = (json.dumps(log_json) + "\n").encode('utf-8')
                transformed_records.append({
                    "recordId": record_id,
                    "result": "Ok",
                    "data": base64.b64encode(output_data).decode('utf-8')
                })
                continue
            
            # ---  CAPA DE NORMALIZACIÓN ---
            http_request = log_json.get('httpRequest')
            if not isinstance(http_request, dict):
                http_request = {}

            # 1. Extracción de URI / Path
            uri = (
                log_json.get('path') or 
                log_json.get('ClientRequestURI') or 
                http_request.get('uri') or 
                log_json.get('uri') or 
                '/'
            )

            # 2. Extracción de IP Cliente
            client_ip = (
                log_json.get('clientIp') or 
                log_json.get('ClientIP') or 
                http_request.get('clientIp') or 
                log_json.get('client_ip') or 
                '0.0.0.0'
            )

            # 3. Status Code HTTP
            raw_status = (
                log_json.get('statusCode') or 
                log_json.get('sc-status') or 
                log_json.get('EdgeResponseStatus') or 
                log_json.get('status_code') or 
                200
            )
            status_code = int(raw_status)

            # 4. Geolocalización
            country = (
                log_json.get('country') or 
                log_json.get('ClientCountry') or 
                http_request.get('country') or 
                log_json.get('country_code') or 
                'UNKNOWN'
            )
            
            # Firma y Análisis de Anomalías
            triggered_signature = next((kw for kw in ANOMALOUS_KEYWORDS if kw in uri.lower()), None)
            
            if not triggered_signature and status_code in [401, 403]:
                signature_key = f"http_status_{status_code}"
            else:
                signature_key = triggered_signature if triggered_signature else None

            is_anomaly = (status_code in [401, 403, 404]) or (signature_key is not None)
            event_status = "ANOMALY_DETECTED" if is_anomaly else "LOG_PROCESSED"
            timestamp_iso = datetime.now(timezone.utc).isoformat()

            # ---  ENRIQUECIMIENTO MITRE (DESDE RAM) ---
            tactic_fallback = "TA0001 - Initial Access" if is_anomaly else "UNKNOWN"
            technique_fallback = "T1190 - Exploit Public-Facing Application" if is_anomaly else "UNKNOWN"
            intent_fallback = "Acceso Denegado de Seguridad (Bloqueo Perimetral)" if is_anomaly else "Tráfico normal indexado"

            mitre_data = {
                "tactic": tactic_fallback, 
                "technique": technique_fallback, 
                "analisis_humano": {"que_intento": intent_fallback}
            }
            
            if is_anomaly and signature_key and signature_key.lower() in MITRE_RAM_CACHE:
                cached_data = MITRE_RAM_CACHE[signature_key.lower()]
                mitre_data["tactic"] = cached_data.get("tactic") or tactic_fallback
                mitre_data["technique"] = cached_data.get("technique") or technique_fallback
                if cached_data.get("analisis_humano", {}).get("que_intento"):
                    mitre_data["analisis_humano"]["que_intento"] = cached_data["analisis_humano"]["que_intento"]

            # Estructurar metadatos
            log_json['engine_meta'] = {
                "tenant_id": str(tenant_id),
                "ingested_at": timestamp_iso,
                "data_source": "edge_collector" if "site_id" in log_json else "cloud_flow",
                "event_status": event_status
            }
            
            log_json['analisis_humano_ia'] = {
                "quien": client_ip,
                "a_que_destino": uri[:256],
                "cuando": timestamp_iso,
                "que_intento": mitre_data["analisis_humano"]["que_intento"],
                "mitre_framework": {
                    "tactic": mitre_data["tactic"],
                    "technique": mitre_data["technique"]
                }
            }

            #  Acumular Métricas en Memoria
            attack_col = "type_others"
            if signature_key:
                sig_lower = signature_key.lower()
                if "select" in sig_lower: attack_col = "type_sqli"
                elif "script" in sig_lower: attack_col = "type_xss"
                elif "wp-admin" in sig_lower: attack_col = "type_bots"

            bytes_in_log = len(record.get('data', ''))
            metric_key = (str(tenant_id), f"DAILY#{datetime.now(timezone.utc).strftime('%Y-%m-%d')}")
            
            if metric_key not in aggregated_metrics:
                aggregated_metrics[metric_key] = {"bytes": 0, "total": 0, "type_sqli": 0, "type_xss": 0, "type_bots": 0, "type_others": 0}
            
            aggregated_metrics[metric_key]["bytes"] += bytes_in_log
            aggregated_metrics[metric_key]["total"] += 1
            aggregated_metrics[metric_key][attack_col] += 1

            #  Acumular Anomalías para Guardado en Lote
            if is_anomaly:
                anomaly_items_to_persist.append({
                    'tenant_id': str(tenant_id),
                    'timestamp': timestamp_iso,
                    'event_id': f"evt-{record_id}",
                    'client_ip': client_ip,
                    'uri': uri[:256],
                    'country_code': country.upper(),
                    'status_code': status_code,
                    'classification': event_status,
                    'mitre_tactic': mitre_data["tactic"],
                    'mitre_technique': mitre_data["technique"],
                    'signature_matched': signature_key if signature_key else f"HTTP_{status_code}",
                    'raw_log': log_json,
                    'raw_payload': json.dumps(log_json),
                    'uuid': f"{timestamp_iso}#{record_id}",
                    'metadata': {
                        'direction': 'INBOUND',
                        'target_uri': uri[:256],
                        'attacker_intent': mitre_data["analisis_humano"]["que_intento"]
                    }
                })

                if AI_ANOMALY_QUEUE_URL:
                    sqs_messages_to_send.append({
                        'Id': record_id.replace('-', '_'),
                        'MessageBody': json.dumps({
                            "tenant_id": str(tenant_id),
                            "timestamp": timestamp_iso,
                            "client_ip": client_ip,
                            "mitre_tactic": mitre_data["tactic"],
                            "mitre_technique": mitre_data["technique"],
                            "description": f"IP {client_ip} ejecutó {mitre_data['tactic']}"
                        })
                    })

            # Output individual para Kinesis
            output_data = (json.dumps(log_json) + "\n").encode('utf-8')
            transformed_records.append({
                "recordId": record_id,
                "result": "Ok",
                "data": base64.b64encode(output_data).decode('utf-8')
            })
            
        except Exception as record_err:
            logger.error(f"Error procesando registro {record_id}: {str(record_err)}")
            transformed_records.append({"recordId": record_id, "result": "ProcessingFailed"})

    # =========================================================================
    #  OPERACIONES DE SALIDA EN LOTE - ALTO RENDIMIENTO
   

    # 1. Guardar Anomalías en DynamoDB utilizando Batch Writer
    if anomaly_items_to_persist:
        try:
            with table_security_prod.batch_writer() as batch:
                for item in anomaly_items_to_persist:
                    batch.put_item(Item=item)
            logger.info(f"Escritos {len(anomaly_items_to_persist)} eventos de anomalía en DynamoDB en lote.")
        except Exception as e:
            logger.error(f"Error al escribir lote de anomalías en DynamoDB: {e}")

    # 2. Enviar Mensajes a SQS en Lotes de máximo 10
    if sqs_messages_to_send and AI_ANOMALY_QUEUE_URL:
        try:
            for i in range(0, len(sqs_messages_to_send), 10):
                chunk = sqs_messages_to_send[i:i + 10]
                sqs.send_message_batch(QueueUrl=AI_ANOMALY_QUEUE_URL, Entries=chunk)
            logger.info(f"Enviados {len(sqs_messages_to_send)} alertas a SQS en lote.")
        except Exception as e:
            logger.error(f"Error al enviar lote a SQS: {e}")

    # 3. Flush Agregado de Métricas
    for (tenant_id, metric_key), metrics in aggregated_metrics.items():
        try:
            table_metrics.update_item(
                Key={'tenant_id': tenant_id, 'metric_key': metric_key},
                UpdateExpression=(
                    "SET updated_at = :now, "
                    "bytes_processed = if_not_exists(bytes_processed, :zero) + :bytes, "
                    "total_logs = if_not_exists(total_logs, :zero) + :total, "
                    "type_sqli = if_not_exists(type_sqli, :zero) + :sqli, "
                    "type_xss = if_not_exists(type_xss, :zero) + :xss, "
                    "type_bots = if_not_exists(type_bots, :zero) + :bots, "
                    "type_others = if_not_exists(type_others, :zero) + :others"
                ),
                ExpressionAttributeValues={
                    ':now': datetime.now(timezone.utc).isoformat(),
                    ':bytes': metrics["bytes"],
                    ':total': metrics["total"],
                    ':sqli': metrics["type_sqli"],
                    ':xss': metrics["type_xss"],
                    ':bots': metrics["type_bots"],
                    ':others': metrics["type_others"],
                    ':zero': 0
                }
            )
        except Exception as e:
            logger.error(f"Error consolidando métricas agregadas para {tenant_id}: {e}")

    return {"records": transformed_records}