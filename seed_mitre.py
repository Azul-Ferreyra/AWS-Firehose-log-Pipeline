import requests
import boto3
import os
import sys

MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
TABLE_NAME = os.environ.get("MITRE_TABLE", "sec_mitre_matrix")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")

dynamodb = boto3.resource('dynamodb', region_name=AWS_REGION)
table = dynamodb.Table(TABLE_NAME)

def seed_database():
    print(f"Descargando matriz MITRE ATT&CK para la tabla {TABLE_NAME}...")
    try:
        response = requests.get(MITRE_URL, timeout=30)
        if response.status_code != 200:
            print(f"Error al descargar MITRE: HTTP {response.status_code}")
            sys.exit(1)
        
        data = response.json()
        objects = data.get('objects', [])
        
        count = 0
        with table.batch_writer() as batch:
            for obj in objects:
                if obj.get('type') == 'attack-pattern':
                    external_references = obj.get('external_references', [])
                    sig_id = next((ref.get('external_id') for ref in external_references if ref.get('source_name') == 'mitre-attack'), None)
                    
                    if sig_id:
                        kill_chain = obj.get('kill_chain_phases', [])
                        tactic = kill_chain[0].get('phase_name') if kill_chain else "unknown"
                        
                        item = {
                            'signature_id': sig_id.lower(),
                            'tactic': tactic,
                            'technique': obj.get('name', 'N/A'),
                            'que_intento': obj.get('description', 'Sin descripción')[:250]
                        }
                        batch.put_item(Item=item)
                        count += 1

        print(f"¡Éxito! Se sincronizaron {count} firmas de MITRE ATT&CK automáticamente.")
    except Exception as e:
        print(f"Error crítico en el proceso de seed: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    seed_database()