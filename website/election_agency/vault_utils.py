import hvac
from cryptography.fernet import Fernet
import os
from dotenv import load_dotenv

load_dotenv()
vault_addr = os.getenv("VAULT_ADDR", "https://127.0.0.1:8200")
vault_token = os.getenv("VAULT_TOKEN")
vault_verify = os.getenv("VAULT_VERIFY")

if vault_addr.startswith("http://"):
    vault_addr = vault_addr.replace("http://", "https://")
    print(f"Warning: Changed Vault address to HTTPS: {vault_addr}")

vault_client = hvac.Client(
    url=vault_addr,
    token=vault_token,
    verify=vault_verify
)

def create_enccryption_key():
    return Fernet.generate_key()

def import_key_to_vault(voting_id, key):
    vault_client.secrets.kv.v2.create_or_update_secret(
        path=f"voting/{voting_id}",
        secret={"encryption_key": key.decode()}
    )

def get_key_from_vault(voting_id):
    try:
        response = vault_client.secrets.kv.v2.read_secret_version(path=f"voting/{voting_id}")
        return response['data']['data']['encryption_key'].encode()
    except hvac.exceptions.InvalidRequest:
        return None
    except hvac.exceptions.InvalidRequest as e:
        print(f"Error retrieving key from Vault: {e}")
        return None

def import_results_key_to_vault(voting_id: int, key: bytes):
    vault_client.secrets.kv.v2.create_or_update_secret(
        path=f"voting/{voting_id}/results",
        secret={"encryption_key": key.decode()}
    )

def get_results_key_from_vault(voting_id: int) -> bytes | None:
    try:
        resp = vault_client.secrets.kv.v2.read_secret_version(path=f"voting/{voting_id}/results")
        return resp['data']['data']['encryption_key'].encode()
    except hvac.exceptions.InvalidRequest:
        return None