import requests
import os
from flask import jsonify
from .config import SOCKS_PORT, HIDDEN_SERVICE_URL 

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ROOT_CA = os.path.join(PROJECT_ROOT, 'certs', 'ca', 'rootCA.crt')

class TorProxy:
    def __init__(self, socks_port=SOCKS_PORT, hidden_service_url=HIDDEN_SERVICE_URL):
        self.socks_port = socks_port
        self.hidden_service_url = hidden_service_url
        self.session = self.setup_tor_session()

    def setup_tor_session(self):
        session = requests.Session()
        session.proxies.update({
            'http': f'socks5h://localhost:{self.socks_port}',
            'https': f'socks5h://localhost:{self.socks_port}',
        })
        
        session.headers.update({
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        })
        session.verify = ROOT_CA  
        return session

    # def check_tor_connection(self):
    #     """Перевірка з'єднання через Tor"""
    #     try:
    #         response = self.session.get('https://check.torproject.org', timeout=10)
    #         return 'Congratulations' in response.text
    #     except Exception as e:
    #         print(f"Помилка з'єднання з Tor: {str(e)}")
    #         return False

    def check_tor_connection(self):
        """Перевірка з'єднання через Tor"""
        try:
            # Використовуємо verify=True, щоб довіряти публічному CA для torproject.org
            response = self.session.get('https://check.torproject.org', timeout=10, verify=True)
            return 'Congratulations' in response.text
        except Exception as e:
            print(f"Помилка з'єднання з Tor: {str(e)}")
            return False

    def cast_vote(self, data):
        try:
            url = f"{self.hidden_service_url}/cast_vote"
            resp = self.session.post(url, json=data, timeout=30)
            print(f"[DEBUG TorProxy] EA replied status={resp.status_code}, text={resp.text!r}")
            try:
                payload = resp.json()
            except ValueError:
                payload = {'error': f'Invalid JSON from EA: {resp.text}'}
            return payload, resp.status_code
        except Exception as e:
            print(f"[ERROR TorProxy] exception: {e}")
            return {"error": f"Proxy error: {e}"}, 500

    
