import os
from dotenv import load_dotenv

load_dotenv()

DB_NAME = "database.db"
SOCKS_PORT = int(os.getenv("TOR_SOCKS_PORT"))
HIDDEN_SERVICE_URL = os.getenv("TOR_HIDDEN_SERVICE_URL")