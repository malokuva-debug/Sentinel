import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv('SENTINEL_DATA_DIR', BASE_DIR / 'data')).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / 'sentinel.db'
OLLAMA_URL = os.getenv('OLLAMA_URL', 'http://127.0.0.1:11434')
OLLAMA_MODEL = os.getenv('OLLAMA_MODEL', '')
MAX_CONCURRENT_SCANS = int(os.getenv('MAX_CONCURRENT_SCANS', '1'))
MAX_SCAN_SECONDS = int(os.getenv('MAX_SCAN_SECONDS', '900'))
MAX_REQUEST_RATE = int(os.getenv('MAX_REQUEST_RATE', '3'))
MAX_NUCLEI_RATE = int(os.getenv('MAX_NUCLEI_RATE', '2'))
SAFE_NUCLEI_TEMPLATES = os.getenv('SAFE_NUCLEI_TEMPLATES', str(BASE_DIR / 'config' / 'nuclei-safe'))

REVIEWER_KEY = os.getenv('SENTINEL_REVIEWER_KEY', '')
AUTH_DOC_DIR = DATA_DIR / 'authorization-documents'
AUTH_DOC_DIR.mkdir(parents=True, exist_ok=True)
try:
    AUTH_DOC_DIR.chmod(0o700)
except OSError:
    pass
MAX_AUTH_DOC_BYTES = 10 * 1024 * 1024
