import os

DATABASE_URL = os.getenv("SENTINELX_DATABASE_URL", "sqlite:///./data/sentinelx.db")
API_KEY = os.getenv("SENTINELX_API_KEY") or None          # optional shared secret (X-API-Key header)
MAX_UPLOAD_BYTES = int(os.getenv("SENTINELX_MAX_UPLOAD_MB", "20")) * 1024 * 1024
ENABLE_AWS = os.getenv("SENTINELX_ENABLE_AWS", "false").lower() == "true"
