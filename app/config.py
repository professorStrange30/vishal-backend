import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    os.getenv("DB_URL", "postgresql://callvault_user:z0wmWLuiqqecAEp7wPFA21Tu3AZKlczY@dpg-dcfp1ss0916s73br4j50-a/callvault"),
)
SECRET_KEY = os.getenv("SECRET_KEY", "change_me_to_a_long_random_secret_key")
RECORDING_ENCRYPTION_KEY = os.getenv("RECORDING_ENCRYPTION_KEY", "")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 30

_raw_upload_dir = os.getenv("UPLOAD_DIR", "uploads")
UPLOAD_DIR = (
    Path(_raw_upload_dir)
    if Path(_raw_upload_dir).is_absolute()
    else BASE_DIR / _raw_upload_dir
)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

MAX_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB
ALLOWED_EXTENSIONS = {".m4a", ".mp3", ".wav", ".aac", ".amr", ".3gp", ".ogg", ".opus", ".flac", ".mp4", ".webm"}

_raw_cors = os.getenv("CORS_ORIGINS", "*")
CORS_ORIGINS = [o.strip() for o in _raw_cors.split(",") if o.strip()] or ["*"]
