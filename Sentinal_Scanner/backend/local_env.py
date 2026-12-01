"""Load local backend configuration without overriding the process environment."""

from pathlib import Path

from dotenv import load_dotenv


ROOT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
BACKEND_ENV_FILE = Path(__file__).resolve().parent / ".env"


def load_backend_env(env_file: Path = BACKEND_ENV_FILE) -> bool:
    return bool(load_dotenv(dotenv_path=env_file, override=False))
