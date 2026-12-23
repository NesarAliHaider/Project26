import os
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

# Ollama Configuration
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "120"))

# Target Environment Configuration
# Set to a docker container name/ID (e.g., "purple_victim") or "local"
TARGET_ENV = os.getenv("TARGET_ENV", "docker")
TARGET_CONTAINER = os.getenv("TARGET_CONTAINER", "purple_victim")

# Purple Loop Settings
MAX_RETRIES = int(os.getenv("MAX_RETRIES", "3"))
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "./output_rules")

# Ensure output directory exists
os.makedirs(OUTPUT_DIR, exist_ok=True)
