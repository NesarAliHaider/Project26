import json
import logging
import re
import requests
from config import OLLAMA_HOST, OLLAMA_MODEL, OLLAMA_TIMEOUT

logger = logging.getLogger("LLMClient")

class LLMClient:
    def __init__(self, host: str = OLLAMA_HOST, model: str = OLLAMA_MODEL):
        self.host = host.rstrip("/")
        self.model = model
        self.endpoint = f"{self.host}/api/generate"

    def generate(self, prompt: str, system_prompt: str = "", temperature: float = 0.2) -> str:
        """
        Sends a generation request to the local Ollama API.
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": temperature
            }
        }

        if system_prompt:
            payload["system"] = system_prompt

        logger.debug(f"Sending prompt to Ollama model '{self.model}'...")
        try:
            response = requests.post(self.endpoint, json=payload, timeout=OLLAMA_TIMEOUT)
            response.raise_for_status()
            data = response.json()
            return data.get("response", "")
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to communicate with Ollama API at {self.endpoint}: {e}")
            raise RuntimeError(f"Ollama connection error: {e}")

    def generate_json(self, prompt: str, system_prompt: str = "") -> dict:
        """
        Requests structured JSON from Ollama, cleaning markdown code blocks if present.
        """
        json_system = (
            f"{system_prompt}\n\n"
            "CRITICAL: You must output ONLY valid JSON. Do not include explanatory conversational text. "
            "If using markdown code blocks, wrap JSON strictly in ```json ... ```."
        )
        response_text = self.generate(prompt, system_prompt=json_system, temperature=0.1)

        # Clean markdown code blocks
        cleaned = re.sub(r"^```(?:json)?\s*", "", response_text.strip(), flags=re.MULTILINE)
        cleaned = re.sub(r"\s*```$", "", cleaned, flags=re.MULTILINE)

        try:
            return json.loads(cleaned.strip())
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse JSON from LLM response. Response was:\n{response_text}")
            raise ValueError(f"LLM returned invalid JSON: {e}")

    def generate_yaml(self, prompt: str, system_prompt: str = "") -> str:
        """
        Requests YAML from Ollama, cleaning markdown code blocks if present.
        """
        yaml_system = (
            f"{system_prompt}\n\n"
            "CRITICAL: You must output ONLY valid YAML. Do not include explanatory conversational text. "
            "Wrap YAML in ```yaml ... ``` or output raw YAML directly."
        )
        response_text = self.generate(prompt, system_prompt=yaml_system, temperature=0.1)

        # Clean markdown code blocks
        cleaned = re.sub(r"^```(?:yaml)?\s*", "", response_text.strip(), flags=re.MULTILINE)
        cleaned = re.sub(r"\s*```$", "", cleaned, flags=re.MULTILINE)

        return cleaned.strip()
