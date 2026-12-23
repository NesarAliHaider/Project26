import logging
import subprocess
import time
from typing import Dict, Any
from llm_client import LLMClient
from config import TARGET_ENV, TARGET_CONTAINER

logger = logging.getLogger("RedTeam")

class RedTeamModule:
    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client

    def generate_attack_command(self, technique_id: str) -> Dict[str, Any]:
        """
        Asks the local LLM to generate a safe, non-destructive simulation command
        for the given MITRE ATT&CK technique ID.
        """
        system_prompt = (
            "You are an expert Red Team operator and adversary simulation engineer. "
            "Your job is to produce safe, non-destructive, atomic commands that simulate specific "
            "MITRE ATT&CK techniques for telemetry collection and detection engineering testing."
        )

        prompt = f"""
Provide a safe, non-destructive command to simulate MITRE ATT&CK technique ID: {technique_id}.

Return a JSON object with the following exact keys:
- "technique_id": "{technique_id}"
- "technique_name": "Name of the technique"
- "description": "Brief description of the simulation action"
- "command": "The exact shell command to execute"
- "expected_indicators": ["list", "of", "expected", "process", "names", "or", "arguments"]
"""
        logger.info(f"Generating safe attack command for MITRE {technique_id} via LLM...")
        attack_spec = self.llm.generate_json(prompt, system_prompt=system_prompt)

        if "command" not in attack_spec:
            raise ValueError(f"LLM generated attack spec missing 'command' key: {attack_spec}")

        return attack_spec

    def execute_attack(self, attack_spec: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes the attack command inside the target environment (Docker container or local sandbox).
        """
        command = attack_spec["command"]
        technique_id = attack_spec.get("technique_id", "UNKNOWN")

        logger.info(f"Executing attack [{technique_id}]: {command}")
        start_time = time.time()

        if TARGET_ENV.lower() == "docker":
            # Execute inside docker container via docker exec
            full_cmd = ["docker", "exec", TARGET_CONTAINER, "sh", "-c", command]
        else:
            # Execute locally in safe sandbox context
            full_cmd = ["sh", "-c", command]

        try:
            result = subprocess.run(
                full_cmd,
                capture_output=True,
                text=True,
                timeout=30
            )
            execution_time = time.time() - start_time

            execution_result = {
                "technique_id": technique_id,
                "command": command,
                "returncode": result.returncode,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip(),
                "timestamp": int(start_time),
                "duration": execution_time,
                "success": result.returncode == 0
            }
            logger.info(f"Attack execution completed with return code {result.returncode}")
            return execution_result

        except subprocess.TimeoutExpired:
            logger.warning(f"Attack command timed out after 30 seconds.")
            return {
                "technique_id": technique_id,
                "command": command,
                "returncode": -1,
                "stdout": "",
                "stderr": "Command timed out",
                "timestamp": int(start_time),
                "duration": 30.0,
                "success": False
            }
        except Exception as e:
            logger.error(f"Failed to execute attack command: {e}")
            return {
                "technique_id": technique_id,
                "command": command,
                "returncode": -1,
                "stdout": "",
                "stderr": str(e),
                "timestamp": int(start_time),
                "duration": 0.0,
                "success": False
            }
