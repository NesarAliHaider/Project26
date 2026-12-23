import logging
import subprocess
from typing import Dict, Any, List
from config import TARGET_ENV, TARGET_CONTAINER

logger = logging.getLogger("Telemetry")

class TelemetryCollector:
    def __init__(self):
        pass

    def collect_telemetry(self, attack_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Collects system telemetry, process execution logs, or container logs
        surrounding the attack execution window.
        """
        logger.info("Collecting telemetry for attack window...")

        logs = []

        # 1. Capture container logs or system audit logs
        if TARGET_ENV.lower() == "docker":
            logs = self._get_docker_logs(attack_result)
        else:
            logs = self._get_local_process_logs(attack_result)

        # 2. Augment with the structured execution record itself as telemetry
        execution_event = {
            "source": "process_execution",
            "timestamp": attack_result.get("timestamp"),
            "technique_id": attack_result.get("technique_id"),
            "command": attack_result.get("command"),
            "returncode": attack_result.get("returncode"),
            "stdout": attack_result.get("stdout"),
            "stderr": attack_result.get("stderr")
        }
        logs.append(execution_event)

        logger.info(f"Collected {len(logs)} telemetry event(s).")
        return logs

    def _get_docker_logs(self, attack_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Retrieves recent logs from the target Docker container.
        """
        try:
            # Get container stdout/stderr logs
            cmd = ["docker", "logs", "--tail", "50", TARGET_CONTAINER]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            raw_logs = result.stdout.splitlines() + result.stderr.splitlines()
            formatted_logs = []

            for line in raw_logs:
                if line.strip():
                    formatted_logs.append({
                        "source": "docker_container_log",
                        "container": TARGET_CONTAINER,
                        "message": line.strip(),
                        "timestamp": attack_result.get("timestamp")
                    })
            return formatted_logs
        except Exception as e:
            logger.warning(f"Could not retrieve docker logs: {e}")
            return []

    def _get_local_process_logs(self, attack_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Retrieves local process information or command history fallback.
        """
        return [{
            "source": "local_execution",
            "message": f"Executed command: {attack_result.get('command')}",
            "timestamp": attack_result.get("timestamp"),
            "exit_code": attack_result.get("returncode")
        }]
