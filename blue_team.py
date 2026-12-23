import json
import logging
import yaml
from typing import Dict, Any, List, Tuple
from llm_client import LLMClient

logger = logging.getLogger("BlueTeam")

class BlueTeamModule:
    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client

    def generate_sigma_rule(self, technique_id: str, attack_spec: Dict[str, Any], telemetry: List[Dict[str, Any]], feedback: str = "") -> str:
        """
        Feeds telemetry and attack specs to the LLM to generate a strict YAML Sigma Detection Rule.
        """
        system_prompt = (
            "You are an expert Blue Team detection engineer and Sigma rule author. "
            "You write robust, accurate Sigma rules in strict YAML format to detect adversary techniques "
            "based on captured telemetry and MITRE ATT&CK framework specifications."
        )

        feedback_section = ""
        if feedback:
            feedback_section = f"\n\nPREVIOUS ATTEMPT FAILED WITH ERROR/FEEDBACK:\n{feedback}\nPlease fix the rule accordingly."

        prompt = f"""
Generate a valid Sigma detection rule in strict YAML format for MITRE ATT&CK technique: {technique_id}.

Attack Specification:
{json.dumps(attack_spec, indent=2)}

Captured Telemetry / Execution Artifacts:
{json.dumps(telemetry, indent=2)}
{feedback_section}

Requirements for the Sigma Rule:
1. Valid Sigma format (must include title, id, status, description, author, references, logsource, detection).
2. 'logsource' should target process creation or command execution (e.g., product: linux, service: auditd or container execution).
3. 'detection' section must contain specific search keywords or command line regex/strings derived from the attack command and telemetry.
4. 'condition' must correctly evaluate the detection selectors (e.g., selection).
5. Output ONLY the raw YAML enclosed in ```yaml ... ``` or plain YAML without conversational chatter.
"""

        logger.info(f"Generating Sigma rule for {technique_id} via LLM...")
        yaml_output = self.llm.generate_yaml(prompt, system_prompt=system_prompt)
        return yaml_output

    def validate_sigma_syntax(self, yaml_content: str) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Validates the YAML syntax of the generated Sigma rule and checks basic required Sigma fields.
        """
        try:
            parsed = yaml.safe_load(yaml_content)
            if not isinstance(parsed, dict):
                return False, "Parsed YAML is not a dictionary/mapping object.", {}

            # Check essential Sigma keys
            required_keys = ["title", "logsource", "detection"]
            missing = [k for k in required_keys if k not in parsed]
            if missing:
                return False, f"Missing required Sigma fields: {missing}", {}

            if "detection" not in parsed or not isinstance(parsed["detection"], dict):
                return False, "Sigma rule missing valid 'detection' dictionary block.", {}

            if "condition" not in parsed["detection"]:
                return False, "Sigma rule detection block missing 'condition'.", {}

            return True, "Syntax and structure valid", parsed

        except yaml.YAMLError as e:
            return False, f"YAML parsing error: {e}", {}
        except Exception as e:
            return False, f"Validation error: {e}", {}
