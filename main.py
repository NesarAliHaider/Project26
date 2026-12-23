import argparse
import json
import logging
import os
import sys
from datetime import datetime

from config import OUTPUT_DIR, MAX_RETRIES, TARGET_ENV, TARGET_CONTAINER
from llm_client import LLMClient
from red_team import RedTeamModule
from telemetry import TelemetryCollector
from blue_team import BlueTeamModule
from verifier import VerifierModule

logger = logging.getLogger("PurpleLoopOrchestrator")

def run_purple_loop(technique_id: str) -> bool:
    """
    Executes the complete Autonomous Purple Team Loop:
    Attack -> Telemetry -> Sigma Rule -> Verify -> Self-Heal Loop
    """
    logger.info("=" * 70)
    logger.info(f"STARTING AUTONOMOUS PURPLE TEAM LOOP FOR TECHNIQUE: {technique_id}")
    logger.info(f"Target Environment: {TARGET_ENV} (Container: {TARGET_CONTAINER})")
    logger.info("=" * 70)

    llm = LLMClient()
    red_team = RedTeamModule(llm)
    telemetry_collector = TelemetryCollector()
    blue_team = BlueTeamModule(llm)
    verifier = VerifierModule()

    # Step 1: Red Team Action (Generate & Execute Attack)
    try:
        attack_spec = red_team.generate_attack_command(technique_id)
        logger.info(f"Generated Attack Spec: {attack_spec.get('technique_name')} ({technique_id})")
        logger.info(f"Command: {attack_spec.get('command')}")
    except Exception as e:
        logger.error(f"Red Team generation failed: {e}")
        return False

    attack_result = red_team.execute_attack(attack_spec)
    if not attack_result["success"]:
        logger.warning(f"Attack execution returned non-zero code or failed: {attack_result.get('stderr')}")
        # Proceed anyway as telemetry may still have captured execution artifacts

    # Step 2: Telemetry Collection
    telemetry_logs = telemetry_collector.collect_telemetry(attack_result)

    # Step 3 & 4: Blue Team Sigma Generation & Verification Self-Healing Loop
    feedback = ""
    sigma_yaml = ""
    sigma_dict = {}

    for attempt in range(1, MAX_RETRIES + 1):
        logger.info("-" * 50)
        logger.info(f"PURPLE LOOP ATTEMPT {attempt}/{MAX_RETRIES}")
        logger.info("-" * 50)

        try:
            # Generate Sigma Rule
            sigma_yaml = blue_team.generate_sigma_rule(
                technique_id=technique_id,
                attack_spec=attack_spec,
                telemetry=telemetry_logs,
                feedback=feedback
            )

            # Validate Syntax
            is_valid_syntax, syntax_msg, sigma_dict = blue_team.validate_sigma_syntax(sigma_yaml)
            if not is_valid_syntax:
                logger.error(f"Attempt {attempt}: Sigma YAML syntax validation failed: {syntax_msg}")
                feedback = f"Your previous Sigma rule failed YAML syntax or structure validation with error: {syntax_msg}. Please fix."
                continue

            logger.info(f"Attempt {attempt}: Sigma YAML syntax validated successfully.")

            # Verify against Telemetry
            is_verified, verify_msg = verifier.verify_rule(sigma_dict, telemetry_logs)
            if not is_verified:
                logger.warning(f"Attempt {attempt}: Sigma verification failed: {verify_msg}")
                feedback = f"Your previous Sigma rule passed YAML syntax, but failed verification against the attack telemetry with error: {verify_msg}. Adjust the selection keywords or condition to ensure it detects the attack."
                continue

            logger.info(f"Attempt {attempt}: Sigma rule verified successfully! True positive confirmed.")
            break

        except Exception as e:
            logger.error(f"Attempt {attempt} encountered exception: {e}")
            feedback = f"Encountered exception during generation/verification: {str(e)}"
    else:
        logger.error(f"Purple Team Loop exhausted all {MAX_RETRIES} retries without successful verification.")
        # Save last generated rule anyway for review
        if sigma_yaml:
            failed_path = os.path.join(OUTPUT_DIR, f"{technique_id}_failed.yml")
            with open(failed_path, "w", encoding="utf-8") as f:
                f.write(sigma_yaml)
            logger.info(f"Saved failed rule to {failed_path}")
        return False

    # Save Verified Sigma Rule
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{technique_id}_{timestamp_str}.yml"
    output_path = os.path.join(OUTPUT_DIR, filename)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(sigma_yaml)

    logger.info("=" * 70)
    logger.info(f"PURPLE TEAM LOOP COMPLETED SUCCESSFULLY")
    logger.info(f"Verified Sigma Rule saved to: {output_path}")
    logger.info("=" * 70)
    return True

def main():
    parser = argparse.ArgumentParser(description="Autonomous Purple Team Loop AI Agent")
    parser.add_argument(
        "--technique",
        type=str,
        default="T1082",
        help="MITRE ATT&CK Technique ID to simulate and detect (default: T1082 - System Information Discovery)"
    )
    args = parser.parse_args()

    success = run_purple_loop(args.technique)
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
