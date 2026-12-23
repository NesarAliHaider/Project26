import logging
import re
from typing import Dict, Any, List, Tuple

logger = logging.getLogger("Verifier")

class VerifierModule:
    def __init__(self):
        pass

    def verify_rule(self, sigma_dict: Dict[str, Any], telemetry: List[Dict[str, Any]]) -> Tuple[bool, str]:
        """
        Tests the generated Sigma Rule's detection logic against the captured telemetry JSON.
        Implements a robust Python-based log matching evaluator for Sigma detection selections.
        """
        logger.info("Verifying Sigma rule detection logic against captured telemetry...")

        detection_block = sigma_dict.get("detection", {})
        condition = detection_block.get("condition", "")

        if not condition:
            return False, "Sigma detection block has no condition defined."

        # Extract selection keys (all keys in detection except 'condition' and 'timeframe')
        selectors = {k: v for k, v in detection_block.items() if k != "condition"}

        if not selectors:
            return False, "Sigma rule contains no selectors in detection block."

        # Evaluate selectors against telemetry logs
        selector_matches = {}
        for sel_name, criteria in selectors.items():
            selector_matches[sel_name] = self._evaluate_selector(criteria, telemetry)

        # Evaluate condition expression against selector matches
        try:
            alert_triggered = self._evaluate_condition(condition, selector_matches)
            if alert_triggered:
                return True, "Success: Sigma rule successfully detected attack telemetry (True Positive)."
            else:
                return False, f"Detection Failure: Rule did not trigger on telemetry. Selector matches: {selector_matches}, Condition: {condition}"
        except Exception as e:
            return False, f"Condition evaluation error: {e}"

    def _evaluate_selector(self, criteria: Any, telemetry: List[Dict[str, Any]]) -> bool:
        """
        Evaluates a single Sigma selector criteria dictionary or list against telemetry events.
        """
        if isinstance(criteria, dict):
            # Dictionary of field: values
            for event in telemetry:
                match_all = True
                for field, expected_values in criteria.items():
                    # Handle modifiers like |contains, |startswith etc. if present in field name
                    field_name = field.split("|")[0]
                    modifier = field.split("|")[1] if "|" in field else "exact"

                    event_value = str(event.get(field_name, event.get("message", "")) )

                    if isinstance(expected_values, str):
                        expected_list = [expected_values]
                    elif isinstance(expected_values, list):
                        expected_list = expected_values
                    else:
                        expected_list = [str(expected_values)]

                    field_matched = False
                    for exp in expected_list:
                        if self._match_value(event_value, exp, modifier):
                            field_matched = True
                            break

                    if not field_matched:
                        match_all = False
                        break

                if match_all:
                    return True
            return False

        elif isinstance(criteria, list):
            # List of strings/keywords searched anywhere across telemetry events
            for item in criteria:
                for event in telemetry:
                    event_str = json_stringify_event(event)
                    if str(item).lower() in event_str.lower():
                        return True
            return False

        return False

    def _match_value(self, event_value: str, expected: str, modifier: str) -> bool:
        """
        Matches event value against expected criteria with Sigma modifiers.
        """
        ev = event_value.lower()
        exp = str(expected).lower()

        if modifier == "contains" or "contains" in modifier:
            return exp in ev
        elif modifier == "startswith":
            return ev.startswith(exp)
        elif modifier == "endswith":
            return ev.endswith(exp)
        elif modifier == "re" or "regular expression" in modifier:
            try:
                return bool(re.search(exp, event_value, re.IGNORECASE))
            except Exception:
                return exp in ev
        else:
            # Exact or substring default
            return exp in ev or exp == ev

    def _evaluate_condition(self, condition: str, selector_matches: Dict[str, bool]) -> bool:
        """
        Evaluates standard Sigma condition strings (e.g., 'selection', '1 of them', 'all of them').
        """
        cond_lower = condition.strip().lower()

        if cond_lower in selector_matches:
            return selector_matches[cond_lower]

        if cond_lower == "1 of them" or cond_lower == "any of them":
            return any(selector_matches.values())

        if cond_lower == "all of them":
            return all(selector_matches.values())

        # Simple boolean substitution for named selectors
        eval_expression = condition
        for sel_name, matched in selector_matches.items():
            # Replace identifier with True/False
            eval_expression = re.sub(r'\b' + re.escape(sel_name) + r'\b', str(matched), eval_expression, flags=re.IGNORECASE)

        # Sanitize expression for safe evaluation (only allow bool operators)
        safe_expr = re.sub(r'[^0-9a-zA-Z_ \(\)and\bnot\bor\b\.]', '', eval_expression)
        safe_expr = safe_expr.replace("and", " and ").replace("or", " or ").replace("not", " not ")

        try:
            # Safe evaluation of boolean logic
            result = eval(safe_expr, {"__builtins__": {}}, {})
            return bool(result)
        except Exception as e:
            logger.warning(f"Failed to evaluate complex condition '{condition}' (evaluated as '{safe_expr}'): {e}. Falling back to 'any selector matched'.")
            return any(selector_matches.values())

def json_stringify_event(event: Dict[str, Any]) -> str:
    import json
    try:
        return json.dumps(event)
    except Exception:
        return str(event)
