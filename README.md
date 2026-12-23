# Autonomous Purple Team Loop AI Agent

An end-to-end, fully automated **Autonomous Purple Team Loop** built in pure Python using local **Ollama** models (Zero cloud API costs). The agent acts as both a Red Team operator (simulating MITRE ATT&CK techniques) and a Blue Team engineer (generating, syntax-validating, verifying, and self-healing Sigma detection rules).

---

## Architecture & Workflow

```
 ┌───────────────┐     1. Generate & Execute     ┌───────────────────┐
 │               │ ──────────────────────────> │                   │
 │   Red Team    │                             │  Target Container │
 │   Module      │ <────────────────────────── │  (Docker Sandbox) │
 └───────────────┘     2. Execution Telemetry  └───────────────────┘
         │                                               │
         │ 3. Attack Spec & Telemetry                    │
         ▼                                               ▼
 ┌───────────────┐     4. Generate Sigma Rule  ┌───────────────────┐
 │   Blue Team   │ ──────────────────────────> │   Telemetry       │
 │   Module      │                             │   Collector       │
 └───────────────┘                             └───────────────────┘
         │                                               │
         │ 5. YAML & Rule Dict                           │
         ▼                                               ▼
 ┌─────────────────────────────────────────────────────────────────┐
 │                       Verifier Module                           │
 │  (Tests Sigma Detection Rule against Telemetry JSON Logs)       │
 └─────────────────────────────────────────────────────────────────┘
         │                                               │
         │ (If fails verification or syntax)             │ (If passes)
         └─────────────< [Self-Healing Feedback] ────────┘
                                                         │
                                                         ▼
                                                Saved Verified Sigma Rule (.yml)
```

---

## Project Structure

- `config.py`: Configuration settings (Ollama URL, model name, target container, max retry limits).
- `llm_client.py`: Raw Python `requests` client for Ollama with robust JSON/YAML markdown sanitization.
- `red_team.py`: Generates safe atomic attack commands for MITRE ATT&CK IDs and executes them safely.
- `telemetry.py`: Collects and structures process execution and container telemetry logs during the attack window.
- `blue_team.py`: Prompts LLM to produce strict Sigma YAML rules and validates YAML syntax and structure.
- `verifier.py`: Evaluates Sigma detection selectors and boolean conditions against captured telemetry.
- `main.py`: Orchestrator driving the complete Purple Loop (`Attack -> Telemetry -> Sigma -> Verify -> Self-Heal`).

---

## Setup & Prerequisites

### 1. Prerequisites
- Python 3.10+
- [Ollama](https://ollama.com/) installed and running locally with a coding model (e.g., `qwen2.5-coder:7b` or `llama3.1:8b`).
- Docker (optional, for isolated containerized victim testing).

### 2. Install Dependencies
```bash
cd purple_loop
pip install requests pyyaml
```

### 3. Start Local Ollama Model
Ensure Ollama is running and your model is pulled:
```bash
ollama serve
# In another terminal:
ollama pull qwen2.5-coder:7b
```

### 4. Setup Test Victim Docker Container (Optional but recommended)
Spin up a lightweight container to act as the isolated target:
```bash
docker run -d --name purple_victim -it alpine:latest sh
```

---

## Usage

Run the orchestrator with any MITRE ATT&CK Technique ID:

```bash
# Run simulation & detection generation for T1082 (System Information Discovery)
python main.py --technique T1082

# Run simulation for T1059.004 (Unix Shell / Command and Scripting Interpreter)
python main.py --technique T1059.004
```

### Environment Variables
You can configure behavior via environment variables:
- `OLLAMA_HOST`: Ollama API URL (default: `http://localhost:11434`)
- `OLLAMA_MODEL`: Ollama model name (default: `qwen2.5-coder:7b`)
- `TARGET_ENV`: Execution environment (`docker` or `local`, default: `docker`)
- `TARGET_CONTAINER`: Docker container name (default: `purple_victim`)
- `MAX_RETRIES`: Maximum self-healing feedback retry loops (default: `3`)

---

## Output

Verified Sigma rules are saved automatically into the `./output_rules/` directory with timestamps (e.g., `output_rules/T1082_20261223_120000.yml`).
