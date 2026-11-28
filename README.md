# SOCopilot

**An AI-Powered Virtual Assistant for Automated SOC Alert Triage and Threat Classification**

SOCopilot is an academic prototype that helps a Security Operations Center (SOC) analyst with the first pass of alert triage. It takes an authentication alert, adds context about the user, the destination server and the source IP, asks a large language model (LLM) for a structured verdict, and shows the result to a human analyst who makes the final decision.

> **Decision support, not decision replacement.** The AI proposes. The analyst accepts or overrides.

## Terms used

- **Threat** (true positive): the alert is a genuine malicious, unauthorized or policy-violating event.
- **Benign** (false positive): the alert fired, but the activity is harmless, for example an authorized scanner, a user typo or an approved trip.

## How it works

```
alert -> enrichment (user, asset, IP context) -> LLM triage -> structured JSON -> analyst review
```

1. **Alerts** are simulated login alerts (JSON), such as brute force, password spraying, impossible travel and service-account misuse.
2. **Enrichment** (`src/enrichment.py`) attaches user role and hours, server criticality and IP reputation to each alert.
3. **Triage** (`src/triage.py`) sends the enriched alert to the LLM with a system prompt and requires one JSON object: verdict, confidence, severity, MITRE ATT&CK technique ID, reasoning and recommended action. Replies are parsed and validated, with a retry on bad output.
4. **Batch runs** (`src/run_batch.py`) triage every alert and store each run in SQLite, so experiments are repeatable.
5. **Evaluation** (`src/evaluate.py`, `src/compare_runs.py`) scores runs against a separate answer key the model never sees.
6. **Dashboard** (`app/app.py`) lets an analyst browse alerts and AI triage, record agree or disagree decisions with notes, and view evaluation results.

The dashboard reads stored triage results. It does not call the LLM live.

## Screenshots

![Alert triage view](docs/screenshots/01-triage.png)
![Analyst review](docs/screenshots/02-review.png)
![Evaluation tab](docs/screenshots/03-evaluation.png)

## Project structure

```
SOCopilot/
  app/app.py               Streamlit dashboard
  data/
    alerts.json            30 simulated alerts (16 threats, 14 benign)
    labels.json            answer key (never shown to the model)
    users.json             user context
    assets.json            server context
    ip_reputation.json     IP context
    heldout/               10 additional alerts with their own labels and context
  src/
    config.py              dataset and database selection
    enrichment.py          attaches context to alerts
    triage.py              prompt, LLM call, JSON validation
    run_batch.py           triage all alerts, save to SQLite
    evaluate.py            score one run
    compare_runs.py        compare all runs
    show_reasoning.py      print the AI reasoning for one alert
    make_heldout.py        regenerate the held-out dataset
    check_api.py, diagnose.py, list_models.py, list_text_models.py   connection helpers
  requirements.txt
```

## Setup (Windows, PowerShell)

Requires Python 3.10 or newer.

```powershell
git clone https://github.com/varu2/SOCopilot.git
cd SOCopilot
py -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks the activation script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

### Configure the LLM

Create a file named `.env` in the project root (it is git-ignored, never commit it):

```
LLM_API_KEY=your_key_here
LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
LLM_MODEL=gemini-flash-lite-latest
```

The project uses the `openai` Python package pointed at Gemini's OpenAI-compatible endpoint. Any provider with a compatible endpoint (for example Groq) works by changing these three lines.

Test the connection:

```powershell
py src/check_api.py
```

## Usage

Run these from the project root with the virtual environment active.

```powershell
py src/triage.py 3           # triage one alert (position 3 in the list, counting from 0)
py src/run_batch.py          # triage all 30 alerts and save a run
py src/evaluate.py           # score the latest run
py src/compare_runs.py       # compare every run
py -m streamlit run app/app.py
```

### Held-out set and prompt versions

Two environment variables switch the dataset and the prompt. They last only for that terminal session.

```powershell
$env:DATASET = "heldout"      # use data/heldout and its own results database
$env:PROMPT_VERSION = "v1"    # v1 = original prompt, v2 = adds true/false-positive definitions (default)
py src/run_batch.py
py src/compare_runs.py
Remove-Item Env:DATASET
Remove-Item Env:PROMPT_VERSION
```

To rebuild the held-out files: `py src/make_heldout.py`.

## Results

Model: `gemini-flash-lite-latest`. Positive means a real threat.

**Main set (30 alerts)**

| Prompt | Runs | Accuracy | Precision | Recall | F1 | Severity exact | MITRE exact (16 threats) |
|---|---|---|---|---|---|---|---|
| v1 | 3 | 96.7% (every run) | 94.1% | 100% | 97.0% | 27-28 / 30 | 10-12 |
| v2 | 2 | 100% (both runs) | 100% | 100% | 100% | 27-29 / 30 | 13 |

The only v1 error was ALR-004, a service account failing after its password expired. The AI's reasoning identified the benign cause but its verdict said threat. Prompt v2 added definitions of the two verdicts and a rule that the verdict must agree with the reasoning, which fixed it without changing any other verdict.

**Held-out set (10 new alerts)**

| Prompt | Runs | Accuracy | Severity exact | MITRE exact (5 threats) |
|---|---|---|---|---|
| v1 | 3 | 100% | 9 / 10 | 2-3 |
| v2 | 3 | 100% | 9 / 10 | 3 |

Both prompts classified every held-out alert correctly in every run, so this set could not separate them. Prompt v2 did not degrade performance.

## Limitations

- **Small, simulated data.** 30 alerts plus 10 held-out, one alert category (authentication), and no real SIEM feed. Results show feasibility, not production accuracy.
- **Single labeler.** The answer key reflects one person's judgment. Several MITRE alternatives chosen by the model are defensible.
- **Prompt v2 was written after seeing the ALR-004 error on the same 30 alerts.** Its improvement there is a development-set result. The held-out set was meant to test generalization but turned out too easy to separate the prompts.
- **Run-to-run variation.** Verdicts were stable, but severity and MITRE technique varied slightly between runs. Randomness was not fixed.
- **One model and provider.** The `-latest` model name is an alias and may change over time.
- **Batch results only.** The dashboard does not call the model live.

## Ethics and safety

The data is simulated and IP addresses use reserved documentation and private ranges. API keys are kept in `.env` and excluded from version control. The tool is designed so that a human analyst reviews every AI verdict.

## Possible future work

Live SIEM (Splunk) integration, more alert categories, live triage in the dashboard, a harder held-out set, fixed model randomness and fallback models, and a larger independently labelled dataset.

## Author

Varun CN
