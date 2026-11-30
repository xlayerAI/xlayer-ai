# XLayer AI

> An active, early-stage research monorepo for scope-bound autonomous security validation, cybersecurity model post-training, and the XLayer AI web experience.

[![Status: Early Development](https://img.shields.io/badge/status-early%20development-f59e0b)](https://github.com/xlayerAI/xlayer-ai)
[![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Security](https://img.shields.io/badge/use-authorized%20security%20research-red)](#responsible-use)

## Overview

XLayer AI is a research and product-development project exploring how purpose-built AI systems can support cybersecurity analysis. The repository currently combines three related workstreams:

1. **XLayer Offensive AI** — A runnable, event-driven research scaffold for explicitly authorized, scope-bound, non-destructive security validation.
2. **XLayer Intelligence Core (XIC)** — Python research code and configuration for a cybersecurity-focused language model, dataset collection, tokenization, inference interfaces, and future post-training/evaluation workflows.
3. **XLayer AI Website** — A React frontend and Flask API that present the project, its planned security tools, a contact flow, and an XIC-style chatbot experience.

The long-term direction is to build reliable AI systems for authorized security testing, vulnerability analysis, threat intelligence, and security engineering. This repository is an early implementation snapshot, not a finished security product.

## Current Status

| Area | Status | What exists today |
| --- | --- | --- |
| Offensive AI core | Active scaffold | Scope policy, event bus, coordinator, non-destructive HTTP metadata worker, CLI, tests, CI, and architecture/post-training docs |
| Website UI | Prototype | React-based landing experience, navigation, product sections, contact UI, and chatbot UI |
| Website API | Prototype | Flask endpoints for chat and contact requests; chat responses are currently keyword-based mocks |
| XIC configuration | Implemented foundation | Typed configuration for model, data, training, generation, distributed execution, quantization, telemetry, and security settings |
| Dataset collection | Experimental | Asynchronous HackerOne collector for publicly disclosed reports, with filtering, retries, JSONL output, and checkpoints |
| Tokenizer/data assets | Partial | Sample cybersecurity text plus tokenizer artifacts are present |
| Model architecture | Scaffold only | Model modules and interfaces are referenced, but the checked-in model implementation is currently empty/incomplete |
| Training/evaluation | Scaffold only | Package interfaces describe these workflows, but a reproducible end-to-end pipeline is not yet present |
| Live XIC integration | Not connected | The website uses a mock Flask response and is not connected to a trained XIC model |
| Autonomous security testing | Early implementation | Safe orchestration foundation exists; exploit execution, browser control, graph memory, and model-driven planning are roadmap items |

## Architecture

```mermaid
flowchart TD
    A[Public cybersecurity data] --> B[Collection and cleaning]
    B --> C[JSONL and tokenizer assets]
    C --> D[XIC model pipeline]
    D --> E[FastAPI inference API]
    D --> F[Streamlit research UI]
    G[React website] --> H[Flask web API]
    H -. planned integration .-> E
    I[Authorized target and scope policy] --> J[Offensive AI coordinator]
    J --> K[Ephemeral safe workers]
    K --> L[Evidence and audit events]
    D -. future planner .-> J
```

The three application paths are currently separate:

- The **web path** is React → Flask → mock chatbot/contact responses.
- The **research path** is data collection/configuration → planned XIC training and inference → FastAPI or Streamlit.
- The **Offensive AI path** is explicit scope policy → coordinator → non-destructive worker → evidence/audit events.

## Repository Layout

```text
.
├── xlayer-offensive-ai/        # Active authorized-security agent scaffold
│   ├── src/                    # Coordinator, scope engine, events, and workers
│   ├── tests/                  # Scope and orchestration tests
│   ├── docs/                   # Architecture and post-training plan
│   └── examples/               # Local-only example scope and demo server
├── xlayer AI -LLM/
│   ├── api/                    # FastAPI inference interface
│   ├── checkpoints/            # Checkpoint metadata/placeholders
│   ├── config/                 # Baseline model configuration
│   ├── data/                   # Raw text, processed data, and tokenizer assets
│   ├── src/xic/                # XIC package foundation and collector
│   ├── ui/                     # Streamlit chatbot interface
│   └── xlayer_llm/             # Alternate/legacy package layout
└── xlayer-ai-website/
    ├── frontend/               # React 19 frontend
    ├── backend/                # Flask API
    ├── backup/                 # Earlier website snapshot
    └── README.md               # Website-specific notes
```

> The LLM directory name contains a space. Quote it in shell commands: `cd "xlayer AI -LLM"`.

## XLayer Offensive AI

`xlayer-offensive-ai/` is the active engineering foundation for XLayer's authorized security-agent research. It starts with the control plane because autonomy is only useful when every action is provably inside a declared target scope.

The current runnable slice provides:

- explicit host, port, scheme, private-network, and request-budget policy;
- fail-closed validation before worker dispatch;
- an asynchronous event bus and central coordinator;
- ephemeral worker execution with structured observations;
- a non-destructive HTTP metadata worker using `HEAD` requests;
- JSON audit output suitable for later graph memory and evaluation;
- unit tests for scope denial and orchestration behavior;
- a CI workflow for every push and pull request.

Quick start:

```bash
cd xlayer-offensive-ai
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
xlayer-offensive plan --scope examples/local-lab.scope.json --target http://127.0.0.1:8000
```

See [`xlayer-offensive-ai/README.md`](xlayer-offensive-ai/README.md), [`ARCHITECTURE.md`](xlayer-offensive-ai/docs/ARCHITECTURE.md), and [`MODEL_POST_TRAINING.md`](xlayer-offensive-ai/docs/MODEL_POST_TRAINING.md) for the design, milestones, evaluation plan, and current limitations.

## XLayer Intelligence Core (XIC)

XIC is the research foundation for a cybersecurity-specialized language model. The present codebase focuses more on configuration and data plumbing than on a complete model implementation.

### Configuration foundation

The typed configuration in `xlayer AI -LLM/src/xic/Config.py` covers:

- model width, depth, attention heads, and tied embeddings;
- RoPE scaling, grouped-query attention, FlashAttention flags, sliding-window attention, and KV-cache behavior;
- SwiGLU/GELU/ReLU feed-forward options and pre/post RMS normalization;
- precision, automatic mixed precision, gradient checkpointing, quantization, and export settings;
- optimizer, scheduler, regularization, checkpointing, and generation controls;
- DDP/FSDP/DeepSpeed settings plus tensor, pipeline, and ZeRO parallelism controls;
- optional mixture-of-experts, profiling, telemetry, experiment tracking, and security filters.

Two configuration snapshots currently coexist:

- `config/model_configs.py`: vocabulary 32,000; embedding size 768; 12 layers; 12 heads; sequence length 1,024.
- `src/xic/Config.py`: model width 2,048; 24 layers; 16 heads; sequence length 4,096, with broader training/runtime settings.

These are development configurations, not evidence of a trained or benchmarked model.

### Dataset collector

`src/xic/hackerone_fetch.py` is an asynchronous collector designed for authorized access to the HackerOne API. It:

- reads credentials from `H1_USERNAME` and `H1_API_TOKEN`;
- requests publicly disclosed reports;
- uses bounded concurrency, exponential retry, and rate-limit handling;
- cleans report text and keeps reports that appear to contain reproducible multi-step chains;
- writes page-based JSONL files under `data/enterprise_dataset/`;
- records progress in `data/checkpoint.json` so collection can resume.

Example environment variables:

```bash
H1_USERNAME=your_hackerone_username
H1_API_TOKEN=your_hackerone_api_token
```

Do not commit `.env`, API tokens, private reports, customer data, or data you are not authorized to collect and process.

### Planned model interfaces

- `api/api_server.py` defines a FastAPI `/predict` interface intended to load a tokenizer and model checkpoint.
- `ui/chatbot_interface.py` defines a Streamlit research interface.
- `src/xic/__init__.py` exposes planned modules for preprocessing, training, inference, evaluation, and utilities.

These interfaces currently reference missing or incomplete model/inference modules and are not runnable end to end from a clean clone.

## Website

The website is a separate product prototype built with React and Flask.

### Frontend

The React frontend includes:

- a responsive cybersecurity-themed landing experience;
- Home, Tools, About, Vision, Blog, and Contact sections;
- an XIC chatbot panel;
- product concepts such as PhishShield, ReconBot, LeakHunter, XBot, and CVE-Explain.

These named tools are product concepts shown by the website. Their complete security engines are not implemented in this repository.

### Backend API

The Flask backend exposes:

| Method | Endpoint | Purpose | Current behavior |
| --- | --- | --- | --- |
| `POST` | `/api/chat` | Accept a user message | Returns mock/keyword-based XIC responses |
| `POST` | `/api/contact` | Accept name, email, and message | Validates fields and prints the submission to the server log |

Chat request example:

```bash
curl -X POST http://127.0.0.1:5001/api/chat \
  -H "Content-Type: application/json" \
  -d '{"message":"Explain CVE analysis"}'
```

## Run the Website Locally

### Prerequisites

- Python 3
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/xlayerAI/xlayer-ai.git
cd xlayer-ai
```

### 2. Start the Flask backend

```bash
cd xlayer-ai-website/backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python server.py
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

The API starts on `http://127.0.0.1:5001`.

### 3. Start the React frontend

Open another terminal from the repository root:

```bash
cd xlayer-ai-website/frontend
npm install
npm start
```

The frontend source currently points its chatbot request at a deployed Render URL. For local development, configure the fetch target to use `http://127.0.0.1:5001/api/chat`.

## Known Gaps

This repository needs stabilization before it can serve as a reproducible platform:

- The XIC model implementation and end-to-end train/evaluate/infer path are incomplete.
- The LLM project does not currently provide one authoritative dependency/lock file.
- `src/xic/` and `xlayer_llm/` contain overlapping package layouts that should be consolidated.
- Some imports, paths, filename casing, and checkpoint names are inconsistent across interfaces.
- The website chatbot is not connected to the XIC FastAPI service.
- The Flask contact endpoint logs submissions instead of using persistent storage or a mail provider.
- Automated tests, CI, model cards, dataset cards, evaluation results, and deployment hardening are not yet present.
- Product statistics and testimonials in the prototype UI should be treated as placeholders until independently verified.

## Roadmap

### Phase 1 — Repository stabilization

- Consolidate the Python package layout and naming conventions.
- Add locked dependencies, environment examples, linting, tests, and CI.
- Make local development reproducible from a clean clone.
- Replace hard-coded frontend API URLs with environment-based configuration.

### Phase 2 — XIC research baseline

- Implement and test the model architecture, tokenizer pipeline, training loop, checkpoint recovery, inference, and evaluation.
- Add dataset provenance, licensing, quality filters, deduplication, and secret/PII scanning.
- Publish reproducible baselines and clearly scoped cybersecurity evaluations.

### Phase 3 — Product integration

- Serve one versioned XIC inference API and connect the website to it.
- Add authentication, authorization, rate limits, observability, persistent storage, and safe error handling.
- Separate demonstrations from production claims and publish measured results.

### Phase 4 — Authorized security agents

- Build sandboxed, scope-bound agents for defensive analysis and authorized security validation.
- Preserve complete audit trails, reproducible evidence, human controls, and non-destructive verification.
- Evaluate reliability, false positives, containment, and recovery before any production deployment.

## Contributing

The project is in early development. Before opening a change:

1. Keep claims tied to reproducible code or measured results.
2. Never add secrets, private vulnerability reports, customer data, or unlicensed datasets.
3. Add tests for behavior you introduce.
4. Keep security testing strictly inside systems you own or have explicit permission to assess.
5. Prefer small, reviewable changes with a clear threat model and rollback path.

## Responsible Use

XLayer AI is intended for lawful research, defensive engineering, education, and explicitly authorized security testing. Do not use this code against systems, accounts, networks, or data without clear permission. Users are responsible for complying with applicable laws, contracts, platform policies, disclosure rules, and data licenses.

## Founder

XLayer AI was founded by **Sandesh Poudel**.

## License

No license file is currently included in this repository. Until a license is added, copyright law applies by default and reuse or redistribution is not automatically granted.
