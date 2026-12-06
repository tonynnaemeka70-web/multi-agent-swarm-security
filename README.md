# Multi-Agent Swarm Security

## Project Overview

A Python-based cybersecurity lab demonstrating security controls for communication between multiple AI-style agents.

The project implements a local zero-trust service architecture using:

- Mutual TLS (mTLS)
- RS256 JSON Web Tokens
- JWT replay protection
- Persistent SQLite rate limiting
- Prompt-injection inspection
- Agent quarantine
- Structured security auditing

This is a security engineering and learning project, not a production-ready deployment.

## 1. Architecture

The system contains four Flask services:

| Component | Port | Responsibility |
|---|---:|---|
| Gateway | 5000 | Authenticates requests, validates actions, inspects content, issues scoped JWTs, and forwards requests |
| Supervisor | 5001 | Accepts authenticated tasks and communicates with the Gateway |
| Code Runner Agent (Agent B) | 5002 | Provides predefined system and security status responses |
| Data Retrieval Agent (Agent C) | 5003 | Provides sample security records |

All services bind to `127.0.0.1` and communicate over HTTPS with mutual TLS.

### Request Flow

1. A client submits a task to the Supervisor.
2. The Supervisor authenticates to the Gateway using a shared secret and its mTLS certificate.
3. The Gateway validates the requested agent, action, request schema, and message.
4. The Gateway inspects incoming content for known prompt-injection patterns.
5. The Gateway creates a short-lived, scoped RS256 JWT.
6. The Gateway connects to the destination agent using mTLS.
7. The destination agent validates the JWT and checks replay status.
8. The Gateway inspects the structured agent response.
9. Suspicious responses are blocked and the affected agent is quarantined.
10. Security events are written to a JSON Lines audit log.

## 2. Security Controls

### Mutual TLS

- A project Certificate Authority signs the service certificates.
- Gateway, Supervisor, Agent B, and Agent C use individual service certificates.
- Servers require client certificates signed by the trusted CA.
- TLS 1.2 is the minimum supported protocol version.
- The Gateway verifies destination-agent certificates and presents its own client certificate.

### JWT Authentication and Authorization

- RSA 3072-bit keys with RS256 signing.
- Token lifetime of 60 seconds.
- Issuer, subject, audience, issue time, expiry, JWT ID, delegator, recipient, permitted tool, scope, and delegation-chain claims.
- Agents validate the expected recipient and permitted action.
- Each token is accepted only once through persistent replay protection.

### Replay Protection

`security/replay_protection.py` uses SQLite to record consumed JWT IDs.

- JWT IDs are stored as unique database keys.
- Reuse of an existing JWT ID is rejected.
- Expired token records are removed during token consumption.

### Persistent Rate Limiting

`security/rate_limiter.py` implements SQLite-backed rate limiting.

- Maximum: 10 requests.
- Time window: 60 seconds.
- Requests are tracked by client IP address.
- Excess requests are rejected.


### Prompt-Injection Inspection

`security/prompt_defense.py` provides rule-based content inspection.

- Unicode NFKC normalization.
- Removal of selected zero-width and BOM characters.
- Detection of known prompt-injection patterns.
- Base64 and hexadecimal candidate decoding.
- Bounded recursive inspection of decoded content, up to two levels.
- Recursive inspection of nested dictionaries and lists.
- Maximum inspected text length of 12,000 characters.
- Taint provenance, including the location of inspected content.

The Gateway uses this inspection path for incoming messages and structured agent responses.

### Experimental Semantic Classifier

The module also contains a separate `classify_semantic()` function that calls a locally hosted Ollama model (`qwen2.5:0.5b`). This classifier is experimental and is not integrated into the Gateway active enforcement path.

### Agent Quarantine

`security/quarantine.py` maintains persistent quarantine records in SQLite. The Gateway blocks requests to quarantined agents and can quarantine an agent when suspicious content is detected in its response.

Manage quarantine records with:

- `python scripts/manage_quarantine.py status agent_b`
- `python scripts/manage_quarantine.py quarantine agent_b "Reason for quarantine"`
- `python scripts/manage_quarantine.py release agent_b`

Replace `agent_b` with `agent_c` when managing the other agent.

### Security Auditing

`security/audit_logger.py` writes JSON Lines events to `logs/swarm_audit.jsonl`.

Events can include timestamps, event types, correlation IDs, agent IDs, actions, decisions, reasons, JWT IDs, mTLS peer certificate subjects, and content-taint provenance.

Runtime audit logs and local databases are excluded from Git.


## 3. Technology Stack

- Python 3.12+
- Flask
- PyJWT
- Requests
- Cryptography
- OpenSSL
- SQLite
- pytest
- Ollama (optional; experimental semantic classifier only)

## 4. Installation

Clone the repository:

```bash
git clone https://github.com/tonynnaemeka70-web/multi-agent-swarm-security.git
cd multi-agent-swarm-security
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

OpenSSL must also be installed on the system.


## 5. Security Credential Setup

Generate your own certificates, private keys, and gateway secret for each local installation. Never share or commit private keys or secrets.

Create the required directories:

```bash
mkdir -p security/certs/ca security/certs/services security/keys
```

Generate a local Root CA:

```bash
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes -keyout security/certs/ca/root_ca.key -out security/certs/ca/root_ca.crt -subj "/C=NG/ST=Lagos/O=Multi-Agent Swarm Security/OU=Certificate Authority/CN=Multi-Agent Swarm Root CA"
chmod 600 security/certs/ca/root_ca.key
```

Generate the RSA key pair used for JWT signing:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out security/keys/jwt_private.pem
openssl pkey -in security/keys/jwt_private.pem -pubout -out security/keys/jwt_public.pem
chmod 600 security/keys/jwt_private.pem
```

Generate the Gateway shared secret:

```bash
openssl rand -hex 32 > security/.gateway_client_secret
chmod 600 security/.gateway_client_secret
```

Generate individual TLS private keys and certificates for the Gateway, Supervisor, Agent B, and Agent C. Sign each certificate with your local Root CA and use its matching `.ext` file from `security/certs/services/` to apply the required certificate extensions.

Keep all service private keys and the Root CA private key secret. The public certificates and JWT public key must match the keys generated for your installation.

The repository already includes the four required extension files: gateway.ext, supervisor.ext, agent_b.ext, and agent_c.ext.

Generate the four service certificates and private keys with the following commands. Run them from the repository root after creating the Root CA:

```bash
for service in gateway supervisor agent_b agent_c; do case "$service" in gateway) subject="/CN=localhost/OU=Gateway";; supervisor) subject="/CN=supervisor/OU=Supervisor";; agent_b) subject="/CN=agent-b/OU=Agent B";; agent_c) subject="/CN=agent-c/OU=Agent C";; esac; openssl genrsa -out "security/certs/services/${service}.key" 2048; openssl req -new -key "security/certs/services/${service}.key" -out "security/certs/services/${service}.csr" -subj "$subject"; openssl x509 -req -in "security/certs/services/${service}.csr" -CA security/certs/ca/root_ca.crt -CAkey security/certs/ca/root_ca.key -CAcreateserial -out "security/certs/services/${service}.crt" -days 825 -sha256 -extfile "security/certs/services/${service}.ext"; chmod 600 "security/certs/services/${service}.key"; done
```

## 6. Running the Services

Start each service in a separate terminal from the project root. Activate the virtual environment in each terminal and use `PYTHONPATH=.`:

Gateway:

```bash
PYTHONPATH=. python gateway/agent_mesh_gateway.py
```

Agent B (Code Runner):

```bash
PYTHONPATH=. python agents/code_runner_agent.py
```

Agent C (Data Retrieval):

```bash
PYTHONPATH=. python agents/data_retrieval_agent.py
```

Supervisor:

```bash
PYTHONPATH=. python agents/supervisor_agent.py
```

The services listen locally on these ports:

- Gateway: `https://127.0.0.1:5000`
- Supervisor: `https://127.0.0.1:5001`
- Agent B: `https://127.0.0.1:5002`
- Agent C: `https://127.0.0.1:5003`

Start Agent B and Agent C before the Gateway and Supervisor. Keep all four terminals running during testing.

## 7. Available API Endpoints

### Supervisor

- `GET /` — service information.
- `GET /health` — health check.
- `POST /task` — submit a task for delegation.

### Gateway

- `GET /` — service information.
- `GET /health` — health check.
- `POST /forward/<agent_id>` — authenticated task forwarding.

### Agent B

- `POST /execute` — protected execution of predefined actions.

### Agent C

- `GET /records` — protected retrieval of sample security records.

### Supported Actions

- Agent B: `system_check`, `security_status`.
- Agent C: `read_records`.

Gateway forwarding accepts JSON containing `action` and `message`. The endpoint also requires the `X-Gateway-Key` authentication header.

Example request body:

```json
{
  "action": "system_check",
  "message": "Check service status"
}
```

## 8. Running the Test Suite

Run the automated tests from the repository root:

```bash
PYTHONPATH=. pytest -q
```

The tests cover authentication, JWT validation, replay protection, mTLS, rate limiting, quarantine, prompt-injection inspection, audit logging, and Gateway request validation.

## 9. Current Limitations

- This is a local security research and learning project, not a production-ready platform.
- The Code Runner Agent returns predefined responses; it does not execute arbitrary code.
- The Data Retrieval Agent uses static sample security records.
- Rule-based prompt inspection cannot detect every possible prompt injection.
- The Ollama semantic classifier is experimental and is not part of the Gateway enforcement path.
- SQLite provides local persistence but is not configured for distributed or high-availability deployment.
- Production deployment would require additional key management, monitoring, operational controls, and security testing.

## 10. Project Structure

- `agents/` — Supervisor, Code Runner, and Data Retrieval services.
- `gateway/` — Gateway API and request forwarding.
- `security/` — JWT authentication, mTLS, replay protection, rate limiting, quarantine, prompt defense, and audit logging.
- `scripts/` — Administrative utilities, including quarantine management.
- `tests/` — Automated security and application tests.
- `logs/` — Runtime audit logs; excluded from Git.
- `requirements.txt` — Python dependencies.
- `README.md` — Project documentation.

## 11. Project Objective

This project demonstrates a layered zero-trust security architecture for a multi-agent AI environment. It combines cryptographic identity, scoped authorization, mutual TLS, replay protection, persistent rate limiting, untrusted-content inspection, agent quarantine, and security audit trails.

The goal is to explore how security controls can reduce risks when multiple AI agents communicate and delegate tasks across services.
