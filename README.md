# Adaptive Hashing Encryption (AHE)

**Independent cryptographic research and engineering prototype**

AHE explores modular encryption workflows, post-quantum cryptographic integration, key-management boundaries, and the engineering requirements of cryptographic agility.

- **Research portal:** https://ahe-sdk.vercel.app
- **Source:** https://github.com/hak3du/AHE_SDK
- **Status:** Experimental prototype — validation in progress

> **Security notice:** AHE has not been independently audited or formally verified. The current KEM key-establishment and API response paths require correction. Do not use this prototype to protect production systems, sensitive information, or real credentials.

## Research scope

The project brings together several areas for investigation:

- Authenticated symmetric encryption using AES-GCM.
- Password-based key derivation for metadata protection using PBKDF2.
- Experimental SHA3-512-based key-derivation logic.
- Experimental integration with the Open Quantum Safe (liboqs) KEM interface.
- Input entropy measurement and heuristic anomaly indicators.
- A Python/FastAPI service interface.

The presence of a component in the source code is not evidence that the complete cryptographic construction is secure. Entropy and anomaly indicators are diagnostics only; they are not cryptographic controls.

## Architecture under investigation

The intended workflow is:

1. Accept application data.
2. Run experimental input diagnostics.
3. Establish a post-quantum shared secret through a KEM.
4. Derive encryption keys using a reviewed, context-bound KDF.
5. Encrypt with an authenticated-encryption construction.
6. Store a versioned ciphertext envelope and the metadata required for recovery.

**Important:** steps 3–4 are not currently validated. The implementation must be corrected so that the KEM shared secret is actually incorporated into key derivation and is recoverable through the corresponding decapsulation operation. The current decrypt path does not yet demonstrate that property.

## Current implementation status

| Area | Source-level status | Validation status |
|---|---|---|
| AES-GCM primitives | Present in `core/core.py` | Requires complete round-trip and tamper tests |
| PBKDF2 metadata protection | Present | Parameters and lifecycle require review |
| SHA3-512 derivation | Present | Key schedule requires redesign and review |
| liboqs KEM calls | Experimental calls present | Shared-secret flow is incorrect |
| Entropy diagnostics | Present | Heuristic only; not a security boundary |
| FastAPI routes | `/health`, `/encrypt`, `/decrypt` | Contract and runtime tests required |
| NIST ML-KEM alignment | Research reference | Standards compatibility not demonstrated |

The NIST ML-KEM standard (FIPS 203) is a relevant reference for the post-quantum key-establishment work. This repository does not claim certification, conformance, or interoperability.

## Local development

The service is a Python application. A local environment can be prepared with:

```bash
git clone https://github.com/hak3du/AHE_SDK.git
cd AHE_SDK

python -m venv .venv

# Windows PowerShell
.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

The experimental KEM path also depends on a compatible Open Quantum Safe liboqs installation and Python bindings. Install and verify those separately for your operating system.

Run the API locally:

```bash
uvicorn api:app --host 127.0.0.1 --port 8000 --reload
```

Local API documentation:

- Health: http://127.0.0.1:8000/health
- Swagger UI: http://127.0.0.1:8000/docs
- ReDoc: http://127.0.0.1:8000/redoc

Only use synthetic test messages and disposable credentials in this research environment. Do not expose the prototype API publicly.

## API surface

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service health |
| POST | `/encrypt` | Experimental encryption request |
| POST | `/decrypt` | Experimental decryption request |

The current request schemas are defined in `schemas.py`. The encrypt/decrypt routes are not a stable integration contract until the KEM flow, ciphertext envelope, storage selection, and response fields have been corrected and tested.

## Validation priorities

1. Correct KEM encapsulation/decapsulation and use the shared secret in a context-bound KDF.
2. Define a versioned ciphertext envelope with explicit algorithm identifiers and authenticated metadata.
3. Add deterministic test vectors and negative tests for tampering, wrong credentials, malformed inputs, and algorithm mismatch.
4. Verify the exact ML-KEM parameter set and liboqs version; document standards mapping and interoperability results.
5. Harden the service boundary: authentication, request limits, rate limiting, restrictive CORS, secret-safe logging, and controlled storage.
6. Benchmark the complete workflow and invite independent cryptographic review.

## Contributing and research collaboration

Technical review is welcome, especially reproducible findings about the key schedule, KEM integration, envelope format, interoperability, and threat model.

Please open an issue describing the proposed change before making significant architectural changes.

## License

See [LICENSE](LICENSE) for the repository's licensing terms.

---

AHE is an ongoing research effort. Claims will be updated as implementation, testing, and independent review produce verifiable evidence.
