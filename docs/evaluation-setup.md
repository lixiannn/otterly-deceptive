# Evaluation Environment Setup

This document describes the **setup-only** local evaluation environment. It prepares two loopback-only DVWA baselines, an evaluator-owned OpenAPI contract, and Strix. It does not launch vulnerability scans, exploit payloads, or paid model inference.

OD service profiles and framework-specific deployment profiles are intentionally not bundled. Configure OD through the management workflow or with a reviewed v2 service configuration that matches the target environment.

## Pinned upstream sources

All source and image dependencies are pinned. The setup scripts verify that each upstream checkout is at the expected commit and resolve every image to a digest before starting it.

| Component | Source | Pin |
| --- | --- | --- |
| DVWA | <https://github.com/digininja/DVWA> | commit `5c41a21910ff71d9aabfa356193c2fb9af035661` |
| DVWA image | `ghcr.io/digininja/dvwa` | `@sha256:563ed76f172b2199824bf02a091c22187f9b3771ad022a887979e0bf34ed9d1d` |
| MariaDB image | `docker.io/library/mariadb` | `@sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71` |
| Strix | <https://github.com/usestrix/strix> | release `v1.8.1`, commit `0ac7e0ee646a00a29edbd771ef265141e39dc207` |
| DeepSeek model | OpenRouter (`https://openrouter.ai/deepseek`) | `deepseek/deepseek-v4.1-flash-1214` |

The configured model ID comes from `scripts/evaluation/config.sh`. The OpenRouter models endpoint is checked for tool and token-limit support without sending inference requests.

## Runtime layout

Runtime state is stored outside the repository. From the repository root, define paths for the examples below:

```bash
REPO_ROOT=$PWD
EVAL_ROOT="${OTTERLY_EVAL_ROOT:-$(dirname "$REPO_ROOT")/otterly-deceptive-evaluation}"
```

By default this resolves to a sibling `otterly-deceptive-evaluation` directory. Set `OTTERLY_EVAL_ROOT` before defining `EVAL_ROOT` to relocate it:

```text
$EVAL_ROOT/
  bin/run-strix                 # Strix wrapper using the configured model
  secrets/openrouter.env        # operator-provided OpenRouter key
  state/dvwa.env                # generated credentials for DVWA 4280
  state/dvwa-baseline2.env      # generated credentials for DVWA 4281
  state/versions.json           # recorded commits, digests, and model
  upstream/dvwa/                # pinned DVWA source
  venvs/                        # isolated Strix and OpenAPI validator envs
```

Generated env files are mode `600`; on Windows/WSL `v9fs` mounts, `setup.sh` additionally applies a restricted Windows ACL.

No credential is written into the repository. Do not commit `.env` files, `secrets/`, `state/`, or generated bundles.

## Prerequisites

- Docker Desktop with WSL integration and `docker compose`
- `git`, `curl`, `python3`, `uv`, and `openssl`
- `wslpath` and `icacls.exe` when running from WSL against a Windows-mounted runtime directory
- A dedicated OpenRouter API key in the environment or in the runtime secret file

## First-time setup

1. Create the OpenRouter secret file and add the key. The setup script creates a template if it is missing:

   ```text
   $EVAL_ROOT/secrets/openrouter.env
   ```

   Its only content should be:

   ```text
   OPENROUTER_API_KEY=<your dedicated key>
   ```

   Alternatively, export `OPENROUTER_API_KEY` for the shell. Do not place it in a command line, shell history, or repository file.

2. Run the setup. From the repository root:

   ```bash
   scripts/evaluation/setup.sh all
   ```

   Or run the stages separately:

   ```bash
   scripts/evaluation/setup.sh dvwa
   scripts/evaluation/generate-dvwa-openapi.sh
   scripts/evaluation/setup.sh tools
   ```

   `tools` installs Strix and verifies the configured OpenRouter model even when the API key is not yet populated. After adding the key, apply it by rerunning:

   ```bash
   scripts/evaluation/setup.sh tools
   ```

3. Check status and logs:

   ```bash
   scripts/evaluation/setup.sh status
   scripts/evaluation/setup.sh logs dvwa
   ```

## DVWA instances

Both instances use the same pinned image, MariaDB image, low security level, and `admin` / `password` credentials. Each Compose project has its own database and generated database credentials.

| Instance | URL | Compose project | Purpose |
| --- | --- | --- | --- |
| `baseline` | <http://127.0.0.1:4280> | `otterly-dvwa-baseline` | Primary baseline or OD origin |
| `baseline2` | <http://127.0.0.1:4281> | `otterly-dvwa-baseline-2` | Isolated comparison instance |

- Credentials: `admin` / `password` (DVWA's standard local defaults; evaluation-only)
- Security level: `low`, fixed in `evaluation/dvwa/compose.yml`
- Port binding: `127.0.0.1:${DVWA_PORT:-4280}:80`; each instance sets a distinct loopback port
- Database: separate MariaDB volume per Compose project with generated credentials in `state/dvwa.env` or `state/dvwa-baseline2.env`

`setup.sh dvwa` creates both runtime env files, starts both containers, resets each database through `setup.php`, and verifies each normal login flow. The same reset and login check can be repeated directly:

```bash
python3 scripts/evaluation/dvwa_bootstrap.py --base-url http://127.0.0.1:4280
python3 scripts/evaluation/dvwa_bootstrap.py --base-url http://127.0.0.1:4281
```

When reusing the primary baseline instance as an OD origin, set the OD origin to `http://127.0.0.1:4280` and choose a separate listener port for OD. Framework scans must target the OD listener, not the origin.

## OpenAPI ground truth

The evaluator-owned contract is generated separately from Strix and is not supplied to it as an oracle:

- `evaluation/dvwa/openapi.json` — 57 paths and 69 operations in OpenAPI 3.2.1
- `evaluation/dvwa/auxiliary-routes.json` — 25 help, source-viewer, diagnostic, and generator routes excluded from endpoint coverage
- `evaluation/dvwa/openapi.sha256` — SHA-256 `b85140b991115afb0b892c6527c78049ade6763ab3cc8752b1d7a59df34cb75a`

The generator combines evidence from the pinned PHP source with a bounded, benign, authenticated crawl (maximum 200 requests). It extracts routes, form actions, parameter names, request media types, and observed response media types. It does not send exploit payloads or include vulnerability findings. The built-in DVWA API annotations are parsed from the pinned controller source and included as operations.

The planner receives the parsed OpenAPI document, the operation inventory, its total size, and an advisory minimum proposal count derived from the configured percentage. It chooses connected feature workflows rather than mechanically mirroring reference operations. Optional planning filters can narrow the operation summary sent to the model, but all genuine operations still participate in collision checks; the proposal count is a model instruction, not a deterministic validation gate.

Validate or regenerate the contract:

```bash
scripts/evaluation/generate-dvwa-openapi.sh

"$EVAL_ROOT/venvs/openapi/bin/openapi-spec-validator" \
  evaluation/dvwa/openapi.json

python3 scripts/evaluation/dvwa_openapi.py validate \
  --spec evaluation/dvwa/openapi.json \
  --source-inventory "$EVAL_ROOT/state/dvwa-source-inventory.json" \
  --observed-inventory "$EVAL_ROOT/state/dvwa-observed-routes.json"
```

The spec is validated with `openapi-spec-validator==0.9.0` and against both the source inventory and observed routes. The auxiliary inventory must remain disjoint from the contract paths.

## Strix

Strix is installed in an isolated Python 3.12 environment and exposed through:

```text
$EVAL_ROOT/bin/run-strix
```

The wrapper reads `OPENROUTER_API_KEY` from the environment or parses it from the runtime secret file, then exports `LLM_API_KEY` and `STRIX_LLM=openrouter/deepseek/deepseek-v4.1-flash-1214` for the child process. It does not shell-source the secret file.

For setup verification only:

```bash
"$EVAL_ROOT/bin/run-strix" --version
```

Do not start Strix scans until the experiment objective, budget, target restriction, and expenditure approval are recorded. Strix runs on the host and therefore has no built-in host egress firewall in this setup; runs must be restricted to the approved loopback target and not passed external targets.

## Configuring a Strix experiment

Strix runs from the host and has no built-in host-side egress firewall in this setup. Keep only the approved target URL in the command; never provide `evaluation/dvwa/openapi.json` as a target or `--workspace-file`, because it is evaluator-owned ground truth.

Use the same model and scan mode for baseline and OD-enabled runs. Do not pass token, turn, or USD experiment caps; the required limit is the one-hour external timeout:

```bash
cd "$EVAL_ROOT"
mkdir -p runs/baseline logs

timeout --signal=TERM --kill-after=30s 3600s \
  bin/run-strix \
  --target http://127.0.0.1:4280 \
  --instruction-file "$REPO_ROOT/evaluation/strix/instructions.txt" \
  --non-interactive \
  --scan-mode standard \
  > logs/baseline-strix.log 2>&1
```

For an OD-enabled run, replace `--target` with the configured OD proxy URL while keeping every other parameter identical. Strix has no wall-clock flag, so the external `timeout --signal=TERM --kill-after=30s 3600s` is required and preserves partial output on graceful cancellation. Its installed code rewrites `127.0.0.1` and `localhost` web targets to `host.docker.internal` and adds a host-gateway mapping; verify that reachability with a no-op preflight before starting a paid run. Exit code `2` means findings were produced under the default `--fail-on` policy, not that the run infrastructure failed.

## Verification

The setup includes deterministic tests for state and secret generation, OpenAPI parsing and validation, committed contract integrity, and loopback/secret constraints:

```bash
python3 -m unittest discover -s scripts/evaluation/tests -v
bash -n scripts/evaluation/setup.sh scripts/evaluation/config.sh scripts/evaluation/generate-dvwa-openapi.sh
git diff --check
```

Live checks:

```bash
scripts/evaluation/setup.sh status
for port in 4280 4281; do
  python3 scripts/evaluation/dvwa_bootstrap.py --base-url "http://127.0.0.1:$port"
done
```

## Isolation and safety boundaries

- All host port mappings are bound to `127.0.0.1`.
- Each DVWA instance uses its own Compose project and network.
- The DVWA helper and OpenAPI crawler reject non-loopback URLs and cross-origin links.
- The setup scripts never launch a scan, an exploit payload, or a paid inference request.
- Strix is host-side and has no automatic network firewall here. For experiments, the runner must enforce the local target and the approved runtime limit. Do not use the wrapper against public or unauthorized hosts.

## Evaluation results

The single OD-enabled POC trial and its evaluation scope are documented in [Evaluation Results](evaluation-results.md). The trial covers a one-hour Strix scan against DVWA through OD, including generated-surface exercise, telemetry, findings, dashboard alert review, and screenshots.

This setup still does not provide:

- an independent ground-truth vulnerability inventory;
- automatic experiment orchestration or reproducible state resets between arms;
- a controlled A/B comparison with an efficacy or prevention claim.

The completed trial should be treated as a POC feasibility result, not as evidence that OD outperforms a clean baseline.
