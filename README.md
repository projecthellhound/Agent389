 <p align="center">
  <img src="Assets/Banner.png" alt="Agent389 Banner" width="1500">
</p>

<p align="center">
  <h1 align="center">Agent389</h1>
  <p align="center">
    <b>Autonomous LDAP Injection Detection & Security Assessment Engine</b>
  </p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.0-blue.svg?style=flat-square" alt="Version">
  <img src="https://img.shields.io/badge/License-GPL--3.0-green.svg?style=flat-square" alt="License">
  <img src="https://img.shields.io/badge/Python-3.9+-blue.svg?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey.svg?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/PROJECT-HELLHOUND-c0392b.svg?style=flat-square" alt="Project Hellhound">
</p>

---

## Overview

Agent389 is an autonomous LDAP injection detection and security assessment framework designed to identify, analyze, and validate vulnerabilities in LDAP-backed applications.

It combines automated attack-surface discovery, multi-vector vulnerability detection, directory service fingerprinting, adaptive payload mutation, and controlled LDAP enumeration into a modular assessment engine.

Unlike conventional vulnerability scanners that rely on isolated response signatures, Agent389 correlates multiple detection signals, including boolean response differentials, timing variations, error-based indicators, and out-of-band interactions, to establish stronger evidence of potential LDAP injection vulnerabilities.

The framework is designed around a modular architecture, providing granular control over reconnaissance, detection, verification, enumeration, and assessment workflows.

Agent389 is intended for authorized penetration testing, security research, and controlled vulnerability assessment.

## Architecture Features

| Layer | Module | Responsibility |
|---|---|---|
| 01 | Engine | Coordinates assessment phases, execution workflows, and scan state management. |
| 02 | Discovery | Identifies application endpoints, input parameters, and potential LDAP injection vectors. |
| 03 | Detection | Analyzes boolean, timing, error-based, and out-of-band detection signals. |
| 04 | Verification | Correlates detection evidence and generates vulnerability proof-of-concept results. |
| 05 | Extraction | Performs controlled blind LDAP attribute enumeration where explicitly authorized. |
| 06 | Intelligence | Maintains stateful assessment context and supports payload optimization. |
| 07 | Mutation | Applies configurable payload transformations for evaluating input-filtering behavior. |
| 08 | Fingerprinting | Identifies potential directory service implementations and backend characteristics. |
| 09 | Reporting | Organizes findings and exports assessment results. |

## Core Capabilities

- **Autonomous Parameter Discovery:** Identifies potential injection points across supported application inputs, including JSON keys, form fields, and URI parameters.
- **Multi-Signal Detection:** Correlates boolean, timing, error-based, and out-of-band signals to identify potential LDAP injection vulnerabilities.
- **Three-Stage Verification:** Uses differential analysis and evidence correlation to strengthen vulnerability confirmation.
- **Directory Schema Fingerprinting:** Performs passive and active identification of potential LDAP implementations, including Active Directory, OpenLDAP, and 389 Directory Server.
- **Adaptive Rate Control:** Provides configurable request throttling and execution budgets to manage assessment intensity.
- **Payload Mutation:** Supports configurable payload transformations for evaluating filtering and input-validation mechanisms.
- **Stateful Assessment:** Maintains assessment context for evaluating second-order and deferred injection scenarios.
- **Blind LDAP Enumeration:** Supports controlled extraction of LDAP attributes when explicitly enabled.
- **Session Management:** Supports authenticated assessments through cookies, custom headers, and form-based authentication.
- **Structured Reporting:** Exports assessment findings in JSON and SARIF formats, with optional NDJSON audit trails.

## Technology Stack

| Component | Technology |
|---|---|
| Primary Language | Python |
| Execution Interface | Command-Line Interface (CLI) |
| Assessment Engine | Modular Detection and Verification Pipeline |
| Discovery | Automated Endpoint and Parameter Analysis |
| Detection | Boolean / Timing / Error / OOB Analysis |
| Payload Processing | Configurable Mutation Engine |
| Authentication | Cookies / Custom HTTP Headers / Form Authentication |
| Assessment State | Stateful Execution and Checkpoint Management |
| Reporting | JSON / SARIF / NDJSON |
| Platforms | Linux / Windows |

---

## Installation & Deployment

Agent389 installs into its **own dedicated virtual environment**, isolated from system Python and from every other tool on the machine. Nothing is ever installed globally, and no symlink is created outside the project directory -- `pip show agent389`, `which agent389`, and every import Agent389 makes at runtime all resolve to files under `Agent389/.venv/`, not to `/usr/local/bin` or any shared site-packages.

### 1. Prerequisites

Install the following before setting up Agent389.

| Requirement | Minimum Version |
|---|---|
| Python | 3.9+ (includes `venv`) |
| Git | Latest stable |
| Operating System | Linux / Windows |
| Network Access | Required for authorized target assessments, and for `pip` to fetch dependencies on first install |

Verify your environment:

```bash
python3 --version
git --version
python3 -m pip --version
```

If `python3 -m pip --version` fails, install your distribution's `python3-pip` and `python3-venv` packages first (e.g. `sudo apt-get install python3-pip python3-venv` on Debian/Ubuntu) -- `install.sh` deliberately does not do this for you, since it would mean changing something outside this project directory.

### 2. Clone Repository

```bash
git clone https://github.com/project-hellhound-org/Agent389.git
cd Agent389
```

### 3. Project Directory Structure

```text
Agent389/
├── .venv/              # created by install.sh -- Agent389's OWN interpreter, pip, and installed packages
│   ├── bin/            #   .venv/bin/python3, .venv/bin/pip, .venv/bin/agent389 all live here
│   ├── lib/
│   └── pyvenv.cfg
├── core/               # all orchestration, discovery, detection, scanning, enumeration, reporting logic
├── tests/              # live tests against a real local Flask + mock-LDAP target (no network mocking)
├── main.py             # root entry point (`python3 main.py ...`); also setup.py's console-script target
├── setup.py            # package metadata + entry_points (installs the `agent389` command into .venv/bin/)
├── requirements.txt     # pinned runtime dependencies, installed into .venv only
├── install.sh           # one-shot isolated install script (see below)
└── README.md
```

### 4. Install (one script, fully isolated)

```bash
chmod +x install.sh
./install.sh
```

This creates `Agent389/.venv` (if it doesn't already exist), upgrades `pip` inside it, installs everything in `requirements.txt`, and then installs Agent389 itself in editable mode (`pip install -e .`) -- all inside that one directory. It is safe to re-run: an existing, working `.venv` is reused rather than recreated. To force a completely fresh environment:

```bash
./install.sh --clean
```

### 5. Activate and Verify

```bash
source .venv/bin/activate   # now `python`, `pip`, and `agent389` all resolve inside .venv

which python                # -> .../Agent389/.venv/bin/python
which pip                   # -> .../Agent389/.venv/bin/pip
which agent389               # -> .../Agent389/.venv/bin/agent389

python --version
python -m pip show agent389  # confirms the installed package, its version, and its editable project location
python -m pip check          # confirms no broken/conflicting requirements inside this venv

agent389 --help
agent389 --version
```

You do not have to activate the venv to use Agent389 -- every command above also works with the explicit path, e.g. `.venv/bin/agent389 --help`, which is exactly what `install.sh` itself uses internally.

### 6. Dependency & Command Isolation

- Every dependency (`requests`, `beautifulsoup4`, `rich`, `hellhound-spider`, and their own transitive dependencies) is installed **only** inside `Agent389/.venv/lib/.../site-packages` -- never into the system Python, and never into another project's virtual environment.
- The `agent389` command is the console-script entry point setuptools generates at `Agent389/.venv/bin/agent389` from `setup.py`'s `entry_points` (`agent389 = main:main`) -- it is not a hand-written wrapper script and nothing is symlinked into `/usr/local/bin` or any other shared location.
- Running `agent389` from any working directory, once its `.venv` is activated (or by its full `.venv/bin/agent389` path), always imports Agent389's own `core/` package from this project's `.venv/lib/.../site-packages` (installed there in **editable** mode, so it tracks this checkout's source directly) -- never another tool's code.
- **Known naming note:** Agent389's internal package is named `core` -- a fairly generic name. Inside its own dedicated `.venv` this causes no conflict with anything else, since that `.venv`'s site-packages contains nothing else that defines a top-level `core` module. It would only matter if Agent389 were ever installed into a *shared* (non-dedicated) environment alongside another package that also ships a top-level `core` module -- which is precisely the scenario this isolated-`.venv` install process is designed to avoid. Renaming `core` itself would be an invasive, repository-wide change (every internal import references it) and has intentionally not been done as part of this isolation work; if you specifically need to share an environment with another tool, flag this before merging into one.

### 7. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `install.sh` fails at "Python 3 is required..." | `python3` isn't on `PATH` -- install it, or set `PYTHON_BIN=/path/to/python3.x ./install.sh` to point at a specific interpreter. |
| `install.sh` fails to create `.venv` | The system Python is missing its `venv` module (common on minimal Debian/Ubuntu images) -- install `python3-venv` (or the version-specific `python3.X-venv` package) and re-run. |
| `which agent389` resolves to somewhere other than `Agent389/.venv/bin/agent389` | The venv isn't activated, or another `agent389`/wrapper earlier on `PATH` is shadowing it (e.g. a leftover from a very old install of this same tool) -- run `deactivate` then `source .venv/bin/activate` again, or always invoke `.venv/bin/agent389` by its full path to sidestep `PATH` entirely. |
| `pip show agent389` reports "not found" even after installing | You're checking a different Python/pip than the one you installed into -- confirm with `which pip` and `python -m pip show agent389` *inside the activated venv*, not the system `pip3`. |
| `pip show agent389` reports a version even in a **fresh, never-installed** venv | A stale `agent389.egg-info/` directory left in the project root from a previous install can make `importlib.metadata` report a package as "installed" purely because it's on `sys.path` via the current directory -- delete `agent389.egg-info/` (it's a regenerable build artifact, now listed in `.gitignore`) and reinstall. |
| `pip check` reports a conflict | Usually a dependency pinned by something else already present in the same venv -- run `./install.sh --clean` for a guaranteed-fresh environment rather than trying to hand-resolve it. |
| `agent389 --version` prints "(not installed -- running from source)" | Expected when running `python3 main.py` directly without ever having run `pip install -e .` -- it falls back to the version constant in `core/__init__.py`. Run `install.sh`, or `pip install -e .` yourself inside an activated venv, to get full package metadata instead. |
| Need to point Stage 1 at a different/newer spider | `agent389 --update-spider` upgrades just the `hellhound-spider` dependency in place inside this `.venv`, without touching anything else. |

---

## Assessment Workflow

Agent389's intended assessment workflow follows five primary stages:

| Stage | Process | Objective |
|---|---|---|
| 01 | Discovery | Identify application endpoints and potential LDAP input vectors. |
| 02 | Detection | Evaluate discovered inputs using multiple LDAP injection detection techniques. |
| 03 | Verification | Correlate response differentials and establish vulnerability evidence. |
| 04 | Enumeration | Perform controlled LDAP attribute enumeration when authorized. |
| 05 | Reporting | Consolidate findings, evidence, and assessment results into structured reports. |

---

## Core Assessment Modules

### 1. Engine

The Engine serves as the central orchestration component of Agent389.

It coordinates assessment execution, manages phase transitions, and maintains the state required for consistent vulnerability analysis.

Core responsibilities:

- Coordinate assessment workflows.
- Manage execution parameters.
- Control assessment intensity.
- Maintain scan state.
- Manage request budgets.
- Support checkpoint-based recovery.

### 2. Discovery

The Discovery module identifies potential LDAP injection attack surfaces within target applications.

It focuses on identifying user-controlled inputs that may influence LDAP query construction.

Key capabilities:

- Endpoint discovery.
- Recursive parameter identification.
- JSON input discovery.
- Form-field identification.
- URI parameter analysis.
- Identification of potential injection vectors.

### 3. Detection

The Detection module evaluates discovered input vectors through multiple LDAP injection detection techniques.

It analyzes application behavior to identify response differences that may indicate unsafe LDAP query construction.

Supported detection approaches:

- **Boolean-Based Detection:** Evaluates differences between logically distinct LDAP filter conditions.
- **Time-Based Detection:** Analyzes response-time variations under controlled testing conditions.
- **Error-Based Detection:** Identifies LDAP-related errors and application response anomalies.
- **Out-of-Band Detection:** Evaluates externally observable interactions where supported.

### 4. Verification

The Verification module strengthens vulnerability assessment by correlating multiple detection signals.

Rather than relying exclusively on a single response indicator, it evaluates the consistency and reliability of observed behavior.

Key objectives:

- Compare baseline and modified responses.
- Evaluate boolean response differentials.
- Analyze timing deviations.
- Correlate detection evidence.
- Generate reproducible proof-of-concept results.

### 5. Extraction

The Extraction module supports controlled blind LDAP enumeration.

It is designed to evaluate whether vulnerable LDAP-backed application behavior can expose directory attributes through observable response differences.

Core objectives:

- Controlled LDAP attribute enumeration.
- Blind extraction workflows.
- Assessment of accessible directory information.
- Structured extraction results.

Extraction should only be enabled within explicitly authorized assessment environments.

### 6. Intelligence & Mutation

The Intelligence and Mutation components support adaptive assessment behavior.

They maintain assessment context and apply configurable payload transformations to evaluate how application input-handling mechanisms respond to different LDAP filter representations.

Key capabilities:

- Stateful assessment context.
- Payload mutation.
- Configurable mutation depth.
- Assessment-state tracking.
- Input-filtering behavior analysis.
- Deferred and second-order assessment workflows.

### 7. Directory Fingerprinting

The Fingerprinting module identifies potential backend directory service implementations.

It uses observable application behavior and protocol-related characteristics to distinguish between common LDAP directory environments.

Potential directory implementations include:

- Microsoft Active Directory.
- OpenLDAP.
- 389 Directory Server.

Fingerprinting results should be treated as identification evidence rather than definitive backend attribution unless independently verified.

### 8. Authentication & Session Management

Agent389 supports authenticated assessment workflows for applications that require an established session.

Supported authentication inputs include:

- Raw HTTP cookies.
- Custom HTTP headers.
- Bearer authentication tokens.
- Form-based authentication.

The authentication configuration allows assessments to operate against endpoints that are unavailable to unauthenticated users.

### 9. Reporting & Audit

The Reporting component organizes assessment results into structured output formats.

It supports the preservation of vulnerability evidence and assessment execution information.

Supported output formats:

- JSON findings.
- SARIF findings.
- NDJSON audit trails.
- Custom findings filenames.

---

## Interface & Experience

Agent389 follows a command-line-oriented architecture designed for controlled security assessments and modular execution.

Its operational interface provides configurable assessment parameters, authentication inputs, execution controls, and reporting options.

### Design Principles

- **Modular Execution** — Separate discovery, detection, verification, and enumeration responsibilities.
- **Evidence-Based Detection** — Correlate multiple signals instead of relying on isolated response indicators.
- **Configurable Assessment** — Allow operators to control risk, concurrency, request budgets, and execution intensity.
- **Stateful Operations** — Support assessment continuity through session context and checkpoint recovery.
- **Structured Reporting** — Preserve findings and audit information in machine-readable formats.
- **Controlled Execution** — Provide configurable request limits and rate controls to manage target impact.

### Operational Identity

Agent389 is built around a security-research philosophy emphasizing:

- Precision.
- Automation.
- Evidence.
- Adaptability.
- Controlled execution.
- Reproducibility.

---

## Usage Guide

Agent389 provides a command-line interface for configuring and executing authorized LDAP security assessments.

### 1. Basic Execution

Run a standard assessment:

```bash
agent389 https://target-app.internal --threads 10 --budget 1000
```

### 2. Authentication & Session Management

For authenticated assessments, supply the required session information.

**Using raw cookies**

```bash
agent389 https://target.com \
  --cookies "session=abc123XYZ; user=admin"
```

**Using custom HTTP headers**

```bash
agent389 https://target.com \
  --headers "Authorization:Bearer token123"
```

**Using form-based authentication**

```bash
agent389 https://target.com \
  --auth-url https://target.com/login \
  --auth-data "username=admin&password=Password123"
```

Use dedicated test credentials and avoid exposing real authentication secrets in shell history or shared logs.

### 3. Risk & Intensity Control

Agent389 provides configurable assessment risk levels.

**Risk Level 1 — Low Intensity**

```bash
agent389 https://target.com --risk 1
```

Designed for passive/error-based and boolean-oriented assessment checks.

**Risk Level 2 — Standard Assessment**

```bash
agent389 https://target.com --risk 2
```

Includes timing-based differential analysis.

**Risk Level 3 — High Intensity**

```bash
agent389 https://target.com --risk 3 --extract
```

Enables the configured higher-intensity assessment capabilities, including out-of-band testing and controlled extraction.

Only use higher-intensity operations within an explicitly approved scope.

### 4. WAF & Filtering Assessment

Agent389 provides configurable options for evaluating applications operating behind filtering and traffic-management infrastructure.

**CDN Mode**

```bash
agent389 https://target.com --cdn-mode
```

Adjusts timing thresholds to account for latency variations associated with CDN-backed environments.

**Payload Mutation**

```bash
agent389 https://target.com --poly-depth 5
```

Configures payload mutation depth.

**Stateful Assessment**

```bash
agent389 https://target.com \
  --stateful \
  --state-delay 3.0
```

Enables stateful assessment behavior and deferred probing.

These options are intended for evaluating authorized application security controls, not for assuming that a filtering layer has been bypassed.

### 5. Assessment Recovery

Resume a previously interrupted assessment:

```bash
agent389 https://target.com --resume
```

The resume workflow uses the configured checkpoint file, documented as:

```text
checkpoint.json
```

---

## Command-Line Reference

| Flag | Category | Description |
|---|---|---|
| `--auth-url` | Authentication | URL for form-based authentication. |
| `--auth-data` | Authentication | Authentication form data. |
| `--cookies` | Authentication | Custom session cookies. |
| `--headers` | Authentication | Custom HTTP headers. |
| `--endpoints FILE` | Discovery | Load predefined target endpoints from JSON. |
| `--threads` | Execution | Configure assessment concurrency. |
| `--budget` | Execution | Set the maximum request budget. |
| `--rate-limit RPS` | Execution | Enforce a requests-per-second limit. |
| `--resume` | Recovery | Resume an interrupted assessment. |
| `--risk {1,2,3}` | Configuration | Configure assessment intensity. |
| `--cdn-mode` | Configuration | Adjust timing thresholds for CDN-related latency variations. |
| `--extract` | Enumeration | Enable blind LDAP attribute extraction. |
| `--stateful` | Assessment | Enable stateful and second-order assessment workflows. |
| `--state-delay` | Assessment | Configure deferred probing delay. |
| `--poly-depth` | Mutation | Configure payload mutation depth. |
| `--mutation-depth N` | Mutation | Configure chained payload mutation depth. |
| `--output-format` | Reporting | Select JSON or SARIF output. |
| `--findings FILE` | Reporting | Configure the findings output filename. |
| `--audit FILE` | Reporting | Save the NDJSON assessment audit trail. |

---

## Data Management & Checkpoint Recovery

Agent389 supports assessment continuity through checkpoint-based recovery and structured output.

**Assessment management**

- Preserve assessment progress through checkpoint files.
- Resume interrupted scans using the recovery option.
- Export findings in JSON or SARIF.
- Maintain execution records through NDJSON audit trails.
- Customize output filenames for assessment organization.

**Recommended assessment procedure**

1. Define the authorized assessment scope.
2. Configure the required authentication information.
3. Establish appropriate concurrency and request limits.
4. Execute the assessment.
5. Preserve checkpoint and audit information.
6. Review and validate generated findings.
7. Export the final assessment results.

---

## Testing & Verification

Validate the installation and assessment environment before conducting security testing.

### 1. Verify Installation

```bash
agent389 --help
```

Confirm that the command-line interface loads successfully.

### 2. Verify Target Accessibility

```bash
curl -I https://target-app.internal
```

Confirm that the authorized target is reachable.

### 3. Run a Controlled Assessment

```bash
agent389 https://target-app.internal \
  --risk 1 \
  --threads 2 \
  --budget 50
```

Use an approved test environment and conservative execution settings.

### 4. Review Assessment Results

Inspect the generated findings and verify:

- Identified endpoints.
- Discovered input parameters.
- Detection evidence.
- Response differentials.
- Potential LDAP injection indicators.
- Directory fingerprinting observations.
- Assessment execution records.

### 5. Verify Reporting

Check the configured JSON, SARIF, or NDJSON output files.

Confirm that reported vulnerabilities contain sufficient evidence for independent validation.

---

## Production Deployment

Before deploying Agent389 into a production assessment environment, review the following operational requirements.

- Validate the installation and dependency environment.
- Define the authorized target scope.
- Configure authentication securely.
- Establish request budgets and rate limits.
- Select an appropriate assessment risk level.
- Configure checkpoint and audit storage.
- Review the impact of timing-based and out-of-band testing.
- Validate findings before reporting vulnerabilities.

Agent389 should be operated under documented authorization and predefined testing boundaries.

---

## Security & Operational Considerations

- Obtain explicit authorization before assessing any application or directory service.
- Avoid unrestricted enumeration of directory information.
- Protect session cookies, authentication tokens, and credentials.
- Configure request budgets and rate limits appropriately.
- Consider application latency and infrastructure stability when performing timing-based testing.
- Validate out-of-band interactions before attributing vulnerabilities.
- Preserve assessment logs and evidence securely.
- Review findings manually before assigning severity or declaring exploitability.

## Limitations

- LDAP detection accuracy depends on application behavior and the quality of available response signals.
- Timing-based detection may be affected by network latency, CDN infrastructure, and server-side load.
- Out-of-band verification requires an appropriately configured external interaction mechanism.
- Directory fingerprinting may produce inconclusive results when backend characteristics are concealed.
- Blind extraction depends on the observable behavior and information exposed by the target application.
- Authentication workflows depend on the target application's login implementation.
- Payload mutation does not guarantee that application security filters can be bypassed.
- Assessment capabilities depend on the actual implementation and configuration of the installed version.

---

## Use Cases

- **LDAP Injection Assessment:** Identify potentially unsafe LDAP query construction in web applications.
- **Directory Service Security Testing:** Evaluate applications backed by Active Directory, OpenLDAP, and 389 Directory Server.
- **Authenticated Security Assessment:** Test protected application endpoints using authorized sessions.
- **Blind LDAP Analysis:** Evaluate observable information disclosure through controlled differential testing.
- **WAF Evaluation:** Assess how application filtering mechanisms handle LDAP-related input variations.
- **Second-Order Injection Research:** Investigate deferred input-processing behavior.
- **Security Research:** Support reproducible LDAP vulnerability research and validation.
- **Penetration Testing:** Integrate LDAP security assessment into broader authorized application security engagements.

---

## Author

<p align="center">
  <a href="https://Abinav3ac.github.io">
  <img src="https://img.shields.io/badge/Author-ALPH4_X3-c0392b?style=for-the-badge" alt="ALPH4_X3">
</p>

<p align="center">
  Developed by <b>Project Hellhound</b>
  <br>
  Part of the <a href="https://github.com/projecthellhound">Project Hellhound</a> ecosystem.
</p>
