#!/bin/bash
# install.sh -- isolated installation for Agent389
#
# Creates/uses a dedicated virtualenv at <project_root>/.venv and installs
# Agent389 ONLY into that environment -- never system/global Python, never
# another tool's venv. The `agent389` command this produces is
# .venv/bin/agent389, created by setuptools' own console_scripts entry
# point (see setup.py's entry_points) -- not a hand-rolled wrapper script
# or a symlink into /usr/local/bin. A previous version of this script did
# exactly that (generate a root-level `agent389` wrapper file, then
# `sudo ln -sf` it into /usr/local/bin); both are removed here as direct
# violations of "do not install globally" / "do not modify system-wide
# Python configuration" -- and the wrapper file it left behind even had
# an unresolved git merge conflict baked into it (see git history / the
# original tests/ fixes in this same change). setuptools' own entry-point
# mechanism already does this correctly without either workaround.
#
# Safe to re-run: reuses an existing, valid .venv rather than recreating
# it (pass --clean to force a fresh one), and `pip install -e .` is
# idempotent on its own.

set -uo pipefail  # deliberately not -e: every step that can fail is checked
                   # explicitly below with its own die() message, rather than
                   # the script just stopping silently mid-way through.

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
die()  { echo -e "${RED}[!] $1${NC}" >&2; exit "${2:-1}"; }
info() { echo -e "${BLUE}[*] $1${NC}"; }
ok()   { echo -e "${GREEN}[+] $1${NC}"; }
warn() { echo -e "${YELLOW}[!] $1${NC}"; }

# --- 1. Identify its own project directory reliably -------------------
# Resolves symlinks so this works the same whether invoked as
# `./install.sh`, `bash install.sh`, or via a symlink/absolute path from
# somewhere else entirely -- the venv and every subsequent step always
# land inside THIS script's real directory, never the caller's cwd.
SCRIPT_SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SCRIPT_SOURCE" ]; do
    DIR="$(cd -P "$(dirname "$SCRIPT_SOURCE")" >/dev/null 2>&1 && pwd)"
    SCRIPT_SOURCE="$(readlink "$SCRIPT_SOURCE")"
    [[ $SCRIPT_SOURCE != /* ]] && SCRIPT_SOURCE="$DIR/$SCRIPT_SOURCE"
done
PROJECT_DIR="$(cd -P "$(dirname "$SCRIPT_SOURCE")" >/dev/null 2>&1 && pwd)"
cd "$PROJECT_DIR" || die "could not cd into project directory: $PROJECT_DIR"
info "Project directory: $PROJECT_DIR"

CLEAN=0
[[ "${1:-}" == "--clean" ]] && CLEAN=1

# --- 2. Verify Python 3 and pip are available ---------------------------
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 \
    || die "Python 3 is required but '$PYTHON_BIN' was not found on PATH."
"$PYTHON_BIN" -m pip --version >/dev/null 2>&1 \
    || die "'$PYTHON_BIN -m pip' is not available -- install your distro's python3-pip (and python3-venv) package for the system Python first, then re-run this script. install.sh does not do this for you: it would mean escalating privileges and changing things outside this project directory, which this script intentionally never does."
info "Using $("$PYTHON_BIN" --version 2>&1) ($(command -v "$PYTHON_BIN"))"

VENV_DIR="$PROJECT_DIR/.venv"
VENV_PY="$VENV_DIR/bin/python3"
VENV_PIP="$VENV_DIR/bin/pip"

# --- 3. Create .venv if it does not already exist -----------------------
if [[ "$CLEAN" -eq 1 && -d "$VENV_DIR" ]]; then
    info "--clean passed: removing existing $VENV_DIR"
    rm -rf "$VENV_DIR"
fi
if [[ -d "$VENV_DIR" && ! -x "$VENV_PY" ]]; then
    warn "$VENV_DIR exists but looks broken (no usable python3 inside it) -- recreating it."
    rm -rf "$VENV_DIR"
fi
if [[ -d "$VENV_DIR" ]]; then
    info ".venv already exists at $VENV_DIR -- reusing it (pass --clean to force a fresh one)."
else
    info "Creating virtual environment at $VENV_DIR ..."
    "$PYTHON_BIN" -m venv "$VENV_DIR" \
        || die "failed to create the virtual environment. On Debian/Ubuntu this usually means the matching python3-venv package isn't installed (e.g. 'sudo apt-get install python3-venv' / 'python3.X-venv' for your exact version) -- install this yourself and re-run; this script does not escalate privileges on its own."
fi
[[ -x "$VENV_PY" ]] || die "virtual environment exists at $VENV_DIR but $VENV_PY is missing or not executable."

# --- 4/5. Use the venv's own python/pip explicitly, upgrade pip ---------
# No `source .venv/bin/activate` is needed for installation itself --
# every command below invokes the venv's interpreter/pip by its explicit
# path, which is exactly as isolated as activating and avoids this
# script's own exit code depending on shell state having been sourced
# correctly. Activation is for the operator's own later interactive shell
# (see README.md's "Virtual environment activation" section).
info "Upgrading pip inside .venv ..."
"$VENV_PY" -m pip install --quiet --upgrade pip \
    || die "failed to upgrade pip inside .venv (see pip's own output above, if any)."

# --- 6. Install dependencies from requirements.txt ----------------------
if [[ -f "$PROJECT_DIR/requirements.txt" ]]; then
    info "Installing dependencies from requirements.txt ..."
    "$VENV_PY" -m pip install -r "$PROJECT_DIR/requirements.txt" \
        || die "failed installing requirements.txt -- see pip's output above."
else
    warn "requirements.txt not found at $PROJECT_DIR -- skipping (setup.py's own install_requires will still run in the next step, so this is not necessarily fatal)."
fi

# --- 7. Install Agent389 itself in editable mode ------------------------
info "Installing Agent389 in editable mode (pip install -e .) ..."
"$VENV_PY" -m pip install -e "$PROJECT_DIR" \
    || die "editable install of Agent389 failed -- see pip's output above."

# --- 8. Verify the agent389 executable exists INSIDE .venv specifically -
# Checked by exact path, not `command -v agent389` on the caller's PATH --
# that could silently resolve to a stale global symlink from a previous,
# different install method, or to some other tool, and this step exists
# precisely to catch that rather than assume success.
AGENT_BIN="$VENV_DIR/bin/agent389"
[[ -x "$AGENT_BIN" ]] || die "installation finished but $AGENT_BIN was not created -- check setup.py's entry_points (expected console_scripts -> agent389=main:main)."
"$AGENT_BIN" --help >/dev/null 2>&1 \
    || die "$AGENT_BIN exists but failed to run -- try '$VENV_PY -m core --help' directly for the full traceback."

# --- 9. Display the installed version and environment path -------------
INSTALLED_VERSION="$("$VENV_PY" -m pip show agent389 2>/dev/null | awk -F': ' '/^Version/{print $2}')"
echo
ok "Agent389 ${INSTALLED_VERSION:-(version unknown)} installed into $VENV_DIR"
if "$VENV_PY" -m pip check >/tmp/agent389_pip_check.$$ 2>&1; then
    ok "pip check: no broken requirements inside .venv"
else
    warn "'pip check' reported a problem inside .venv:"
    cat /tmp/agent389_pip_check.$$
fi
rm -f /tmp/agent389_pip_check.$$

echo
ok "Install complete. Everything above lives under $VENV_DIR -- nothing was installed"
ok "system-wide, into any other tool's environment, or symlinked outside this project directory."
echo
echo "    source .venv/bin/activate   # then just: agent389 --help"
echo "    # or, without activating:"
echo "    .venv/bin/agent389 --help"
echo "    .venv/bin/agent389 --version"
echo
