"""Agent389 -- modular LDAP injection assessment agent."""

# Single source of truth for the installed version: setup.py reads this
# file (via a regex, not an import, since dependencies may not be
# installed yet at setup.py's own run time) instead of hardcoding its own
# separate version string, and core/__main__.py's `--version` falls back
# to importing this constant when the package metadata that
# importlib.metadata reads isn't available (e.g. running `python3
# main.py` directly out of a clone, without `pip install -e .` having
# been run) -- so there is exactly one place this number is ever typed.
__version__ = "2.0"
