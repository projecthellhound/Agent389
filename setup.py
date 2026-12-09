import re
from pathlib import Path
from setuptools import setup, find_packages

# Single-sourced from core/__init__.py's __version__ -- read via regex
# rather than `import core` because setup.py must be able to run before
# this project's own dependencies (requests, hellhound-spider, etc.) are
# installed, and core/__init__.py has no other executable content that
# would make a plain import unsafe, but regex-reading avoids relying on
# that staying true.
_version_text = (Path(__file__).parent / "core" / "__init__.py").read_text(encoding="utf-8")
_version_match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', _version_text, re.M)
if not _version_match:
    raise RuntimeError("could not find __version__ in core/__init__.py")
VERSION = _version_match.group(1)

setup(
    name="agent389",
    version=VERSION,
    description="Agent389: Modular LDAP Injection Security Assessment Agent [HELLHOUND-class]",
    author="Abinav3ac",
    # find_packages() picks up core/ and every subpackage under it (each has
    # an __init__.py). There is no top-level "agent389" module — the
    # previous entry here (py_modules=["agent389"]) pointed at a file that
    # was never actually in this repository, which is why `pip install -e .`
    # followed by running the installed `agent389` command raised
    # ModuleNotFoundError: No module named 'agent389'.
    packages=find_packages(include=["core", "core.*"]),
    py_modules=["main"],
    entry_points={
        "console_scripts": [
            # Points at main.py's re-exported `main` (itself just
            # `from core.__main__ import main`), not core.__main__:main
            # directly -- main.py is this project's documented root entry
            # point (`python3 main.py` works the same way), so the
            # installed console-script wrapper and the "run it straight
            # from a clone" path both go through the exact same name.
            "agent389=main:main",
        ],
    },
    install_requires=[
        "requests",
        "beautifulsoup4",
        "rich",
        # Stage 1 reconnaissance (core/discovery/spider_client.py). A normal
        # pip dependency installed into this same environment -- not a
        # vendored file under core/ -- replacing the removed internal
        # crawler (core/discovery/crawler.py). See requirements.txt for the
        # floor-version rationale and `agent389 --update-spider`.
        "hellhound-spider>=14.0",
    ],
    extras_require={
        # Passthrough so `pip install -e ".[spa]"` (etc.) on Agent389 itself
        # reaches straight through to hellhound-spider's own extras rather
        # than operators having to know to run a second, separate pip
        # install against a package they didn't choose to depend on by name.
        "spa": ["hellhound-spider[spa]"],
        "dns": ["hellhound-spider[dns]"],
        "full": ["hellhound-spider[full]"],
    },
    python_requires=">=3.9",
)
