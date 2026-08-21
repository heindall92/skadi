#!/usr/bin/env python3
from setuptools import setup, find_packages
from modules import __version__

setup(
    name="skadi",
    version=__version__,
    description="SKADI - Multi-Tool Web Vulnerability Scanner (clon moderno de RapidScan + IA Ollama + heurística AD)",
    author="Skadi Dev",
    py_modules=['skadi'],
    packages=find_packages(),
    # SKADI es stdlib-only: no requiere dependencias de terceros en runtime.
    # pytest solo es necesario para ejecutar tests/test_*.py (ver README).
    install_requires=[],
    package_data={
        'data': ['*.json'],
    },
    include_package_data=True,
    python_requires=">=3.8",
    entry_points={
        'console_scripts': [
            'skadi=skadi:main',
        ],
    },
)
