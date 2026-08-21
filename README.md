# SKADI

Escáner de vulnerabilidades **local** para Kali Linux y otras distros. Inventaría el software instalado (APT/dpkg, Python, RPM, Pacman), lo compara con una base CVE offline y, si hay red, consulta NVD y pip-audit.

Skadi es una herramienta **defensiva**. Lee el sistema, correlaciona versiones y genera informes. No lanza exploits, no recorre sitios web de terceros y no analiza Active Directory.

## Características

- Detección de Kali, Debian, Ubuntu, Fedora, RHEL, CentOS y Arch
- Inventario APT (`dpkg-query`), RPM, Pacman e `importlib.metadata`
- Base CVE local sin Internet
- Matching PEP 440 con `packaging` (nunca comparación de strings)
- NVD API 2.0 opcional (timeout, HTTP 429, caché)
- pip-audit opcional
- CVSS → CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
- Risk score documentado y auditable
- Remediation advice (los comandos **no se ejecutan**)
- Informes TXT, JSON y CSV
- Webhook genérico
- CLI con Typer + Rich

## Arquitectura

```text
DISCOVERY → INVENTORY → INTEL → MATCHING → FINDINGS → CVSS → RISK → REMEDIATION → REPORT → NOTIFY
```

Detalle en [docs/architecture.md](docs/architecture.md).

## Instalación

Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

En Kali:

```bash
sudo apt install -y python3 python3-venv python3-pip
```

## Uso

```bash
python -m skadi scan
python -m skadi scan --local-only
python -m skadi scan --python
python -m skadi scan --system
python -m skadi scan --format json -o reports/latest.json
python -m skadi packages
python -m skadi system-info
```

Salida típica:

```text
SKADI Vulnerability Scanner
===========================

System: Kali GNU/Linux Rolling
Hostname: workstation
Architecture: x86_64

Packages discovered: 842
Packages analyzed:   842

Vulnerabilities
----------------
CRITICAL: 0
HIGH:     0
MEDIUM:   2
LOW:      0

Risk Score: 41/100
```

Los informes se guardan en `reports/scan_YYYYMMDD_HHMMSS.{txt,json,csv}`.

## Fuentes CVE

| Fuente | Cuándo | Obligatorio |
| --- | --- | --- |
| `data/vulnerabilities.json` | Siempre | Sí |
| pip-audit | Si está instalado y hay red | No |
| NVD 2.0 | Si hay red; clave `NVD_API_KEY` opcional | No |

Si NVD o pip-audit fallan, Skadi avisa y sigue. No inventa CVE.

Ver [docs/database.md](docs/database.md).

## CVSS

Rangos usados:

| Severidad | CVSS |
| --- | --- |
| CRITICAL | 9.0–10.0 |
| HIGH | 7.0–8.9 |
| MEDIUM | 4.0–6.9 |
| LOW | 0.1–3.9 |
| UNKNOWN | sin puntuación |

CVSS mide severidad técnica, no riesgo de negocio. La fórmula de priorización está en [docs/architecture.md](docs/architecture.md).

## Webhook

```bash
export SKADI_WEBHOOK_URL="https://example.invalid/hook"
export SKADI_WEBHOOK_ON_HIGH=true   # opcional
skadi scan
```

Se notifica cuando hay CRITICAL (y HIGH si se activa). El payload no incluye secretos. Si el webhook falla, el informe se conserva.

## Cron

Skadi no instala cron por sí mismo. Ejemplo:

```cron
0 3 * * * /opt/skadi/.venv/bin/python -m skadi scan --format json --output /opt/skadi/reports/latest.json
```

Más detalle en [docs/usage.md](docs/usage.md).

## Tests

```bash
pytest
```

## Limitaciones

Un CVE puede **no** aparecer cuando:

- la base local y las fuentes externas no lo contienen;
- el nombre del paquete no coincide (upstream vs nombre Debian, p. ej. `python3-urllib3`);
- la versión no se puede parsear;
- Kali/Debian aplicó un backport o un parche sin cambiar la versión upstream;
- NVD/pip-audit no están disponibles;
- el paquete de sistema no tiene CPE correlacionable.

En Linux, la versión del paquete de distro **no** es siempre la versión upstream vulnerable. Prioriza precisión: Skadi prefiere un falso negativo a un falso positivo por una comparación de strings.

## Roadmap

| Versión | Alcance |
| --- | --- |
| v0.1 | Python, DB local, matching, CLI, TXT/JSON/CSV |
| v0.2 | NVD, pip-audit, APT, RPM, Pacman |
| v0.3 | webhook, cron documentado, caché |
| v0.4 | Windows, Docker, HTML |
| v1.0 | sync de DB, plugins, risk contextual, políticas |

Este árbol ya incluye el alcance de v0.1–v0.3.

## Licencia

MIT
