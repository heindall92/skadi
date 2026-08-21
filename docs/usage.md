# Uso de Skadi

## Instalación (Kali / Debian)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Comandos

```bash
python -m skadi scan
python -m skadi scan --local-only
python -m skadi scan --no-network
python -m skadi scan --python
python -m skadi scan --system
python -m skadi scan --format json
python -m skadi scan --format csv --output reports/latest.csv
python -m skadi packages
python -m skadi vulnerabilities
python -m skadi system-info
python -m skadi update-db
python -m skadi version
```

`--local-only` y `--no-network` evitan NVD y pip-audit.

## Configuración

| Variable | Uso |
| --- | --- |
| `NVD_API_KEY` | Clave opcional de la API NVD 2.0 |
| `SKADI_WEBHOOK_URL` | Webhook si hay CRITICAL (y HIGH si se activa) |
| `SKADI_WEBHOOK_ON_HIGH` | `true` para alertar también en HIGH |

No pongas secretos en el código ni en los informes.

## Cron (no se configura solo)

```cron
0 3 * * * /opt/skadi/.venv/bin/skadi scan --format json --output /opt/skadi/reports/latest.json
```

Con entorno virtual:

```cron
0 3 * * * cd /opt/skadi && . .venv/bin/activate && python -m skadi scan --local-only --format json --output /opt/skadi/reports/latest.json
```

## pip-audit

Si está en PATH, Skadi lo usa como fuente extra:

```bash
python -m pip install pip-audit
```

Si no está, el escaneo continúa con la base local.

## Tests

```bash
pytest
```

Los tests no requieren Internet.
