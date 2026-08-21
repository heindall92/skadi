# Arquitectura de Skadi

Skadi audita **software instalado localmente**. El flujo es de solo lectura:

```text
DISCOVERY
    ↓
PACKAGE INVENTORY
    ↓
VULNERABILITY INTELLIGENCE
    ↓
VERSION MATCHING
    ↓
FINDINGS
    ↓
CVSS / SEVERITY
    ↓
RISK PRIORITIZATION
    ↓
REMEDIATION
    ↓
REPORTING
    ↓
NOTIFICATION
```

## Módulos

| Área | Paquete | Responsabilidad |
| --- | --- | --- |
| CLI | `skadi.cli` | Typer. Sin lógica de matching. |
| Detección | `skadi.utils.platform` | OS, Kali/Debian/Fedora/Arch. |
| Inventario | `skadi.scanners` | Python, APT, RPM, Pacman. |
| Inteligencia | `skadi.vulnerability` | DB local, NVD, pip-audit. |
| Matching | `skadi.vulnerability.matcher` | PEP 440 / `packaging`. |
| Riesgo | `skadi.analysis.risk` | Priorización transparente. |
| Remediación | `skadi.remediation.advisor` | Consejos; nunca ejecuta upgrades. |
| Informes | `skadi.reporters` | TXT, JSON, CSV. |
| Alertas | `skadi.notifications.webhook` | Webhook genérico. |

En Kali (ID `kali`, `ID_LIKE=debian`) el collector de sistema es **APT/dpkg**.

## CVSS frente a riesgo

**CVSS = severidad técnica** del CVE. No es riesgo empresarial.

El *risk score* de Skadi (0-100) solo ordena el trabajo del analista:

```text
finding = min(100, round(cvss * 8 + unpatched_bonus + age_bonus))
  unpatched_bonus = 12 si no hay versión corregida, si no 0
  age_bonus       = 8 si el CVE tiene más de 365 días

scan = min(100, round(0.55 * max(finding) + 0.45 * min(100, volume)))
  volume = critical*20 + high*10 + medium*4 + low*1
```

## Proveedores

`VulnerabilityProvider` permite añadir NVD, OSV o GitHub Advisory sin tocar el motor. Si NVD falla (timeout, HTTP 429, JSON inválido) Skadi continúa con la base local.

## Qué no hace Skadi

No explota sistemas, no lanza payloads, no enumera Active Directory y no escanea sitios web de terceros. Es un inventario local + correlación CVE.
