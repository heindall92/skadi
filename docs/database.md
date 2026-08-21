# Base de datos de vulnerabilidades

Archivo canónico:

```text
data/vulnerabilities.json
```

Funciona **sin Internet**.

## Esquema

```json
{
  "version": 1,
  "updated": "2026-08-21",
  "vulnerabilities": [
    {
      "id": "CVE-YYYY-NNNNN",
      "package": "nombre",
      "ecosystem": "PyPI",
      "affected_versions": [">=1.0.0,<2.0.0"],
      "fixed_version": "2.0.0",
      "cvss_score": 9.8,
      "severity": "CRITICAL",
      "description": "...",
      "references": ["https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNNN"],
      "published": "2024-01-01",
      "modified": "2024-01-02",
      "example": false,
      "source": "nvd"
    }
  ]
}
```

`affected_versions` usa especificadores PEP 440 (`<`, `<=`, `==`, `>=`, `>`, `!=`, rangos separados por coma).

## Datos de ejemplo

Los registros con `"example": true` e IDs `TEST-CVE-*` **no se usan en escaneos reales**. Existen para tests y para documentar el formato.

## CVE reales

Las filas sin `example` se copiaron de NVD/OSV. No se inventan identificadores CVE. Si un paquete no aparece en esta base, la ausencia de finding no significa que sea seguro.

## Caché NVD

Las consultas NVD por paquete se guardan en `data/cache/nvd/` (ignorado por git) durante 24 horas.
