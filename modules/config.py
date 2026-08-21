# modules/config.py
# Configuración central de SKADI: archivo JSON + variables de entorno + CLI.
#
# Precedencia (de mayor a menor):
#   1. Flags de línea de comandos
#   2. Variables de entorno (SKADI_*)
#   3. Archivo de configuración JSON
#      (SKADI_CONFIG, ./skadi_config.json o ~/.config/skadi/config.json)
#   4. Valores por defecto del código
import json
import os

from modules.exitcodes import EXIT_CONFIG_ERROR


class ConfigError(Exception):
    """Error de configuración (archivo inválido, valores fuera de rango...)."""
    pass


DEFAULT_CONFIG_PATH = os.path.join(
    os.path.expanduser('~'), '.config', 'skadi', 'config.json'
)
PROJECT_CONFIG_PATH = os.path.join(os.getcwd(), 'skadi_config.json')

DEFAULTS = {
    'ollama_url': 'http://localhost:11434',
    'ollama_model': 'llama3.1',
    'ollama_timeout': 180,
    'threads': 5,
    'output_dir': 'output',
    'report_format': 'all',
    'lang': 'es',
    'tool_timeout': 300,
    'quiet': False,
    'skip_ping': False,
}

VALID_FORMATS = ('json', 'html', 'txt', 'all')
VALID_LANGS = ('es', 'en')

# Variables de entorno -> clave de configuración
ENV_MAP = {
    'SKADI_OLLAMA_URL': 'ollama_url',
    'SKADI_OLLAMA_MODEL': 'ollama_model',
    'SKADI_OLLAMA_TIMEOUT': 'ollama_timeout',
    'SKADI_THREADS': 'threads',
    'SKADI_OUTPUT': 'output_dir',
    'SKADI_REPORT_FORMAT': 'report_format',
    'SKADI_LANG': 'lang',
    'SKADI_TOOL_TIMEOUT': 'tool_timeout',
    'SKADI_QUIET': 'quiet',
    'SKADI_SKIP_PING': 'skip_ping',
}


def _coerce(key, value):
    """Convierte un valor (p. ej. de env) al tipo esperado por el default."""
    default = DEFAULTS.get(key)
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ('1', 'true', 'yes', 'on')
        return bool(value)
    if isinstance(default, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default
    return value


class Config:
    """Carga, valida y expone la configuración de SKADI."""

    def __init__(self, path=None, overrides=None):
        self.data = dict(DEFAULTS)
        self.path = path or os.environ.get('SKADI_CONFIG') or self._find_default_path()
        self._sources = []

        if self.path and os.path.isfile(self.path):
            self._load_file(self.path)
        elif os.environ.get('SKADI_CONFIG'):
            # El usuario pidió un archivo concreto que no existe: es un error.
            raise ConfigError(
                f"Archivo de configuración no encontrado: {self.path} "
                "(revisa SKADI_CONFIG o la ruta indicada)"
            )
        self._load_env()
        if overrides:
            self._apply_overrides(overrides)
        self._validate()

    @staticmethod
    def _find_default_path():
        if os.path.isfile(PROJECT_CONFIG_PATH):
            return PROJECT_CONFIG_PATH
        if os.path.isfile(DEFAULT_CONFIG_PATH):
            return DEFAULT_CONFIG_PATH
        return DEFAULT_CONFIG_PATH

    def _load_file(self, path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                raw = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            raise ConfigError(f"Config JSON inválido ({path}): {e}") from e
        if not isinstance(raw, dict):
            raise ConfigError(f"Config JSON debe ser un objeto (\"{{...}}\"): {path}")
        for key, value in raw.items():
            if key in DEFAULTS:
                self.data[key] = _coerce(key, value)
        self._sources.append(path)

    def _load_env(self):
        for env, key in ENV_MAP.items():
            if env in os.environ and os.environ[env] != '':
                self.data[key] = _coerce(key, os.environ[env])
                self._sources.append(f"env:{env}")

    def _apply_overrides(self, overrides):
        for key, value in overrides.items():
            if key in DEFAULTS and value is not None:
                self.data[key] = _coerce(key, value)
                self._sources.append(f"cli:{key}")

    def _validate(self):
        fmt_raw = self.data['report_format']
        if isinstance(fmt_raw, (list, tuple)):
            fmts = [str(f).strip().lower() for f in fmt_raw if str(f).strip()]
            if not fmts:
                raise ConfigError("report_format no puede estar vacío")
            for f in fmts:
                if f not in VALID_FORMATS or f == 'all':
                    raise ConfigError(
                        f"report_format inválido: '{f}' (válidos: {', '.join(VALID_FORMATS)})"
                    )
            self.data['report_format'] = fmts
        elif ',' in fmt_raw:
            fmts = [f.strip() for f in fmt_raw.split(',') if f.strip()]
            if not fmts:
                raise ConfigError(f"report_format inválido: '{self.data['report_format']}'")
            for f in fmts:
                if f not in VALID_FORMATS or f == 'all':
                    raise ConfigError(
                        f"report_format inválido: '{f}' (válidos: {', '.join(VALID_FORMATS)})"
                    )
            self.data['report_format'] = fmts
        else:
            fmt = fmt_raw
            if fmt not in VALID_FORMATS:
                raise ConfigError(
                    f"report_format inválido: '{self.data['report_format']}' "
                    f"(válidos: {', '.join(VALID_FORMATS)})"
                )
            self.data['report_format'] = fmt
        lang = str(self.data['lang']).lower()
        if lang not in VALID_LANGS:
            raise ConfigError(
                f"lang inválido: '{self.data['lang']}' (válidos: {', '.join(VALID_LANGS)})"
            )
        if int(self.data['threads']) < 1:
            raise ConfigError("threads debe ser >= 1")
        if int(self.data['tool_timeout']) < 1 or int(self.data['ollama_timeout']) < 1:
            raise ConfigError("Los timeouts deben ser >= 1 segundo")
        # Normaliza valores
        self.data['lang'] = lang

    def get(self, key, default=None):
        return self.data.get(key, default)

    def __getitem__(self, key):
        return self.data[key]

    def as_dict(self):
        return dict(self.data)

    @property
    def sources(self):
        return list(self._sources)

    # ─────────────────────────────────────────────────────────
    # Helpers de integración CLI
    # ─────────────────────────────────────────────────────────
    def apply_to_args(self, args):
        """Resuelve los valores del namespace de argparse usando la config."""
        args.output = self.data['output_dir']
        args.format = self.data['report_format']
        args.threads = int(self.data['threads'])
        args.quiet = bool(self.data['quiet'])
        args.skip_ping = bool(self.data['skip_ping'])
        args.lang = self.data['lang']
        args.model = self.data['ollama_model']
        args.ollama_url = self.data['ollama_url']
        args.ollama_timeout = int(self.data['ollama_timeout'])
        args.tool_timeout = int(self.data['tool_timeout'])
        return args
