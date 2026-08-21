# modules/logger.py
# Logger minimalista para SKADI: niveles, marcas de tiempo, salida a stderr.
import sys
import time

from modules.colors import Colors


class Logger:
    LEVELS = {'DEBUG': 10, 'INFO': 20, 'WARN': 30, 'ERROR': 40}

    _STYLE = {
        'DEBUG': Colors.DARKGREY,
        'INFO': Colors.OKBLUE,
        'WARN': Colors.WARNING,
        'ERROR': Colors.FAIL,
    }

    def __init__(self, level='INFO', quiet=False, stream=None):
        self.level = self.LEVELS.get(str(level).upper(), 20)
        self.quiet = quiet
        self.stream = stream or sys.stderr

    def _emit(self, lvl, msg):
        if self.quiet and lvl in ('DEBUG', 'INFO'):
            return
        if self.LEVELS[lvl] < self.level:
            return
        ts = time.strftime('%H:%M:%S')
        style = self._STYLE.get(lvl, '')
        print(f"{Colors.DARKGREY}[{ts}]{Colors.ENDC} {style}[{lvl}]{Colors.ENDC} {msg}",
              file=self.stream)

    def debug(self, msg):
        self._emit('DEBUG', msg)

    def info(self, msg):
        self._emit('INFO', msg)

    def warn(self, msg):
        self._emit('WARN', msg)

    def error(self, msg):
        self._emit('ERROR', msg)
