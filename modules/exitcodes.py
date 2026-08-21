# modules/exitcodes.py
# Códigos de salida estandarizados de SKADI.
# Compatibles con las convenciones de sysexits para herramientas CLI.
EXIT_OK = 0
EXIT_ERROR = 1            # Error genérico de ejecución del escaneo
EXIT_USAGE = 2            # Uso incorrecto de la CLI
EXIT_TARGET_UNREACHABLE = 3  # El objetivo no respondió a la verificación de conectividad
EXIT_CONFIG_ERROR = 4     # Configuración inválida (archivo JSON, env, valores)
EXIT_INTERRUPTED = 130    # Interrupción por el usuario (SIGINT; 128 + SIGINT)
