# modules/colors.py
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    DARKGREY = '\033[90m'
    CYAN = '\033[36m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    RED = '\033[31m'
    MAGENTA = '\033[35m'

    # Severity colors
    SEVERITY = {
        'CRITICAL': f'{BOLD}{RED}CRITICAL{ENDC}',
        'HIGH': f'{RED}HIGH{ENDC}',
        'MEDIUM': f'{YELLOW}MEDIUM{ENDC}',
        'LOW': f'{OKBLUE}LOW{ENDC}',
        'INFO': f'{DARKGREY}INFO{ENDC}',
    }
