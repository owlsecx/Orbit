from __future__ import annotations

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    PURPLE  = "\033[38;5;135m"
    TEAL    = "\033[38;5;87m"
    GRAY    = "\033[38;5;245m"
    LIME    = "\033[38;5;154m"

def clr(text, *codes):
    return "".join(codes) + str(text) + C.RESET
