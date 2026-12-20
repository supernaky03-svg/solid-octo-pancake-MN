# SqliFrog — terminal colours, progress bar
import sys

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def ok(msg: str) -> None: print(f"{GREEN}[+] {msg}{RESET}")
def info(msg: str) -> None: print(f"{CYAN}[*] {msg}{RESET}")
def err(msg: str) -> None: print(f"{RED}[-] {msg}{RESET}")
def warn(msg: str) -> None: print(f"{YELLOW}[!] {msg}{RESET}")
def hit(msg: str) -> None: print(f"{MAGENTA}[HIT] {msg}{RESET}")


def progress_bar(percent: float, width: int = 40, label: str = "") -> None:
    p = max(0, min(100, int(percent)))
    filled = int(width * p / 100)
    bar = "█" * filled + "░" * (width - filled)
    color = GREEN if p >= 100 else CYAN if p >= 50 else YELLOW
    sys.stdout.write(f"\r{color}[{bar}] {p:3d}% {label}{RESET}")
    sys.stdout.flush()
    if p >= 100:
        sys.stdout.write("\n")
        sys.stdout.flush()