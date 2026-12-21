from __future__ import annotations

import datetime
import os
import threading
import time

from .colours import C, clr

def clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def pause():
    input(clr("\n  [↩] Press Enter to return to main menu...", C.YELLOW))

def print_header(title):
    print()
    print(clr("─" * 68, C.CYAN))
    print(clr(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(clr("─" * 68, C.CYAN))

def section(title):
    print()
    print(clr(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def info(msg):
    print(clr(f"  [i] {msg}", C.BLUE))

def warn(msg):
    print(clr(f"  [!] {msg}", C.YELLOW))

def err(msg):
    print(clr(f"  [✘] {msg}", C.RED))

def ok(msg):
    print(clr(f"  [✔] {msg}", C.GREEN))

def spinner_start(msg):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    stop   = threading.Event()
    def _run():
        i = 0
        while not stop.is_set():
            print(f"\r  {clr(frames[i%len(frames)], C.CYAN)} {clr(msg, C.DIM)}", end="", flush=True)
            time.sleep(0.1)
            i += 1
        print("\r" + " " * (len(msg)+8) + "\r", end="", flush=True)
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return stop, t

def spinner_stop(stop, t):
    stop.set()
    t.join()

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def timestamp_fname():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
