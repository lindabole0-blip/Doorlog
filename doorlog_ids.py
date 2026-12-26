"""Doorlog: a small login intrusion detector for Windows.

Real logins:  run as Administrator ->  python doorlog_ids.py
Sample data:  python doorlog_ids.py --demo
"""
import sqlite3
import sys
import tkinter as tk
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import ttk

WINDOW = timedelta(minutes=2)
MAX_FAILS = 5
DEMO = "--demo" in sys.argv
DB = Path(__file__).with_name("doorlog_demo.db" if DEMO else "doorlog.db")

BG, INK, MUTED, LINE, BAD, OK = "#eef1f4", "#14213d", "#5c677d", "#c9d1dc", "#b3261e", "#2f6f8f"


def read_windows(hours=24):
    import win32evtlog
    log = win32evtlog.OpenEventLog(None, "Security")
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    since = datetime.now() - timedelta(hours=hours)
    out = []
    try:
        while True:
            batch = win32evtlog.ReadEventLog(log, flags, 0)
            if not batch:
                return out
            for e in batch:
                when = datetime(*e.TimeGenerated.timetuple()[:6])
                if when < since:
                    return out
                code, d = e.EventID & 0xFFFF, e.StringInserts
                if code not in (4624, 4625):
                    continue
                ok = code == 4624
                kind, ip = (d[8], d[18]) if ok else (d[10], d[19])
                user = d[5]
                # skip service logons and machine accounts
                if kind == "5" or user.endswith("$") or user == "SYSTEM":
                    continue
                out.append((when, ok, user, "this PC" if ip in ("-", "127.0.0.1", "::1") else ip))
    finally:
        win32evtlog.CloseEventLog(log)


def demo_events():
    start = datetime.now().replace(microsecond=0) - timedelta(hours=6)

    def ev(sec, ok, user, ip):
        return (start + timedelta(seconds=sec), ok, user, ip)

    return (
        [ev(i * 15, False, "admin", "192.168.1.20") for i in range(6)]
        + [ev(7200 + i * 20, False, u, "192.168.1.24") for i, u in enumerate(["amy", "ben", "cat", "dan"])]
        + [ev(7300, True, "dan", "192.168.1.24"), ev(15000, True, "you", "192.168.1.30"),
           ev(18000, False, "you", "192.168.1.27")]
    )


def detect(events):
    by_ip = defaultdict(list)
    for e in sorted(events):
        by_ip[e[3]].append(e)
    found = []
    for ip, items in by_ip.items():
        recent, last = [], {}

        def flag(kind, when, detail):
            # one alert per kind per burst
            if kind not in last or when - last[kind] > WINDOW:
                found.append((when.isoformat(" "), ip, kind, detail))
            last[kind] = when

        for when, ok, user, _ in items:
            recent = [r for r in recent if when - r[0] <= WINDOW]
            if ok:
                if len(recent) >= 3:
                    flag("Possible break-in", when, f"{user} signed in after {len(recent)} failures")
                continue
            recent.append((when, user))
            names = {u for _, u in recent}
            if len(recent) >= MAX_FAILS:
                flag("Brute force", when, f"{MAX_FAILS}+ failures within 2 minutes")
            if len(names) >= 3:
                flag("Password spraying", when, f"{len(names)} accounts tried within 2 minutes")
    return found


class App:
    def __init__(self, root):
        self.root = root
        root.title("Doorlog")
        root.geometry("900x620")
        root.configure(bg=BG)
        self.db = sqlite3.connect(DB)
        self.db.execute("CREATE TABLE IF NOT EXISTS incidents"
                        "(time TEXT, ip TEXT, kind TEXT, detail TEXT, UNIQUE(time, ip, kind))")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", rowheight=26, background="white", fieldbackground="white", foreground=INK)

        self.headline = self.label("", 20, INK)
        self.status = self.label("", 10, MUTED)
        self.label("Last 24 hours by source (red: failed, blue: signed in)", 11, INK)
        self.canvas = tk.Canvas(root, height=190, bg="white", highlightthickness=0)
        self.canvas.pack(fill="x", padx=24)
        self.label("Incidents", 11, INK)
        self.table = ttk.Treeview(root, columns=("time", "ip", "kind", "detail"), show="headings")
        for col, title, width in (("time", "Time", 150), ("ip", "Source", 130),
                                  ("kind", "What happened", 150), ("detail", "Why it was flagged", 350)):
            self.table.heading(col, text=title, anchor="w")
            self.table.column(col, width=width)
        self.table.pack(fill="both", expand=True, padx=24, pady=(0, 20))
        root.after(100, self.refresh)

    def label(self, text, size, color):
        w = tk.Label(self.root, text=text, bg=BG, fg=color, font=("Segoe UI", size), anchor="w")
        w.pack(fill="x", padx=24, pady=(10, 4))
        return w

    def refresh(self):
        try:
            events = demo_events() if DEMO and not hasattr(self, "cache") else (
                self.cache if DEMO else read_windows())
            self.cache = events
            with self.db:
                self.db.executemany("INSERT OR IGNORE INTO incidents VALUES (?,?,?,?)", detect(events))
            self.draw(events)
            mode = "Sample data" if DEMO else "Reading the Windows Security log"
            self.status.config(text=f"{mode}. Checked at {datetime.now():%H:%M:%S}.", fg=MUTED)
        except Exception as err:
            self.headline.config(text="Not monitoring", fg=BAD)
            self.status.config(text=f"Run as Administrator with pywin32 installed. ({err})", fg=BAD)
        self.root.after(10000, self.refresh)

    def draw(self, events):
        since = datetime.now() - timedelta(hours=24)
        rows = self.db.execute("SELECT * FROM incidents ORDER BY time DESC LIMIT 200").fetchall()
        today = sum(r[0] >= since.isoformat(" ") for r in rows)
        self.headline.config(text=f"{today} incident(s) in the last 24 hours" if today else "No incidents in the last 24 hours",
                             fg=BAD if today else INK)
        self.table.delete(*self.table.get_children())
        for r in rows:
            self.table.insert("", "end", values=r)

        c = self.canvas
        c.delete("all")
        by_ip = defaultdict(list)
        for e in events:
            by_ip[e[3]].append(e)
        busiest = sorted(by_ip, key=lambda ip: -sum(not e[1] for e in by_ip[ip]))[:6]
        width = max(c.winfo_width(), 600)
        for i, ip in enumerate(busiest):
            y = 18 + i * 30
            fails = sum(not e[1] for e in by_ip[ip])
            c.create_text(10, y, text=f"{ip}  ({fails} failed)", anchor="w", fill=INK)
            c.create_line(200, y, width - 15, y, fill=LINE)
            for when, ok, _, _ in by_ip[ip]:
                x = 200 + (width - 215) * max(0, (when - since) / timedelta(hours=24))
                c.create_line(x, y - 9, x, y + 9, width=3, fill=OK if ok else BAD)
        if not busiest:
            c.create_text(10, 20, text="No logins recorded yet.", anchor="w", fill=MUTED)


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()