"""Clicks a real desktop alert while Edge with PULSE is minimized, covered or on another tab.

Only for a disposable Windows machine, such as GitHub Actions: it uses port 8765 and the mouse."""
import ctypes as ct
from ctypes import wintypes as wt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from urllib.request import Request, urlopen

if os.name != 'nt' or not os.environ.get('CI'):
    sys.exit('Runs only in CI on Windows.')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
WORK = Path(tempfile.mkdtemp())
shutil.copytree(ROOT / 'PULSE', WORK / 'PULSE', ignore=shutil.ignore_patterns('data', 'config', '__pycache__'))
sys.path.insert(0, str(WORK / 'PULSE'))
import banner  # noqa: E402
import pulse  # noqa: E402
import workflow  # noqa: E402

user = ct.windll.user32
user.SetProcessDPIAware()
DEBUG = 'http://127.0.0.1:9333/json'
EDGE = next(p for p in (Path(os.environ[v]) / 'Microsoft/Edge/Application/msedge.exe'
                        for v in ('ProgramFiles(x86)', 'ProgramFiles')) if p.is_file())


def windows(title):
    found = []

    def check(hwnd, _):
        text = ct.create_unicode_buffer(300)
        user.GetWindowTextW(wt.HWND(hwnd), text, 300)
        if user.IsWindowVisible(wt.HWND(hwnd)) and text.value.startswith(title):
            found.append(hwnd)
        return True
    user.EnumWindows(ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)(check), 0)
    return found


def until(check, message, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(.2)
    raise SystemExit(f'FAIL {message}: pages {pages()}')


def pages():
    with urlopen(DEBUG, timeout=5) as r:
        return [p['url'] for p in json.load(r) if p['type'] == 'page' and '8765' in p['url']]


def click_alert(key):
    workflow.banner(dict(cve=key, kind='TEST', title=key, message='Synthetic entry', urgent=True))
    hwnd = until(lambda: windows('PULSE Security Desk'), 'no alert')[0]
    rect = wt.RECT()
    user.GetWindowRect(wt.HWND(hwnd), ct.byref(rect))
    user.SetCursorPos(rect.left + 50, rect.bottom - 27)
    time.sleep(.3)
    for event in (2, 4):  # left button down, up
        user.mouse_event(event, 0, 0, 0, 0)


def front():
    text = ct.create_unicode_buffer(300)
    user.GetWindowTextW(wt.HWND(user.GetForegroundWindow()), text, 300)
    return text.value


def main():
    pulse.refresh = lambda: None
    pulse.init()
    keys = [f'CVE-2027-9000{n}' for n in range(3)]
    date = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 3600))
    with pulse.db() as c:
        for key in keys:
            row = dict(id=key, title='Firefox test', desc='Synthetic', date=date, score=9.1, product='Mozilla Firefox', url='https://www.cve.org/')
            c.execute('INSERT INTO items VALUES(?,?,?)', ('CVE List', key, json.dumps(row)))
    server = pulse.Server((pulse.BIND, pulse.PORT), pulse.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    edge = subprocess.Popen([str(EDGE), '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=9333',
                             f'--user-data-dir={WORK / "edge"}', 'http://127.0.0.1:8765/'])
    try:
        window = until(lambda: windows(banner.PAGE_TITLE), 'PULSE did not open', 40)[0]
        time.sleep(3)

        def shown(key, name):
            until(lambda: pages() == ['http://127.0.0.1:8765/#cve=' + key], name)
            until(lambda: front().startswith(banner.PAGE_TITLE), f'{name}, in front is {front()!r}')
            print('PASS', name)
        user.ShowWindow(wt.HWND(window), 6)
        time.sleep(2)
        click_alert(keys[0])
        shown(keys[0], 'minimized')
        cover = tk.Tk()
        cover.title('Another program')
        cover.state('zoomed')
        for _ in range(20):
            cover.update()
            time.sleep(.1)
        user.SetForegroundWindow(wt.HWND(int(cover.wm_frame(), 16)))
        click = threading.Thread(target=click_alert, args=(keys[1],))
        click.start()
        end = time.monotonic() + 8
        while time.monotonic() < end:
            cover.update()
            time.sleep(.05)
        click.join()
        shown(keys[1], 'covered')
        cover.destroy()
        with urlopen(Request(DEBUG + '/new?http://127.0.0.1:8765/version', method='PUT'), timeout=5):
            time.sleep(2)
        opened = []
        banner.open_link({'cve': keys[2]}, browser=opened.append)
        if opened != ['http://127.0.0.1:8765/#open:cve=' + keys[2]]:
            raise SystemExit(f'FAIL another tab: {opened}')
        print('PASS another tab opens a new one')
    finally:
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(edge.pid)], capture_output=True)


main()
