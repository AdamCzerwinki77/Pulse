"""Short-lived local Windows notification. No remote content is executed."""
import ctypes as ct
from ctypes import wintypes as wt
import json
import os
import subprocess
from pathlib import Path
from xml.etree import ElementTree as ET
import re
import sys
import tkinter as tk
import webbrowser

def dashboard_url(payload):
    group=payload.get('group','')
    if re.fullmatch('[a-f0-9]{32}',group):
        return 'http://127.0.0.1:8765/#open:alert-group='+group  # open: = use the PULSE tab that is already open
    # News banners open the article itself; only plain HTTPS links are accepted.
    link=str(payload.get('url') or '')
    if re.fullmatch(r'https://[^\s<>"\\]{1,1000}',link): return link
    # Older running servers only include the identifier in the banner title.
    key=payload.get('cve',payload.get('title','').partition(' · ')[0])
    return 'http://127.0.0.1:8765/'+('#open:cve='+key if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',key) else '')

APP_ID='PULSE.SecurityDesk'

# The script is constant. Feed-derived text travels only as XML on stdin.
CENTER_SCRIPT=r"""
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
$null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
$null=[Windows.UI.Notifications.ToastNotification,Windows.UI.Notifications,ContentType=WindowsRuntime]
$null=[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
$doc=[Windows.Data.Xml.Dom.XmlDocument]::new()
$doc.LoadXml([Console]::In.ReadToEnd())
$notifier=[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('PULSE.SecurityDesk')
$toast=[Windows.UI.Notifications.ToastNotification]::new($doc)
$toast.SuppressPopup=$true
$notifier.Show($toast)
"""

def center_xml(payload):
    toast=ET.Element('toast',activationType='protocol',launch=dashboard_url(payload))
    binding=ET.SubElement(ET.SubElement(toast,'visual'),'binding',template='ToastGeneric')
    for field in ('title','message','kind'):
        ET.SubElement(binding,'text').text=re.sub(r'[\x00-\x08\x0b-\x0c\x0e-\x1f]',' ',payload[field])
    ET.SubElement(toast,'audio',silent='true')
    return ET.tostring(toast,encoding='utf-8')

def notify_center(payload):
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,'Software\\Classes\\AppUserModelId\\'+APP_ID) as key:
        winreg.SetValueEx(key,'DisplayName',0,winreg.REG_SZ,'PULSE Security Desk')
    shell=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    subprocess.run([str(shell),'-NoLogo','-NoProfile','-NonInteractive','-Command',CENTER_SCRIPT],
                   input=center_xml(payload),creationflags=subprocess.CREATE_NO_WINDOW,
                   stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=12,check=True)

def show(payload):
    user=ct.windll.user32
    user.SetProcessDPIAware()
    area=wt.RECT()
    if not user.SystemParametersInfoW(48,0,ct.byref(area),0):
        raise OSError('Cannot determine desktop work area')
    root=tk.Tk()
    root.withdraw()
    root.title('PULSE Security Desk')
    root.overrideredirect(True)
    root.attributes('-topmost',True)
    root.attributes('-toolwindow',True)
    root.configure(bg='#334459')
    scale=root.winfo_fpixels('1i')/96
    def px(v): return round(scale*v)
    bg='#111c2c'
    accent='#ff879d' if payload['urgent'] else '#58e6bf'
    width=min(px(410),area.right-area.left-px(32))
    panel=tk.Frame(root,bg=bg)
    panel.pack(fill='both',expand=True,padx=1,pady=1)
    tk.Frame(panel,bg=accent,width=px(4)).pack(side='left',fill='y')
    body=tk.Frame(panel,bg=bg)
    body.pack(fill='both',expand=True,padx=px(15),pady=px(11))
    def label(parent,text,color,size,bold=False):
        return tk.Label(parent,text=text,fg=color,bg=bg,anchor='w',justify='left',
                        font=('Segoe UI',size,'bold' if bold else 'normal'),wraplength=width-px(42))
    top=tk.Frame(body,bg=bg)
    top.pack(fill='x')
    label(top,'PULSE   /   '+payload['kind'],accent,9,True).pack(side='left')
    def button(parent,text,command):
        return tk.Button(parent,text=text,command=command,bg=bg,fg='#aeeedd',relief='flat',bd=0,
                         cursor='hand2',activebackground='#213449',activeforeground='white',font=('Segoe UI',10,'bold'))
    button(top,'×',root.destroy).pack(side='right')
    label(body,payload['title'],'#f1f5fb',11,True).pack(fill='x',pady=(px(4),0))
    label(body,payload['message'],'#bbcadc',10).pack(fill='x',pady=px(4))
    def open_dashboard():
        webbrowser.open(dashboard_url(payload))
        root.destroy()
    action=f"View all {payload['groupCount']}  →" if payload.get('group') else 'Open article  →' if payload.get('url') else 'Open PULSE  →'
    button(body,action,open_dashboard).pack(anchor='w')
    root.update_idletasks()
    height=root.winfo_reqheight()
    x=area.right-width-px(14)
    y=max(area.top,area.bottom-height-px(14)-payload['slot']*px(260))
    root.geometry(f'{width}x{height}+{x}+{y}')
    root.update_idletasks()
    hwnd=wt.HWND(root.wm_frame() and int(root.wm_frame(),16))
    ex=user.GetWindowLongW(hwnd,-20)
    user.SetWindowLongW(hwnd,-20,ex|0x08000000|0x80)
    root.deiconify()
    root.update()
    user.SetWindowPos(hwnd,-1,x,y,width,height,0x0050)
    root.update()
    rect=wt.RECT()
    if not (user.IsWindowVisible(hwnd) and user.GetWindowRect(hwnd,ct.byref(rect))
            and rect.bottom<=area.bottom and rect.top>=area.top and user.GetWindowLongW(hwnd,-20)&8):
        raise OSError('Desktop banner not visible in work area')
    if payload.get('slot',0)==0:
        import winsound
        try:
            winsound.PlaySound(str(Path(__file__).with_name('pulse-chime.wav')),
                               winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NODEFAULT)
        except (RuntimeError,OSError):
            pass
    print(json.dumps(dict(visible=True,bottomGap=area.bottom-rect.bottom,rightGap=area.right-rect.right)),flush=True)
    root.after(15000,root.destroy)
    root.mainloop()

if __name__=='__main__':
    import threading
    payload=json.loads(sys.stdin.buffer.readline())
    def remember():
        try:
            notify_center(payload)
        except (OSError,subprocess.SubprocessError):
            # Keep the independent desktop banner even if Windows blocks toasts.
            print('Windows notification center unavailable',file=sys.stderr)
    threading.Thread(target=remember).start()
    show(payload)

