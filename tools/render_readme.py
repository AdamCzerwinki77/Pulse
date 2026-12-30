"""Render the limited Markdown used by README.md, with embedded local screenshots."""
import re, base64, html
from pathlib import Path
root=Path(__file__).resolve().parents[1]/'PULSE'
def inline(s):
    s=html.escape(s)
    s=re.sub(r'\*\*(.*?)\*\*',r'<strong>\1</strong>',s)
    s=re.sub(r'`([^`]+)`',r'<code>\1</code>',s)
    return re.sub(r'\[([^\]]+)\]\((https?://[^\s)"]+|#[\w-]+)\)',r'<a href="\2">\1</a>',s)
out=[]
nav=[]
block=''
code=False
for line in (root/'README.md').read_text(encoding='utf8').splitlines()+['']:
    tag='' if code else 'ul' if line.startswith('- ') else 'ol' if re.match(r'\d+\. ',line) else 'table' if line.startswith('|') else ''
    first=tag!=block
    if first:
        if block:out.append('</'+block+'>')
        if tag=='ol':out.append(f'<ol start="{int(line.split(".")[0])}">')
        elif tag:out.append('<'+tag+'>')
        block=tag
    if line.startswith('```'):
        out.append('</pre>' if code else '<pre>')
        code=not code
        continue
    if code:
        out.append(html.escape(line))
        continue
    if not line or line=='---':continue
    if tag=='table':
        if re.fullmatch(r'[| :\-]+',line):continue
        if line.startswith('| ---'): continue
        cell='th' if first else 'td'
        out.append('<tr>'+''.join(f'<{cell}>{inline(c.strip())}</{cell}>' for c in line.strip('|').split('|'))+'</tr>')
    elif tag:out.append('<li>'+inline(line.split(' ',1)[1])+'</li>')
    elif line.startswith('#'):
        level=len(line.split(' ')[0])
        title=inline(line[level+1:])
        anchor=re.sub(r'[^\w -]','',line[level+1:].lower()).strip().replace(' ','-')
        if level==2:nav.append(f'<a href="#{anchor}">{title}</a>')
        out.append(f'<h{level} id="{anchor}">{title}</h{level}>')
    elif line.startswith('!['):
        title,path=re.fullmatch(r'!\[(.+)\]\((docs/[a-z]+\.png)\)',line).groups()
        data=base64.b64encode((root/path).read_bytes()).decode()
        out.append(f'<img alt="{html.escape(title)}" src="data:image/png;base64,{data}">')
    else:out.append('<p>'+inline(line)+'</p>')
out.insert(1,'<nav>'+' '.join(nav)+'</nav>')
page="""<!doctype html><html lang="pl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PULSE 2.7 · Security Desk</title>
<style>
pre{overflow:auto;padding:14px;background:#111b2b;border-radius:8px;line-height:1.55}
*{box-sizing:border-box}body{margin:0;background:#0a101a;color:#c5d2e3;font:17px/1.6 "Segoe UI",sans-serif}main{max-width:1080px;padding:3vw max(18px,4vw) 80px;margin:auto}h1,h2,h3,strong,th{color:#f1f7ff}h1{font-size:clamp(28px,5vw,45px);letter-spacing:-.04em;border-top:4px solid #58e6bf;padding-top:20px}h2{font-size:26px;margin:2em 0 .55em;border-bottom:1px solid #2b3c55;padding-bottom:.25em}p,li{max-width:82ch}li{margin:.5em 0}a,code{color:#65e8c3}nav{display:flex;flex-wrap:wrap;gap:8px 20px;font-size:15px;margin-top:24px}img{border:1px solid #2b3c55;border-radius:10px;display:block;max-width:100%;margin:24px auto}table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:10px;border:1px solid #30405a}th{background:#152234}tr td:first-child strong{color:#58e6bf}tr:nth-child(2) td:first-child strong,tr:nth-child(3) td:first-child strong{color:#ff879d}
@media print{body,strong,h1,h2,h3,th,a,code{background:white;color:black}img,li,tr{break-inside:avoid}h2,h3{break-after:avoid}nav{display:none}}
</style><main>"""
heading=(root/'README.md').read_text(encoding='utf8').splitlines()[0].removeprefix('# ')
page=re.sub(r'<title>.*?</title>',lambda _: '<title>'+html.escape(heading)+'</title>',page)
(root/'README.html').write_text(page+'\n'.join(out)+'</main></html>',encoding='utf8')
