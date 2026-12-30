"""Headless Edge smoke test on an ephemeral port with a synthetic catalog and mocked endpoints."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / 'PULSE/index.html').read_text(encoding='utf8')
CATALOG = dict(vendorNames=['example'], inventories={'Lab <A>': 'Example App'},
               aliases={}, ambiguous=[], cpeNames={}, cpeAliases={}, productExtras={})
SIM = r"""
const user=new URLSearchParams(location.search).get('user')
window.PULSE_STATE={prefs:user==='owner'?{'pulse.watch':'["my term"]'}:{},history:{}}
if(user!=='local')window.PULSE_ACCOUNT={tab:'test',name:'test',owner:user==='owner'}
const calls=[]
let denyWrite=false
window.fetch=async (url,options={})=>{
 const request=JSON.parse(options.body||'{}')
 calls.push(request.action||url)
 if(url==='/updates'){
   if(request.action==='install'){
    window.installPayload=request
    return Response.json({installing:false,error:'Simulated failure'})
   }
   return Response.json({allowed:true,current:'2.19',configured:true,repo:'example/test',
     available:true,version:'2.20',notes:'<img src=x onerror=alert()>',digest:'abc'})
 }
 if(url==='/state'&&denyWrite)return new Response('',{status:500})
 if(url==='/data')return Response.json({items:[],busy:false,alerts:{enabled:false},sources:{},revFormat:'2'})
 return Response.json({})
}
"""
CHECKS = r"""
async function checks(){
 const check=(v,m)=>{if(!v)throw Error(m)}
 const send=message=>navigator.sendBeacon('/result',message)
 try{
  check($('group').options[1].text==='Lab <A>'&&$('group').options.length===3,'group filter')
  check(terms[0]===(user==='owner'?'my term':'example'),'watchlist')
  if(user==='member'){
   check($('updates').hidden&&!calls.includes('status'),'member')
   send('PASS member')
   return
  }
  check(calls.includes('status')&&!$('releaseNotice').hidden,'startup check')
  $('releaseView').click()
  check(!$('releaseNotes').querySelector('img')&&$('releaseNotes').textContent.startsWith('<img'),'unsafe notes')
  $('releaseDismiss').click()
  check($('releaseNotice').hidden,'later')
  $('updates').click()
  await $('releaseCheck').onclick()
  check(calls.includes('check'),'manual')
  window.confirm=()=>false
  await $('releaseInstall').onclick()
  check(!calls.includes('install'),'cancel')
  window.confirm=()=>true
  denyWrite=user==='local'
  store.setItem('test','save')
  await $('releaseInstall').onclick()
  if(denyWrite){
   check(!calls.includes('install')&&$('releaseBody').textContent.includes('Update cancelled'),'save failure')
  }else{
   check(calls.indexOf('install')===calls.lastIndexOf('/state')+1,'save order')
   check(window.installPayload.version==='2.20'&&window.installPayload.digest==='abc','digest')
   check($('releaseBody').textContent.includes('Simulated failure'),'install errors')
  }
  check(document.documentElement.scrollWidth<=innerWidth+1,'overflow')
  send('PASS '+user)
 }catch(e){send(String(e))}
}
"""
doc = PAGE.replace('<script src="/state.js"></script>', '<script>'+SIM+'</script>')
doc = doc.replace('<script src="/catalog.js"></script>',
                  '<script>window.PULSE_CATALOG='+json.dumps(CATALOG)+'</script>')
doc = doc.replace('visitAlert();render();load()})', 'visitAlert();render();load().then(checks)})')
doc = doc.replace('</script></html>', CHECKS+'</script></html>')


class MockServer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(doc.encode())

    def do_POST(self):
        if self.path != '/result':
            return self.send_error(404)
        self.server.result = self.rfile.read(int(self.headers['content-length'])).decode()
        self.send_response(204)
        self.end_headers()
        self.server.done.set()


if __name__ == '__main__':
    browser = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft/Edge/Application/msedge.exe'
    with ThreadingHTTPServer(('127.0.0.1', 0), MockServer) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for user, width in [('owner', 1440), ('local', 780), ('member', 960)]:
            server.done = threading.Event()
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
                proc = subprocess.Popen([browser, '--headless=new', '--disable-gpu', '--no-first-run',
                                         '--disable-background-networking', '--user-data-dir='+temp,
                                         f'--window-size={width},950',
                                         f'http://127.0.0.1:{server.server_port}/?user={user}'],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    assert server.done.wait(25), 'Edge timeout'
                    print(server.result)
                    assert server.result == 'PASS '+user
                finally:
                    proc.terminate()
                    proc.wait(timeout=10)
        server.shutdown()
