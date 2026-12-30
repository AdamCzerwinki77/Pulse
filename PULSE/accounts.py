"""Optional accounts for a single local PULSE server. First account owns pre-existing data."""
from pathlib import Path
import getpass, hashlib, hmac, json, os, re, secrets, sqlite3, threading, time, uuid
from http.cookies import SimpleCookie, CookieError

DATA=Path(os.environ.get('PULSE_DATA') or Path(__file__).resolve().parent)
AUTH=DATA/'accounts.sqlite'
COOKIE='pulse_session'
ROUNDS=600000
sessions={}
failures={}
lock=threading.Lock()

def enabled():
    return AUTH.exists()

def derive(password,salt):
    return hashlib.pbkdf2_hmac('sha256',password.encode(),salt,ROUNDS)

def create(name,password,owner_password=None):
    if not re.fullmatch(r'[A-Za-z0-9._-]{2,40}',name) or not 15<=len(password)<=256:
        raise ValueError('Use 2-40 letters, digits, dots, _ or - for the name and 15-256 characters for the password.')
    salt=secrets.token_bytes(16)
    digest=derive(password,salt)
    DATA.mkdir(parents=True,exist_ok=True)
    with sqlite3.connect(AUTH,timeout=15) as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt BLOB, digest BLOB, owner INTEGER)')
        admin=c.execute('SELECT salt,digest FROM users WHERE owner=1').fetchone()
        if admin and (not owner_password or not hmac.compare_digest(admin[1],derive(owner_password,admin[0]))):
            raise ValueError('Owner password required.')
        uid=str(uuid.uuid4())
        c.execute('INSERT INTO users VALUES(?,?,?,?,?)',(uid,name,salt,digest,int(not admin)))
    return uid

def login(name,password):
    if not isinstance(name,str) or not isinstance(password,str) or len(name)>40 or len(password)>256:return None
    with lock:
        now=time.monotonic()
        for key,times in list(failures.items()):
            failures[key]=[t for t in times if now-t<60]
            if not failures[key]: del failures[key]
        if len(failures.get(name.lower(),[]))>=5 or sum(map(len,failures.values()))>=30:return None
        with sqlite3.connect(AUTH) as c:
            user=c.execute('SELECT id,name,salt,digest,owner FROM users WHERE name=?',(name,)).fetchone()
        value=derive(password,user[2] if user else bytes(16))
        if not user or not hmac.compare_digest(user[3],value):
            failures.setdefault(name.lower(),[]).append(now)
            return None
        failures.pop(name.lower(),None)
        for k,entry in list(sessions.items()):
            if entry['until']<=now:del sessions[k]
        token=secrets.token_urlsafe(32)
        sessions[token]=dict(uid=user[0],name=user[1],owner=bool(user[4]),until=now+43200,tab=secrets.token_hex(16))
        return token

def lookup(handler):
    cookies=SimpleCookie()
    try: cookies.load(handler.headers.get('Cookie',''))
    except CookieError:return None
    token=cookies[COOKIE].value if COOKIE in cookies else ''
    with lock:
        user=sessions.get(token)
        if not user or user['until']<=time.monotonic():return None
        if handler.path not in ('/','/state.js','/catalog.js') and handler.headers.get('X-Pulse-Session')!=user['tab']:return None
        if handler.path=='/logout':sessions.pop(token,None)
        return user

def reply(handler,body,code=200,cookie=None,mime='text/html'):
    handler.send_response(code)
    handler.send_header('Content-Type',mime+'; charset=utf-8')
    handler.send_header('Cache-Control','no-store')
    handler.send_header('X-Frame-Options','DENY')
    handler.send_header('Cross-Origin-Resource-Policy','same-origin')
    if cookie is not None:
        handler.send_header('Set-Cookie',COOKIE+'='+cookie+'; HttpOnly; SameSite=Strict; Path=/'+('' if cookie else '; Max-Age=0'))
    handler.send_header('Content-Length',str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)

def authorize(handler):
    handler.user=None
    if not enabled(): return True
    post=handler.command=='POST'
    if post and handler.path=='/login':
        try:
            size=int(handler.headers.get('Content-Length','0'))
            if not 0<size<=4096 or handler.headers.get_content_type()!='application/json':raise ValueError()
            form=json.loads(handler.rfile.read(size))
            token=login(form['name'],form['password'])
        except (ValueError,TypeError,KeyError):token=None
        reply(handler,b'{}',200 if token else 403,token,'application/json')
        return False
    handler.user=lookup(handler)
    if not handler.user:
        if not post and handler.path=='/':
            reply(handler,Path(__file__).with_name('login.html').read_bytes())
        else:reply(handler,b'{}',401,mime='application/json')
        return False
    if post and handler.path=='/logout':
        reply(handler,b'{}',cookie='',mime='application/json')
        return False
    return True

def private(user):
    return user and not user['owner']

def user_db(user):
    path=DATA/'profiles'/user['uid']
    path.mkdir(exist_ok=True,parents=True)
    c=sqlite3.connect(path/'private.sqlite',timeout=25)
    c.executescript('''CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE IF NOT EXISTS preferences(name TEXT PRIMARY KEY,payload TEXT);
        CREATE TABLE IF NOT EXISTS ui_state(kind TEXT,key TEXT,value TEXT,PRIMARY KEY(kind,key));
        CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, payload TEXT);''')
    return c

if __name__=='__main__':
    print('PULSE | Local accounts')
    try:
        if enabled():
            admin=getpass.getpass('Owner password: ')
        else:
            print('The first account owns existing local data. Creating it enables sign-in.')
            admin=None
        name=input('New account name: ').strip()
        password=getpass.getpass('Password (15-256 characters): ')
        if password!=getpass.getpass('Repeat password: '):raise ValueError('Passwords differ.')
        create(name,password,admin)
        print('Account saved. Reload PULSE to sign in.')
    except (ValueError,sqlite3.Error) as e:
        print('Account not created:',e)
        raise SystemExit(1)
