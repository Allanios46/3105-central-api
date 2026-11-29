import os, hashlib, secrets
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from supabase import create_client, Client

SUPABASE_URL = os.getenv('SUPABASE_URL', '').strip()
SUPABASE_SERVICE_ROLE_KEY = os.getenv('SUPABASE_SERVICE_ROLE_KEY', '').strip()
ADMIN_API_TOKEN = os.getenv('ADMIN_API_TOKEN', '').strip()

app = FastAPI(title='3105 Central API', version='1.0.0', description='API central de licenças e permissões do 3105')
app.add_middleware(CORSMiddleware, allow_origins=os.getenv('CORS_ORIGINS', '*').split(','), allow_credentials=False, allow_methods=['GET','POST','PATCH','DELETE'], allow_headers=['Authorization','Content-Type'])

_db: Optional[Client] = None

def db() -> Client:
    global _db
    if not SUPABASE_URL or not SUPABASE_SERVICE_ROLE_KEY:
        raise HTTPException(503, 'Servidor ainda não configurado com as credenciais do banco.')
    if _db is None:
        _db = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
    return _db

def admin(authorization: Optional[str] = Header(default=None)):
    if not ADMIN_API_TOKEN:
        raise HTTPException(503, 'ADMIN_API_TOKEN não configurado no servidor.')
    if not authorization or not secrets.compare_digest(authorization, f'Bearer {ADMIN_API_TOKEN}'):
        raise HTTPException(401, 'Acesso administrativo não autorizado.')

def key_digest(value: str) -> str:
    return hashlib.sha256(value.strip().upper().encode()).hexdigest()

class FunctionIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = ''
    package_path: Optional[str] = None
    enabled: bool = True

class KeyIn(BaseModel):
    expires_at: Optional[datetime] = None

class BindIn(BaseModel):
    license_id: str
    function_id: str

class ActivateIn(BaseModel):
    key: str = Field(min_length=8, max_length=100)
    device_id: str = Field(min_length=8, max_length=200)
    device_name: str = Field(default='iOS', max_length=100)

class CheckIn(BaseModel):
    key: str
    device_id: str

@app.get('/')
def root():
    return {'service':'3105 Central API','version':'1.0.0','status':'online','docs':'/docs'}

@app.get('/health')
def health():
    return {'status':'ok','service':'3105-central'}

@app.post('/admin/functions', dependencies=[Depends(admin)])
def create_function(body: FunctionIn):
    result = db().table('functions').insert(body.model_dump()).execute()
    return result.data[0]

@app.get('/admin/functions', dependencies=[Depends(admin)])
def list_functions():
    return db().table('functions').select('*').order('created_at', desc=True).execute().data

@app.patch('/admin/functions/{function_id}', dependencies=[Depends(admin)])
def update_function(function_id: str, body: FunctionIn):
    result = db().table('functions').update(body.model_dump()).eq('id', function_id).execute()
    if not result.data: raise HTTPException(404, 'Função não encontrada.')
    return result.data[0]

@app.delete('/admin/functions/{function_id}', dependencies=[Depends(admin)])
def delete_function(function_id: str):
    db().table('functions').delete().eq('id', function_id).execute()
    return {'deleted':True}

@app.post('/admin/keys', dependencies=[Depends(admin)])
def create_key(body: KeyIn):
    raw = '3105-' + '-'.join(secrets.token_hex(3).upper() for _ in range(3))
    payload = {'key_hash':key_digest(raw), 'key_prefix':raw[:9], 'expires_at':body.expires_at.isoformat() if body.expires_at else None, 'status':'active', 'max_devices':1}
    result = db().table('license_keys').insert(payload).execute()
    return {'key':raw, 'license':result.data[0], 'warning':'Guarde esta KEY agora. Ela não será exibida novamente.'}

@app.get('/admin/keys', dependencies=[Depends(admin)])
def list_keys():
    return db().table('license_keys').select('id,key_prefix,client_id,expires_at,status,created_at').order('created_at', desc=True).execute().data

@app.post('/admin/permissions', dependencies=[Depends(admin)])
def grant_function(body: BindIn):
    result = db().table('key_functions').upsert({'license_id':body.license_id,'function_id':body.function_id}, on_conflict='license_id,function_id').execute()
    return result.data

@app.delete('/admin/permissions', dependencies=[Depends(admin)])
def revoke_function(body: BindIn):
    db().table('key_functions').delete().eq('license_id',body.license_id).eq('function_id',body.function_id).execute()
    return {'revoked':True}

@app.post('/client/activate')
def activate(body: ActivateIn):
    client = db()
    found = client.table('license_keys').select('*').eq('key_hash',key_digest(body.key)).limit(1).execute().data
    if not found: raise HTTPException(403, 'KEY inválida.')
    lic = found[0]
    if lic['status'] != 'active': raise HTTPException(403, 'KEY bloqueada ou inativa.')
    if lic.get('expires_at') and datetime.fromisoformat(lic['expires_at'].replace('Z','+00:00')) <= datetime.now(timezone.utc):
        raise HTTPException(403, 'KEY expirada.')
    if lic.get('client_id'):
        old = client.table('clients').select('device_id').eq('id',lic['client_id']).limit(1).execute().data
        if old and old[0]['device_id'] != body.device_id: raise HTTPException(403, 'KEY já vinculada a outro dispositivo.')
        client.table('clients').update({'device_name':body.device_name,'last_seen_at':datetime.now(timezone.utc).isoformat()}).eq('id',lic['client_id']).execute()
    else:
        created = client.table('clients').insert({'device_id':body.device_id,'device_name':body.device_name,'last_seen_at':datetime.now(timezone.utc).isoformat()}).execute().data[0]
        client.table('license_keys').update({'client_id':created['id']}).eq('id',lic['id']).execute()
    return client_entitlements(lic['id'], body.device_id)

def client_entitlements(license_id: str, device_id: str):
    client = db()
    lic_rows = client.table('license_keys').select('*').eq('id',license_id).limit(1).execute().data
    if not lic_rows: raise HTTPException(403,'Licença não encontrada.')
    lic = lic_rows[0]
    if lic['status'] != 'active': raise HTTPException(403,'KEY inativa.')
    if lic.get('expires_at') and datetime.fromisoformat(lic['expires_at'].replace('Z','+00:00')) <= datetime.now(timezone.utc): raise HTTPException(403,'KEY expirada.')
    client_row = client.table('clients').select('*').eq('id',lic['client_id']).limit(1).execute().data
    if not client_row or client_row[0]['device_id'] != device_id: raise HTTPException(403,'Dispositivo não autorizado.')
    links = client.table('key_functions').select('function_id').eq('license_id',license_id).execute().data
    ids = [x['function_id'] for x in links]
    functions = client.table('functions').select('id,name,description,package_path').in_('id',ids).eq('enabled',True).execute().data if ids else []
    return {'valid':True,'expires_at':lic.get('expires_at'),'device_bound':True,'functions':functions}

@app.post('/client/check')
def check(body: CheckIn):
    rows = db().table('license_keys').select('id').eq('key_hash',key_digest(body.key)).limit(1).execute().data
    if not rows: raise HTTPException(403,'KEY inválida.')
    return client_entitlements(rows[0]['id'], body.device_id)
