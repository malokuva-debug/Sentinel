"""Local-only intentionally weak fixture for SENTINEL R7 passive-check tests.
Run with: uvicorn tests.fixtures.r7.intentionally_vulnerable_app:app --host 127.0.0.1 --port 8899
Never expose this fixture to a public interface.
"""
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
app=FastAPI(docs_url=None,redoc_url=None)
@app.get('/',response_class=HTMLResponse)
async def index():
 return '<html><body><a href="/profile?id=1">Profile</a><form action="/search" method="GET"><input name="q"></form><script src="/static/app.js"></script></body></html>'
@app.get('/profile')
async def profile(id:str='1'):
 return JSONResponse({'user_id':id,'access_token':'fixture-secret-must-not-persist'})
@app.get('/search',response_class=HTMLResponse)
async def search(q:str=''):
 # Intentionally reflects input for safe marker-only test; no script execution payloads.
 return f'<html><body>Search term: {q}</body></html>'
@app.get('/static/app.js')
async def script(): return '/* local fixture */'
