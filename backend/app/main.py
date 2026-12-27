import os
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import models  # noqa: F401  (this registers the tables)
from .db import Base, engine, get_db
from .routers import scans
from .uploads import MAX_UPLOAD_BYTES

Base.metadata.create_all(bind=engine)
ORIGINS = [o.strip() for o in os.getenv('ALLOWED_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173').split(',') if o.strip()]
app = FastAPI(title='CryptoLens API')


@app.middleware('http')
async def limit_upload_size(request: Request, call_next):
    length = request.headers.get('content-length', '')
    too_big = length.isdigit() and int(length) > MAX_UPLOAD_BYTES + 200000
    if request.url.path.startswith('/scans/upload') and too_big:
        return JSONResponse(status_code=413, content={'detail': 'The upload is larger than 10 MB'})
    return await call_next(request)


# Added after the size check so CORS wraps it and even error replies carry CORS headers
app.add_middleware(
    CORSMiddleware,
    allow_origins= ORIGINS,
    allow_methods=['*'],
    allow_headers=['*'],
)
app.include_router(scans.router)


@app.get('/health')
def health(db: Session = Depends(get_db)):
    db.execute(text('SELECT 1'))
    return {'status': 'ok', 'database': 'connected'}