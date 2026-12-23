from fastapi import (
APIRouter,
BackgroundTasks,
Depends,
File,
Form,
HTTPException,
Query,
UploadFile,
)
from sqlalchemy import select
from sqlalchemy.orm import Session
from fastapi.responses import HTMLResponse, JSONResponse
from ..analysis.roadmap import build_roadmap
from ..exports.cbom import build_cbom, validate_cbom
from ..exports.report import build_report_html
from ..db import get_db
from ..guard import UnsafeTargetError, validate_url
from ..analysis.engine import analyze, asset_to_dict
from ..models import Asset, Finding, Scan
from ..schemas import AssetOut, FindingOut, ScanOut, SnippetScanRequest,URLScanRequest
from ..runner import run_upload_scan, run_url_scan
from ..uploads import MAX_UPLOAD_BYTES

router = APIRouter(prefix='/scans', tags=['scans'])

CONSENT_MESSAGE = 'Consent is required: only scan sites and files you own or are allowed to test.'


def _new_scan(db, scan_type, target, years):
    scan = Scan(
        scan_type=scan_type,
        target=target[:2000],
        data_lifetime_years=years,
        status='queued',
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


@router.post('/url', response_model=ScanOut, status_code=201)
def create_url_scan(
    payload: URLScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    if not payload.consent:
        raise HTTPException(status_code=400, detail=CONSENT_MESSAGE)
    try:
        target = validate_url(payload.url)
    except UnsafeTargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scan = _new_scan(db, 'url', target['url'], payload.data_lifetime_years)
    background_tasks.add_task(run_url_scan, scan.id)
    return scan


@router.post('/upload', response_model=ScanOut, status_code=201)
def create_upload_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    data_lifetime_years: int = Form(5, ge=1, le=50),
    consent: bool = Form(False),
    db: Session = Depends(get_db),
):
    if not consent:
        raise HTTPException(status_code=400, detail=CONSENT_MESSAGE)
    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail='The upload is larger than 10 MB')
    if not data:
        raise HTTPException(status_code=400, detail='The uploaded file is empty')

    name = file.filename or 'unnamed'
    scan = _new_scan(db, 'file', 'upload: ' + name, data_lifetime_years)
    background_tasks.add_task(run_upload_scan, scan.id, name, data)
    return scan


@router.post('/snippet', response_model=ScanOut, status_code=201)
def create_snippet_scan(
    payload: SnippetScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    if not payload.consent:
        raise HTTPException(status_code=400, detail=CONSENT_MESSAGE)
    scan = _new_scan(db, 'code', 'snippet: ' + payload.filename, payload.data_lifetime_years)
    background_tasks.add_task(
        run_upload_scan, scan.id, payload.filename, payload.code.encode('utf-8')
    )
    return scan


@router.get('', response_model=list[ScanOut])
def list_scans(db: Session = Depends(get_db)):
    stmt = select(Scan).order_by(Scan.id.desc()).limit(50)
    return db.execute(stmt).scalars().all()


@router.get('/{scan_id}', response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    return scan


@router.get('/{scan_id}/assets', response_model=list[AssetOut])
def get_scan_assets(
    scan_id: int,
    asset_type: str | None = None,
    db: Session = Depends(get_db),
):
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    stmt = select(Asset).where(Asset.scan_id == scan_id).order_by(Asset.id)
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type)
    return db.execute(stmt).scalars().all()


@router.get('/{scan_id}/findings', response_model=list[FindingOut])
def get_scan_findings(
    scan_id: int,
    severity: str | None = None,
    db: Session = Depends(get_db),
):
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    stmt = select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    return db.execute(stmt).scalars().all()


@router.get('/{scan_id}/report')
def get_scan_report(
    scan_id: int,
    data_lifetime_years: int | None = Query(None, ge=1, le=50),
    db: Session = Depends(get_db),
):
    # Recalculated from the saved assets each time, so the shelf life can be changed freely
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    years = data_lifetime_years or scan.data_lifetime_years
    stmt = select(Asset).where(Asset.scan_id == scan_id).order_by(Asset.id)
    rows = db.execute(stmt).scalars().all()
    findings, summary = analyze([asset_to_dict(row) for row in rows], years)
    return {
        'scan': {
            'id': scan.id,
            'type': scan.scan_type,
            'target': scan.target,
            'status': scan.status,
        },
        'summary': summary,
        'findings': findings,
    }

def _load_analysis(db, scan_id, years):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    stmt = select(Asset).where(Asset.scan_id == scan_id).order_by(Asset.id)
    assets = [asset_to_dict(row) for row in db.execute(stmt).scalars().all()]
    findings, summary = analyze(assets, years or scan.data_lifetime_years)
    return scan, assets, findings, summary


@router.get('/{scan_id}/roadmap')
def get_scan_roadmap(
    scan_id: int,
    data_lifetime_years: int | None = Query(None, ge=1, le=50),
    db: Session = Depends(get_db),
):
    scan, _assets, findings, summary = _load_analysis(db, scan_id, data_lifetime_years)
    return {
        'scan_id': scan.id,
        'data_lifetime_years': summary['data_lifetime_years'],
        'roadmap': build_roadmap(findings, summary['failed_checks']),
    }


@router.get('/{scan_id}/cbom')
def get_scan_cbom(scan_id: int, download: bool = False, db: Session = Depends(get_db)):
    scan, assets, _findings, _summary = _load_analysis(db, scan_id, None)
    headers = None
    if download:
        headers = {'Content-Disposition': f'attachment; filename=cbom-scan-{scan_id}.json'}
    return JSONResponse(content=build_cbom(scan, assets), headers=headers)


@router.get('/{scan_id}/cbom/validate')
def validate_scan_cbom(scan_id: int, db: Session = Depends(get_db)):
    scan, assets, _findings, _summary = _load_analysis(db, scan_id, None)
    valid, message = validate_cbom(build_cbom(scan, assets))
    return {'valid': valid, 'message': message}


@router.get('/{scan_id}/export/report', response_class=HTMLResponse)
def export_report(
    scan_id: int,
    data_lifetime_years: int | None = Query(None, ge=1, le=50),
    download: bool = False,
    db: Session = Depends(get_db),
):
    scan, _assets, findings, summary = _load_analysis(db, scan_id, data_lifetime_years)
    roadmap = build_roadmap(findings, summary['failed_checks'])
    page = build_report_html(
        {'target': scan.target, 'type': scan.scan_type}, summary, findings, roadmap
    )
    headers = None
    if download:
        headers = {'Content-Disposition': f'attachment; filename=cryptolens-report-{scan_id}.html'}
    return HTMLResponse(content=page, headers=headers)