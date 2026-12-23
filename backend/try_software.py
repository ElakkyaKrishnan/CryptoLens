import json

from app.scanners.software import analyze_software

headers = {'server': 'nginx/1.18.0 (Ubuntu)', 'x-powered-by': 'PHP/7.4.3'}
results = analyze_software(headers, 'WordPress 5.0')
print(json.dumps(results, indent=2)[:8000])