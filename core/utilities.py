import base64,hashlib,json
from datetime import datetime,timezone
def transform(operation,text):
    if not isinstance(text,str) or len(text.encode())>262144:raise ValueError("Input too large")
    raw=text.encode()
    if operation=="sha256":return hashlib.sha256(raw).hexdigest()
    if operation=="base64-encode":return base64.b64encode(raw).decode()
    if operation=="base64-decode":return base64.b64decode(text,validate=True).decode("utf-8")
    if operation=="json-format":return json.dumps(json.loads(text),indent=2,ensure_ascii=False)
    if operation=="timestamp":return datetime.fromtimestamp(int(text),timezone.utc).isoformat()
    raise ValueError("Unknown operation")
