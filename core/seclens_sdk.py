"""Explicit local-only API transport. No remote destinations or redirects."""
import json, urllib.request, urllib.error
from urllib.parse import urlencode
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

class Client:
    def __init__(self,token,port=8765):
        if not isinstance(token,str) or len(token)<32 or any(c in token for c in "\r\n"):raise ValueError("Invalid local API token")
        if type(port) is not int or not 1<=port<=65535:raise ValueError("Invalid port")
        self._base=f"http://127.0.0.1:{port}/api/v1"
        self._token=token
        self._opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def _request(self,path,body=None):
        data=None if body is None else json.dumps(body).encode()
        if data is not None and len(data)>524288:raise ValueError("Request too large")
        headers={"Authorization":"Bearer "+self._token}
        if data is not None:headers["Content-Type"]="application/json"
        req=urllib.request.Request(self._base+path,data=data,headers=headers)
        with self._opener.open(req,timeout=25) as response:
            content=response.read(3*1024*1024+1)
            if len(content)>3*1024*1024:raise ValueError("Response too large")
            return content
    @staticmethod
    def _id(value):
        import re
        if not isinstance(value,str) or not re.fullmatch(r"[a-f0-9]{32}",value):raise ValueError("Invalid project ID")
        return value
    def analyze(self,module,data,project_id=None,*,authorized=False):
        if authorized is not True:raise ValueError("Permission confirmation required")
        r={"module":module,"data":data,"authorized":True,"schema_version":1}
        if project_id:r["project_id"]=self._id(project_id)
        return json.loads(self._request("/analyze",r))
    def projects(self):return json.loads(self._request("/projects"))
    def create_project(self,name,scope,*,authorized=False):
        if authorized is not True:raise ValueError("Permission confirmation required")
        return json.loads(self._request("/projects",{"name":name,"scope":scope,"authorized":True}))
    def report(self,project_id,fmt="pdf",module="all"):
        if fmt not in ("pdf","html","json","md","csv","txt"):raise ValueError("Invalid format")
        return self._request("/projects/"+self._id(project_id)+"/report?"+urlencode({"format":fmt,"module":module}))
    def compare(self,project_id,before,after):
        if type(before) is not int or type(after) is not int or min(before,after)<0:raise ValueError("Invalid snapshot indexes")
        return json.loads(self._request("/projects/"+self._id(project_id)+"/compare",{"before":before,"after":after}))
