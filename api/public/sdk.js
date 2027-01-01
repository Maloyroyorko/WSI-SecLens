/** Same-origin SDK for authenticated SecLens local web UI integrations. */
export class SecLensClient {
  #token;
  constructor(token) {
    if(typeof token!=="string"||token.length<32||/[\r\n]/.test(token))throw Error("Invalid local token.");
    if(!["127.0.0.1","localhost","[::1]"].includes(location.hostname))throw Error("Local workspace required.");
    this.#token=token;
  }
  async #request(path,body) {
    const r=await fetch("/api/v1"+path,{method:body?"POST":"GET",headers:{"Authorization":"Bearer "+this.#token,...(body?{"Content-Type":"application/json"}:{})},body:body?JSON.stringify(body):undefined,credentials:"omit",cache:"no-store",redirect:"error"});
    if(!r.ok)throw Error("Local API request failed.");
    return r;
  }
  #id(id){if(!/^[a-f0-9]{32}$/.test(id))throw Error("Invalid project ID.");return id;}
  async analyze(module,data,authorized,projectId){if(authorized!==true)throw Error("Permission required.");return (await this.#request("/analyze",{schema_version:1,module,data,authorized:true,...(projectId?{project_id:this.#id(projectId)}:{})})).json();}
  async projects(){return (await this.#request("/projects")).json();}
  async report(id,format="pdf",module="all"){if(!["pdf","html","json","md","csv","txt"].includes(format))throw Error("Invalid format.");return (await this.#request("/projects/"+this.#id(id)+"/report?"+new URLSearchParams({format,module}))).blob();}
}
