import {inspectJwt,verifyJwt} from "./jwt.js";
const $=id=>document.getElementById(id);
const MODULES={"headers":"HTTP headers","csp":"Content Security Policy","cors":"CORS","cache":"Cache policies","infrastructure":"Infrastructure indicators","tls":"TLS metadata","cookies":"Cookie attributes (offline editor)","storage":"Storage metadata","har":"HAR summary","api":"API inventory","graphql":"GraphQL metadata","openapi":"OpenAPI / Swagger","urls":"Imported URL inventory","robots":"Robots.txt summary","sitemap":"Sitemap document","admin-routes":"Owner route manifest"};
const headerSample={headers:{"Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'","Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"strict-origin","Access-Control-Allow-Origin":"https://example.test"}};
const examples={headers:headerSample,csp:headerSample,cors:headerSample,cache:headerSample,infrastructure:{headers:{"Via":"sample","Cache-Status":"sample"}},tls:{protocol:"TLS 1.3",not_after:"2030-01-01T00:00:00Z"},cookies:{cookies:[{secure:true,httpOnly:true,sameSite:"lax",persistent:false}]},storage:{localStorage:["setting"],sessionStorage:[],indexedDB:[]},har:{log:{entries:[{request:{method:"GET",url:"https://example.test/api/items/123"},response:{status:200}}]}},api:{log:{entries:[{request:{method:"GET",url:"https://example.test/api/items/123"},response:{status:200}}]}},graphql:{operations:[{type:"query",variables:{example:1}}],schema:{types:[{kind:"OBJECT"}]}},openapi:{openapi:"3.1.0",paths:{"/items/{id}":{get:{responses:{"200":{description:"OK"}}}}}},urls:{urls:["https://example.test/about","https://example.test/items/123"]},robots:{document:"User-agent: *\nDisallow: /private\nSitemap: https://example.test/sitemap.xml"},sitemap:{document:'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.test/about</loc></url></urlset>'},"admin-routes":{source:"owner-manifest",routes:[{path:"/management/settings",category:"admin"}]}};
Object.assign(MODULES,{technology:"Declared technologies",dependencies:"Dependency manifest",dom:"HTML structure",websocket:"WebSocket metadata",soap:"SOAP XML",sse:"SSE metadata",oauth:"OAuth / OIDC controls",references:"Advisory reference IDs"});
Object.assign(examples,{technology:{components:[{kind:"framework"},{kind:"runtime"}]},dependencies:{dependencies:{example:"1.0"}},dom:{document:"<form><input></form><script></script>"},websocket:{messages:[{direction:"sent"},{direction:"received"}]},soap:{document:'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Body/></Envelope>'},sse:{document:"event: example\ndata: sample"},oauth:{pkce_configured:true,state_used:true,nonce_used:true},references:{ids:["CWE-79","CWE-89"]}});
for(const [value,label] of Object.entries(MODULES)) for(const id of ["module","report-module"]){const o=document.createElement("option");o.value=value;o.textContent=label;$(id).append(o);}
let token="",lastResult=null;
const pretty=x=>JSON.stringify(x,null,2);
function minimize(module,data){
 if(module==="cookies"&&Array.isArray(data.cookies))return {cookies:data.cookies.map(c=>({secure:c.secure===true,httpOnly:c.httpOnly===true,sameSite:c.sameSite,persistent:c.persistent===true}))};
 if(module==="storage"){const out={};for(const k of ["localStorage","sessionStorage","indexedDB","cacheStorage","serviceWorkers"]){const v=data[k];out[k]=v&&typeof v==="object"?Object.keys(v).slice(0,1000).map(()=>null):[];}return out;}
 if((module==="api"||module==="har")&&Array.isArray(data.log?.entries)){
  return {log:{entries:data.log.entries.map(e=>{let url=e.request?.url||"";try{const u=new URL(url);if(u.username||u.password)url="invalid://credential-url";else url=u.origin+u.pathname;}catch{url=String(url).split(/[?#]/)[0];}return {request:{method:e.request?.method,url},response:{status:e.response?.status}};})}};
 }
 if(["headers","csp","cors","cache","infrastructure"].includes(module)&&data.headers){
   const allowed=new Set(["content-security-policy","content-security-policy-report-only","access-control-allow-origin","access-control-allow-credentials","access-control-allow-methods","cache-control"]);
   const sanitize=(name,value)=>allowed.has(String(name).toLowerCase())?String(value).replace(/'(?:nonce-|sha(?:256|384|512)-)[^']+'/gi,"'nonce-redacted'"):"[masked]";
   if(Array.isArray(data.headers))return {headers:data.headers.map(h=>({name:h.name,value:sanitize(h.name,h.value)}))};
   return {headers:Object.fromEntries(Object.entries(data.headers).map(([k,v])=>[k,Array.isArray(v)?v.map(x=>sanitize(k,x)):sanitize(k,v)]))};
 }
 return data;
}
function status(id,msg){$(id).textContent=msg;}
async function api(path,options={}){
 if(!token)throw Error("Connect to the local API first.");
 const headers={"Authorization":"Bearer "+token,...(options.body?{"Content-Type":"application/json"}:{})};
 const r=await fetch(path,{...options,headers,credentials:"omit",cache:"no-store",redirect:"error"});
 if(!r.ok){let error="Request failed ("+r.status+").";try{error=(await r.json()).error||error;}catch{}throw Error(error);}
 return r;
}
const jsonApi=async(path,opts)=> (await api(path,opts)).json();
function setProjects(projects){
 for(const id of ["project","report-project"]){
  const s=$(id),previous=s.value;s.replaceChildren();const blank=document.createElement("option");blank.value="";blank.textContent=id==="project"?"Do not save":"Select project";s.append(blank);
  for(const p of projects){const o=document.createElement("option");o.value=p.id;o.textContent=p.name+" ("+p.snapshot_count+" snapshots)";s.append(o);} if([...s.options].some(o=>o.value===previous))s.value=previous;
 }
}
async function refresh(){const x=await jsonApi("/api/v1/projects");setProjects(x.projects);}
function saveBlob(blob,name){const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function projectId(){const id=$("report-project").value;if(!/^[a-f0-9]{32}$/.test(id))throw Error("Select a project.");return id;}
function bind(id,statusId,fn){$(id).addEventListener("click",async()=>{const b=$(id);b.disabled=true;try{await fn();}catch(e){status(statusId,e.message||"Operation failed.");}finally{b.disabled=false;}});}
document.querySelectorAll(".nav").forEach(b=>b.addEventListener("click",()=>{document.querySelectorAll(".nav").forEach(x=>x.classList.toggle("active",x===b));document.querySelectorAll(".view").forEach(x=>x.classList.toggle("hidden",x.id!==b.dataset.view));}));
$("theme").addEventListener("click",()=>{const d=document.documentElement.classList.toggle("dark");$("theme").textContent=d?"Light mode":"Dark mode";});
bind("connect","connection-status",async()=>{token=$("token").value.trim();$("token").value="";try{await jsonApi("/api/v1/modules");status("connection-status","Connected to local API.");await refresh();}catch(e){status("connection-status",e.message);}});
$("module").addEventListener("change",()=>{$("artifact").value="";});
$("sample").addEventListener("click",()=>{$("artifact").value=pretty(examples[$("module").value]);status("analysis-status","Example loaded; review before analyzing.");});
$("artifact-file").addEventListener("change",async()=>{try{const f=$("artifact-file").files[0];if(!f)return;if(f.size>350000)throw Error("File is too large.");const m=$("module").value;if(f.name.endsWith(".gz")&&m==="sitemap"){const bytes=new Uint8Array(await f.arrayBuffer());$("artifact").value=pretty({gzip_base64:btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(""))});}else{const text=await f.text();if(["robots","sitemap","openapi","dom","soap","sse"].includes(m)){ $("artifact").value=pretty({document:text}); }else if(m==="urls"&&!f.name.endsWith(".json")){$("artifact").value=pretty({urls:text.split(/\r?\n/).filter(Boolean)});}else $("artifact").value=pretty(JSON.parse(text));}status("analysis-status","Local artifact loaded.");}catch(e){status("analysis-status",e.message);}});
bind("analyze","analysis-status",async()=>{if(!$("authorized").checked)throw Error("Confirm permission.");const data=JSON.parse($("artifact").value);const body={schema_version:1,module:$("module").value,authorized:true,data:minimize($("module").value,data)};if($("project").value)body.project_id=$("project").value;lastResult=null;$("result").textContent="";$("download-result").disabled=true;status("analysis-status","Analyzing artifact…");const response=await jsonApi("/api/v1/analyze",{method:"POST",body:JSON.stringify(body)});lastResult=response.analysis;$("result").textContent=pretty(lastResult);$("download-result").disabled=false;status("analysis-status",response.project?"Minimized result saved to project.":"Analysis complete; no project storage.");if(response.project)await refresh();});
$("download-result").addEventListener("click",()=>{if(lastResult)saveBlob(new Blob([pretty(lastResult)],{type:"application/json"}),"seclens-analysis.json");});
bind("jwt-inspect","jwt-status",async()=>{const r=inspectJwt($("jwt-token").value);$("jwt-result").textContent=pretty({header:r.header,payload:r.payload,claimChecks:r.claimChecks});status("jwt-status","Decoded locally; signature not verified.");});
bind("jwt-verify","jwt-status",async()=>{const r=await verifyJwt($("jwt-token").value,$("alg").value,$("jwt-key").value);$("jwt-result").textContent=pretty(r);status("jwt-status",r.valid?"Signature valid for supplied key.":"Signature did not verify.");});
$("jwt-clear").addEventListener("click",()=>{for(const id of ["jwt-token","jwt-key"])$(id).value="";$("jwt-result").textContent="";status("jwt-status","Cleared local inputs.");});
bind("refresh","project-status",async()=>{await refresh();status("project-status","Projects refreshed.");});
bind("create-project","project-status",async()=>{if(!$("project-authorized").checked)throw Error("Confirm permission.");const x=await jsonApi("/api/v1/projects",{method:"POST",body:JSON.stringify({name:$("name").value.trim(),scope:$("scope").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),authorized:true})});await refresh();$("report-project").value=x.project.id;$("project").value=x.project.id;status("project-status","Encrypted project created.");});
async function report(module){const id=projectId(),format=$("format").value;status("project-status","Generating report…");const r=await api("/api/v1/projects/"+id+"/report?"+new URLSearchParams({format,module}));saveBlob(await r.blob(),"seclens-report."+format);status("project-status","Report download ready.");}
bind("full-report","project-status",()=>report("all"));
bind("module-report","project-status",()=>report($("report-module").value));
bind("preview","project-status",async()=>{const p=await jsonApi("/api/v1/projects/"+projectId());$("project-preview").textContent=pretty(p.project);status("project-status","Minimized project preview.");});
bind("backup","project-status",async()=>{const b=await jsonApi("/api/v1/projects/"+projectId()+"/backup");saveBlob(new Blob([pretty(b)],{type:"application/json"}),"seclens-encrypted-backup.json");status("project-status","Encrypted backup download ready.");});
bind("restore","project-status",async()=>{if(!$("project-authorized").checked)throw Error("Confirm permission to restore.");const f=$("backup-file").files[0];if(!f||f.size>524288)throw Error("Select a backup within 512 KiB.");const b=JSON.parse(await f.text());const x=await jsonApi("/api/v1/projects/restore",{method:"POST",body:JSON.stringify({backup:b.backup,authorized:true})});await refresh();$("report-project").value=x.project.id;status("project-status","Backup restored to a new encrypted project.");});
$("artifact").value=pretty(examples.headers);

bind("compare-project","project-status",async()=>{const id=projectId();const before=Number($("compare-before").value),after=Number($("compare-after").value);if(!Number.isInteger(before)||!Number.isInteger(after)||before<0||after<0)throw Error("Enter valid snapshot indexes.");const r=await jsonApi("/api/v1/projects/"+id+"/compare",{method:"POST",body:JSON.stringify({before,after})});$("project-preview").textContent=pretty(r.comparison);status("project-status","Compared supplied snapshots.");});
bind("utility-run","utility-status",async()=>{const value=$("utility-input").value;if(value.length>262144)throw Error("Input too large.");const op=$("utility-operation").value;let out;if(op==="sha256")out=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))),x=>x.toString(16).padStart(2,"0")).join("");else if(op==="json-format")out=pretty(JSON.parse(value));else if(op==="base64-encode")out=btoa(Array.from(new TextEncoder().encode(value),x=>String.fromCharCode(x)).join(""));else if(op==="base64-decode")out=new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(value),x=>x.charCodeAt(0)));else throw Error("Unsupported operation.");$("utility-result").textContent=out;status("utility-status","Processed locally.");});
