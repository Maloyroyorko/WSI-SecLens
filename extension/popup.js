import {inspectJwt} from "./jwt.js";
const $=x=>document.getElementById(x);
$("run").addEventListener("click",async()=>{
 try{
  const v=$("input").value;if(v.length>262144)throw Error("Input too large.");
  const op=$("operation").value;let out;
  if(op==="json")out=JSON.stringify(JSON.parse(v),null,2);
  else if(op==="hash")out=[...new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v)))].map(b=>b.toString(16).padStart(2,"0")).join("");
  else if(op==="base64")out=btoa(Array.from(new TextEncoder().encode(v),x=>String.fromCharCode(x)).join(""));
  else if(op==="jwt"){const x=inspectJwt(v);out=JSON.stringify({header:x.header,payload:x.payload,claimChecks:x.claimChecks,signature:"not verified"},null,2);}
  else throw Error("Unsupported operation");
  $("result").textContent=out;
 }catch(e){$("result").textContent="Unable to process input.";}
});
$("clear").addEventListener("click",()=>{$("input").value="";$("result").textContent="";});
