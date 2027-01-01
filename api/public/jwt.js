const profiles = Object.freeze({
  HS256:{kind:"HMAC",hash:"SHA-256",min:32},HS384:{kind:"HMAC",hash:"SHA-384",min:48},HS512:{kind:"HMAC",hash:"SHA-512",min:64},
  RS256:{kind:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},RS384:{kind:"RSASSA-PKCS1-v1_5",hash:"SHA-384"},RS512:{kind:"RSASSA-PKCS1-v1_5",hash:"SHA-512"},
  PS256:{kind:"RSA-PSS",hash:"SHA-256",saltLength:32},PS384:{kind:"RSA-PSS",hash:"SHA-384",saltLength:48},PS512:{kind:"RSA-PSS",hash:"SHA-512",saltLength:64},
  ES256:{kind:"ECDSA",hash:"SHA-256",curve:"P-256",sig:64},ES384:{kind:"ECDSA",hash:"SHA-384",curve:"P-384",sig:96},ES512:{kind:"ECDSA",hash:"SHA-512",curve:"P-521",sig:132}
});
function need(b,m){if(!b)throw Error(m);}
export function decodeB64url(s){
  need(typeof s==="string"&&s.length>0&&/^[A-Za-z0-9_-]+$/.test(s)&&s.length%4!==1,"Invalid base64url segment.");
  const raw=atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"="));
  const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));
  const canonical=btoa(raw).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
  need(canonical===s,"Noncanonical base64url.");
  return bytes;
}
export function inspectJwt(token){
  need(typeof token==="string"&&token.length<=32768,"Invalid or oversized JWT.");
  const parts=token.trim().split(".");
  need(parts.length===3,"Expected a three-part signed JWT.");
  const parse=s=>{const v=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(decodeB64url(s)));need(v&&typeof v==="object"&&!Array.isArray(v),"JWT JSON object required.");return v;};
  const header=parse(parts[0]),payload=parse(parts[1]);
  const signature=decodeB64url(parts[2]);
  need(Object.hasOwn(profiles,header.alg),"Unsupported signature algorithm.");
  need(!Object.hasOwn(header,"crit")&&!Object.hasOwn(header,"b64"),"Unsupported critical or detached-payload header.");
  const now=Math.floor(Date.now()/1000);
  return {header,payload,claimChecks:{expiry:typeof payload.exp==="number"&&Number.isFinite(payload.exp)?(payload.exp>now?"not expired":"expired"):"missing or invalid",notBefore:typeof payload.nbf==="number"&&Number.isFinite(payload.nbf)?(payload.nbf<=now?"active":"not yet active"):"missing or invalid"},signature,input:parts[0]+"."+parts[1]};
}
export async function verifyJwt(token,expected,keyText){
  const decoded=inspectJwt(token);
  need(Object.hasOwn(profiles,expected)&&decoded.header.alg===expected,"Expected algorithm does not match header.");
  need(typeof keyText==="string"&&keyText.length<=32768,"Invalid key.");
  const p=profiles[expected];let key,algorithm;
  if(p.kind==="HMAC"){
    const bytes=new TextEncoder().encode(keyText);need(bytes.length>=p.min,"Use a sufficiently long original HMAC verification secret.");
    need(!keyText.includes("-----BEGIN"),"A PEM key is not an HMAC secret.");
    key=await crypto.subtle.importKey("raw",bytes,{name:p.kind,hash:p.hash},false,["verify"]);algorithm={name:p.kind};
  }else{
    need(/^-----BEGIN PUBLIC KEY-----[\s\S]+-----END PUBLIC KEY-----\s*$/.test(keyText.trim()),"Only a public SPKI PEM key is accepted.");
    const body=keyText.replace("-----BEGIN PUBLIC KEY-----","").replace("-----END PUBLIC KEY-----","").replace(/\s/g,"");
    const bytes=Uint8Array.from(atob(body),c=>c.charCodeAt(0));
    const imp=p.curve?{name:p.kind,namedCurve:p.curve}:{name:p.kind,hash:p.hash};
    key=await crypto.subtle.importKey("spki",bytes,imp,false,["verify"]);
    if(p.curve){need(decoded.signature.length===p.sig,"Invalid ECDSA signature length.");algorithm={name:p.kind,hash:p.hash};}
    else{need(key.algorithm.modulusLength>=2048,"RSA key below 2048 bits.");algorithm=p.saltLength?{name:p.kind,saltLength:p.saltLength}:{name:p.kind};}
  }
  const valid=await crypto.subtle.verify(algorithm,key,decoded.signature,new TextEncoder().encode(decoded.input));
  return {valid,algorithm:expected,claimChecks:decoded.claimChecks,caution:"Signature verification only. Issuer, audience, authorization, and revocation require application-specific checks."};
}
