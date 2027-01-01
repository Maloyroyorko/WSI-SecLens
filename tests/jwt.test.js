import test from "node:test";
import assert from "node:assert/strict";
import {inspectJwt,verifyJwt} from "../api/public/jwt.js";
const b64=x=>Buffer.from(x).toString("base64url"),enc=x=>new TextEncoder().encode(x);
const input=alg=>b64(JSON.stringify({alg,typ:"JWT"}))+"."+b64(JSON.stringify({iss:"synthetic-fixture",exp:4102444800}));
const secret="synthetic-local-key-material-0000000000000000000000000000000000000000000000000";
async function hmac(){
 const text=input("HS256");
 const key=await crypto.subtle.importKey("raw",enc(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return text+"."+b64(await crypto.subtle.sign("HMAC",key,enc(text)));
}
test("HS256 verification and independent algorithm enforcement",async()=>{
 const token=await hmac();assert.equal(inspectJwt(token).payload.iss,"synthetic-fixture");assert.equal((await verifyJwt(token,"HS256",secret)).valid,true);
 assert.equal((await verifyJwt(token,"HS256",secret+"X")).valid,false);
 await assert.rejects(verifyJwt(token,"HS384",secret));await assert.rejects(verifyJwt(token,"HS256","short"));
});
test("reject none, malformed token, and oversized input",()=>{
 assert.throws(()=>inspectJwt(input("none")+".AA"));assert.throws(()=>inspectJwt("x.y.z"));assert.throws(()=>inspectJwt("a".repeat(40000)));
});
for(const [alg,name,hash,extra] of [["RS256","RSASSA-PKCS1-v1_5","SHA-256",{}],["PS256","RSA-PSS","SHA-256",{saltLength:32}],["ES256","ECDSA","SHA-256",{hash:"SHA-256"}]]){
 test(alg+" supplied public key verification",async()=>{
 const params=name==="ECDSA"?{name,namedCurve:"P-256"}:{name,modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash};
 const key=await crypto.subtle.generateKey(params,true,["sign","verify"]);
 const text=input(alg),signature=await crypto.subtle.sign({name,...extra},key.privateKey,enc(text));
 const pem="-----BEGIN PUBLIC KEY-----\n"+Buffer.from(await crypto.subtle.exportKey("spki",key.publicKey)).toString("base64")+"\n-----END PUBLIC KEY-----";
 assert.equal((await verifyJwt(text+"."+b64(signature),alg,pem)).valid,true);
 });
}
