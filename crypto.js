// ROM Status Verschlüsselung: ECDH P-256 + AES-GCM, privater Schlüssel per PBKDF2 (Passwort) geschützt
const RC=(()=>{
const S=globalThis.crypto.subtle;
const b64=u=>{u=new Uint8Array(u);let s="";for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)};
const ub=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const te=new TextEncoder(),td=new TextDecoder();
const ITER=600000;
async function pwKey(pw,salt,iter){const base=await S.importKey("raw",te.encode(pw),"PBKDF2",false,["deriveKey"]);
  return S.deriveKey({name:"PBKDF2",salt,iterations:iter,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"])}
async function makeKeys(pw){
  const kp=await S.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
  const pub=await S.exportKey("jwk",kp.publicKey);const pk8=await S.exportKey("pkcs8",kp.privateKey);
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
  const k=await pwKey(pw,salt,ITER);const ct=await S.encrypt({name:"AES-GCM",iv},k,pk8);
  return {v:1,pub:{kty:pub.kty,crv:pub.crv,x:pub.x,y:pub.y},kdf:{salt:b64(salt),iter:ITER},wrapped:{iv:b64(iv),ct:b64(ct)}}}
async function unlock(keys,pw){
  const k=await pwKey(pw,ub(keys.kdf.salt),keys.kdf.iter);
  const pk8=await S.decrypt({name:"AES-GCM",iv:ub(keys.wrapped.iv)},k,ub(keys.wrapped.ct));
  return S.importKey("pkcs8",pk8,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"])}
async function encrypt(keys,obj){
  const pub=await S.importKey("jwk",{...keys.pub,ext:true},{name:"ECDH",namedCurve:"P-256"},false,[]);
  const eph=await S.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
  const aes=await S.deriveKey({name:"ECDH",public:pub},eph.privateKey,{name:"AES-GCM",length:256},false,["encrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));const ct=await S.encrypt({name:"AES-GCM",iv},aes,te.encode(JSON.stringify(obj)));
  const e=await S.exportKey("jwk",eph.publicKey);
  return {v:1,epk:{kty:e.kty,crv:e.crv,x:e.x,y:e.y},iv:b64(iv),ct:b64(ct)}}
async function decrypt(priv,box){
  const epk=await S.importKey("jwk",{...box.epk,ext:true},{name:"ECDH",namedCurve:"P-256"},false,[]);
  const aes=await S.deriveKey({name:"ECDH",public:epk},priv,{name:"AES-GCM",length:256},false,["decrypt"]);
  return JSON.parse(td.decode(await S.decrypt({name:"AES-GCM",iv:ub(box.iv)},aes,ub(box.ct))))}
return {makeKeys,unlock,encrypt,decrypt};
})();
if(typeof module!=="undefined")module.exports=RC;
