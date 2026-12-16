import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
import {createHash,generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import worker from './dist/server/index.js';
const sqlite=new DatabaseSync(':memory:');
const DB={prepare(sql){return {run:async()=>({meta:{changes:Number(sqlite.prepare(sql).run().changes)}}),bind(...a){const st=sqlite.prepare(sql);return {all:async()=>({results:st.all(...a)}),first:async()=>st.get(...a)??null,run:async()=>({meta:{changes:Number(st.run(...a).changes)}})}}}},async batch(stmts){return Promise.all(stmts.map(s=>s.run()))}};
const origin='https://aleph-passkey-portfolio.awareostrich65.chatgpt.site';
const b=b=>Buffer.from(b).toString('base64url'), hash=b=>createHash('sha256').update(b).digest();
const sessionA={},sessionB={}; const rows=[];
async function req(jar,path,body,expected=200){
 const response=await worker.fetch(new Request(origin+'/api/'+path,{method:body===undefined?'GET':'POST',headers:{origin,'content-type':'application/json',cookie:Object.entries(jar).map(([k,v])=>k+'='+v).join('; ')},body:body===undefined?undefined:JSON.stringify(body)}),{DB});
 const data=await response.json();const c=response.headers.get('set-cookie');if(c){const [k,v]=c.split(';')[0].split('=');jar[k]=v}
 if(response.status!==expected)throw new Error(path+' expected '+expected+', got '+response.status+' '+JSON.stringify(data));
 const proof={path,status:response.status,response:response.status===200?'OK':data.error};
 if(data.options)proof.challenge=data.options.challenge;
 if(path==='keys')proof.keys=data.keys.map(k=>({name:k.name,public_key:k.public_key,created:k.created}));
 if(path==='private')proof.count=data.items?.length??0;
 rows.push(proof);return data;
}
const rpHash=hash(new URL(origin).hostname);function key(){
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});let jwk=publicKey.export({format:'jwk'});
 const cose=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
 return {privateKey,cose,id:randomBytes(32),counter:0};
}
function client(type,challenge){return Buffer.from(JSON.stringify({type,challenge,origin,crossOrigin:false}))}
function create(k,options){
 const cd=client('webauthn.create',options.challenge);
 const len=Buffer.alloc(2);len.writeUInt16BE(k.id.length);
 const auth=Buffer.concat([rpHash,Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),len,k.id,k.cose]);
 const att=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',auth]]));
 return {id:b(k.id),rawId:b(k.id),type:'public-key',response:{clientDataJSON:b(cd),attestationObject:b(att),transports:['internal']},clientExtensionResults:{}};
}
function get(k,options,wrong=false){
 const cd=client('webauthn.get',options.challenge),count=Buffer.alloc(4);count.writeUInt32BE(++k.counter);
 const auth=Buffer.concat([rpHash,Buffer.from([0x05]),count]);let signature=sign('sha256',Buffer.concat([auth,hash(cd)]),k.privateKey);if(wrong)signature[signature.length-1]^=1;
 return {id:b(k.id),rawId:b(k.id),type:'public-key',response:{clientDataJSON:b(cd),authenticatorData:b(auth),signature:b(signature)},clientExtensionResults:{}};
}
async function register(j,alias,name,k){const opt=await req(j,'register/options',{alias,name});const credential=create(k,opt.options);await req(j,'register/verify',{flow:opt.flow,credential});rows.push({registrationBodyFields:Object.keys(credential),responseFields:Object.keys(credential.response),authenticator:'software P-256 WebAuthn test authenticator; no private key transmitted'});}
async function login(j,alias,k,expected=200,wrong=false){const opt=await req(j,'login/options',{alias});const payload={flow:opt.flow,credential:get(k,opt.options,wrong)};await req(j,'login/verify',payload,expected);return payload;}
await req({},'private',undefined,401);
let a=key(),a2=key(),bb=key();
await register(sessionA,'sample-a','A primary',a);
await register(sessionA,'sample-a','A backup',a2);
await req(sessionA,'keys');const A=await req(sessionA,'me');await req(sessionA,'private');
await register(sessionB,'sample-b','B only',bb);const B=await req(sessionB,'me');await req(sessionB,'private');
await req(sessionA,'private?owner='+B.id,undefined,403);
await req(sessionB,'private?owner='+A.id,undefined,403);
await req(sessionA,'private');await req(sessionB,'private');
await req(sessionA,'key/delete',{id:b(bb.id)},403);
await req(sessionA,'key/delete',{id:b(a.id)});
await req(sessionA,'keys');
const old={...sessionA};await req(sessionA,'logout',{});await req(old,'private',undefined,401);
await login(sessionA,'sample-a',a,403);
await login(sessionA,'sample-a',a2,401,true);
const p=await login(sessionA,'sample-a',a2);await req(sessionA,'private');await req(sessionA,'login/verify',p,400);
await req(sessionA,'key/delete',{id:b(a2.id)},403);
console.log(JSON.stringify(rows,null,2));


