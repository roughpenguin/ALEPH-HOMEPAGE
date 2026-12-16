import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import html from './index.html';
import browser from './dist/browser.txt';
const origin='https://aleph-passkey-portfolio.awareostrich65.chatgpt.site', rpID=new URL(origin).hostname;
const enc=new TextEncoder(), dec=new TextDecoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const un64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));
const random=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
const sha=async s=>b64(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const now=()=>Date.now();
const json=(body,status=200,headers={})=>Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff',...headers}});
const fail=(msg,status=400)=>json({error:msg},status);
const cookie=(name,val,age)=>`${name}=${val}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
const schema=[
'CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, alias TEXT UNIQUE NOT NULL)',
'CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, owner TEXT NOT NULL, public_key TEXT NOT NULL, counter INTEGER NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL)',
'CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, mode TEXT NOT NULL, owner TEXT NOT NULL, alias TEXT NOT NULL, name TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL, binding TEXT NOT NULL)',
'CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL)',
'CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)'];
const all=async(db,q,...a)=>(await db.prepare(q).bind(...a).all()).results;
const one=(db,q,...a)=>db.prepare(q).bind(...a).first();
const run=(db,q,...a)=>db.prepare(q).bind(...a).run();
const htmlResponse=()=>new Response(html,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer','permissions-policy':'publickey-credentials-create=(self), publickey-credentials-get=(self)'}});
export default {async fetch(req,env){
 try{
 const url=new URL(req.url), path=url.pathname;
 if(path==='/')return htmlResponse();
 if(path==='/passkey.js')return new Response(browser,{headers:{'content-type':'text/javascript; charset=utf-8','x-content-type-options':'nosniff'}});
 if(!path.startsWith('/api/'))return fail('Not found',404);
 if(req.method!=='GET' && (req.method!=='POST'||req.headers.get('origin')!==origin))return fail('Origin 또는 method 거부',403);
 const db=env.DB; await db.batch(schema.map(q=>db.prepare(q)));
 const cookies=Object.fromEntries((req.headers.get('cookie')||'').split(';').map(x=>x.trim().split('=')));
 const digest=cookies.pk_session?await sha(cookies.pk_session):'';
 const session=digest?await one(db,'SELECT owner FROM sessions WHERE digest=? AND expires>?',digest,now()):null;
 const mine=session?.owner;
 if(path==='/api/me'&&req.method==='GET')return mine?json(await one(db,'SELECT id,alias FROM accounts WHERE id=?',mine)):fail('로그인 필요',401);
 if(path==='/api/private'&&req.method==='GET'){
 if(!mine)return fail('로그인 필요',401);
 if(url.searchParams.has('owner')&&url.searchParams.get('owner')!==mine)return fail('다른 계정 자료 접근 거부',403);
 return json({items:await all(db,'SELECT id,title,body FROM notes WHERE owner=? ORDER BY title',mine)});
 }
 if(path==='/api/keys'&&req.method==='GET')return mine?json({keys:await all(db,'SELECT id,name,created,public_key FROM credentials WHERE owner=? ORDER BY created',mine)}):fail('로그인 필요',401);
 if(req.method!=='POST')return fail('Not found',404);
 const size=Number(req.headers.get('content-length')||0);if(size>64000)return fail('요청이 너무 큽니다',413);
 const raw=await req.text();if(raw.length>64000)return fail('요청이 너무 큽니다',413);
 let data;try{data=JSON.parse(raw||'{}')}catch{return fail('JSON 오류')};
 if(!data||typeof data!=='object')return fail('JSON 오류');
 if(path==='/api/logout'){if(digest)await run(db,'DELETE FROM sessions WHERE digest=?',digest);return json({ok:true},200,{'set-cookie':cookie('pk_session','',0)});}
 if(path==='/api/key/delete'){
 if(!mine)return fail('로그인 필요',401);
 const result=await run(db,'DELETE FROM credentials WHERE id=? AND owner=? AND (SELECT COUNT(*) FROM credentials WHERE owner=?)>1',String(data.id||''),mine,mine);
 if(!result.meta.changes)return fail('다른 키이거나 마지막 키입니다. 마지막 키를 분실하면 복구할 수 없습니다.',403);
 await run(db,'DELETE FROM sessions WHERE owner=? AND digest<>?',mine,digest);
 return json({ok:true});
 }
 if(path==='/api/register/options'||path==='/api/login/options'){
 const registering=path.includes('register');
 const alias=String(data.alias||'').normalize('NFKC').trim().toLowerCase();
 if(!mine&&!/^[a-z0-9_-]{3,32}$/.test(alias))return fail('가상 별칭 3~32자 (영문, 숫자, _, -)');
 let owner, name=String(data.name||'').trim().slice(0,60), account;
 if(registering){
 if(!name)return fail('패스키 이름을 적으세요.');
 if(mine){account=await one(db,'SELECT * FROM accounts WHERE id=?',mine);owner=mine;}
 else {if(await one(db,'SELECT id FROM accounts WHERE alias=?',alias))return fail('이미 등록된 별칭입니다. 로그인하세요.',409);owner=random();}
 }else{account=await one(db,'SELECT * FROM accounts WHERE alias=?',alias);if(!account)return fail('등록 정보를 찾지 못했습니다.',404);owner=account.id;}
 const keys=await all(db,'SELECT id FROM credentials WHERE owner=?',owner);
 const options=registering?await generateRegistrationOptions({rpName:'작업 기록',rpID,userName:account?.alias||alias,userID:un64(owner),attestationType:'none',excludeCredentials:keys.map(k=>({id:k.id})),authenticatorSelection:{residentKey:'required',userVerification:'required'},supportedAlgorithmIDs:[-7,-257]}):await generateAuthenticationOptions({rpID,userVerification:'required',allowCredentials:keys.map(k=>({id:k.id}))});
 const flow=random(),binding=random();
 await run(db,'DELETE FROM attempts WHERE expires<?',now());
 await run(db,'INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)',flow,registering?'reg':'login',owner,account?.alias||alias,name,options.challenge,now()+120000,await sha(binding));
 return json({flow,options},200,{'set-cookie':cookie('pk_flow',binding,120)});
 }
 if(path==='/api/register/verify'||path==='/api/login/verify'){
 const registering=path.includes('register'),mode=registering?'reg':'login';
 if(!cookies.pk_flow)return fail('챌린지 없음 또는 만료',400);
 const attempt=await one(db,'DELETE FROM attempts WHERE id=? AND mode=? AND binding=? AND expires>? RETURNING *',String(data.flow||''),mode,await sha(cookies.pk_flow),now());
 if(!attempt)return fail('사용된 챌린지 또는 만료된 챌린지',400);
 const credential=data.credential;
 if(!credential)return fail('자격 증명 누락');
 if(registering){
 const existing=await one(db,'SELECT id FROM accounts WHERE id=?',attempt.owner);
 if(existing&&mine!==attempt.owner)return fail('다른 계정에 키 등록 불가',403);
 const v=await verifyRegistrationResponse({response:credential,expectedChallenge:attempt.challenge,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true});
 if(!v.verified)return fail('등록 검증 실패',401);
 const c=v.registrationInfo.credential;
 const statements=[];
 if(!existing){
 statements.push(db.prepare('INSERT INTO accounts VALUES (?,?)').bind(attempt.owner,attempt.alias));
 for(const [title,desc] of [['프로젝트 메모','가상의 레코드 선반 구성 구상'],['지원 목록','가상의 실습 팀 검토'],['개인 회고','가상의 테스트 계획과 개선점']])statements.push(db.prepare('INSERT INTO notes VALUES (?,?,?,?)').bind(random(),attempt.owner,title,desc+' · '+random().slice(0,8)));
 }
 statements.push(db.prepare('INSERT INTO credentials VALUES (?,?,?,?,?,?)').bind(c.id,attempt.owner,b64(c.publicKey),c.counter,attempt.name,now()));
 await db.batch(statements);
 }else{
 const c=await one(db,'SELECT * FROM credentials WHERE id=? AND owner=?',String(credential.id||''),attempt.owner);
 if(!c)return fail('등록되지 않았거나 삭제된 키',403);
 if(credential.response?.userHandle&&credential.response.userHandle!==attempt.owner)return fail('사용자 일치 실패',403);
 const v=await verifyAuthenticationResponse({response:credential,expectedChallenge:attempt.challenge,expectedOrigin:origin,expectedRPID:rpID,credential:{id:c.id,publicKey:un64(c.public_key),counter:c.counter},requireUserVerification:true});
 if(!v.verified)return fail('서명 검증 실패',401);
 await run(db,'UPDATE credentials SET counter=? WHERE id=? AND owner=?',v.authenticationInfo.newCounter,c.id,attempt.owner);
 }
 if(digest)await run(db,'DELETE FROM sessions WHERE digest=?',digest);
 const sid=random();await run(db,'INSERT INTO sessions VALUES (?,?,?)',await sha(sid),attempt.owner,now()+3600000);
 return json({ok:true},200,{'set-cookie':cookie('pk_session',sid,3600)});
 }
 return fail('Not found',404);
 }catch(e){return fail('검증 실패 또는 요청 처리 오류',400)}
}};

