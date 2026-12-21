'use strict';
let token=null, me=null, device=null;
const $=id=>document.getElementById(id);
const api=async(path,opts={})=>{const r=await fetch(path,{...opts,headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{}),...(opts.headers||{})}});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d};
const say=(id,msg)=>$(id).textContent=msg;
const formData=f=>Object.fromEntries(new FormData(f).entries());
const b64=b=>{let s='';new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const canonical=o=>JSON.stringify(o,Object.keys(o).sort());
const stable=o=>{if(Array.isArray(o))return o.map(stable);if(o&&typeof o==='object')return Object.fromEntries(Object.keys(o).sort().map(k=>[k,stable(o[k])]));return o};
const canon=o=>JSON.stringify(stable(o));
const randomId=()=>crypto.randomUUID();
let deviceKeys=null;
function keyDb(){return new Promise((resolve,reject)=>{const req=indexedDB.open('secureshield-device-keys',1);req.onupgradeneeded=()=>req.result.createObjectStore('keys');req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error);});}
async function keyGet(id){const db=await keyDb();return new Promise((resolve,reject)=>{const r=db.transaction('keys').objectStore('keys').get(id);r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});}
async function keyPut(id,value){const db=await keyDb();return new Promise((resolve,reject)=>{const tx=db.transaction('keys','readwrite');tx.objectStore('keys').put(value,id);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error);});}
async function keyDelete(id){const db=await keyDb();return new Promise((resolve,reject)=>{const tx=db.transaction('keys','readwrite');tx.objectStore('keys').delete(id);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error);});}
async function getDevice(){
 if(!crypto.subtle)throw Error('WebCrypto is unavailable. Use localhost or HTTPS in a supported browser.');
 let saved=localStorage.getItem('ss_e2ee_device_v1');
 if(saved){device=JSON.parse(saved);deviceKeys=await keyGet(device.id);if(deviceKeys?.signPriv&&deviceKeys?.dhPriv)return device;localStorage.removeItem('ss_e2ee_device_v1');device=null;}
 const sign=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
 const dh=await crypto.subtle.generateKey({name:'X25519'},false,['deriveBits']);
 device={id:randomId(),name:(navigator.userAgentData?.platform||navigator.platform||'This device').slice(0,70),signPub:b64(await crypto.subtle.exportKey('raw',sign.publicKey)),dhPub:b64(await crypto.subtle.exportKey('raw',dh.publicKey))};
 deviceKeys={signPriv:sign.privateKey,dhPriv:dh.privateKey};
 await keyPut(device.id,deviceKeys);localStorage.setItem('ss_e2ee_device_v1',JSON.stringify(device));return device;
}
async function registerDevice(){
 await getDevice();
 try{const bundle={deviceId:device.id,signingPublicKey:device.signPub,dhPublicKey:device.dhPub};const sig=await crypto.subtle.sign({name:'Ed25519'},deviceKeys.signPriv,new TextEncoder().encode(canon(bundle)));await api('/api/e2ee/devices/register',{method:'POST',body:JSON.stringify({device_id:device.id,name:device.name,signing_public_key:device.signPub,dh_public_key:device.dhPub,bundle_signature:b64(sig)})});}
 catch(e){if(/Revoked device/.test(e.message)){await keyDelete(device.id);localStorage.removeItem('ss_e2ee_device_v1');device=null;deviceKeys=null;await getDevice();return registerDevice();}throw e;}
 $('deviceInfo').textContent=`This device: ${device.name} · fingerprint ${await fingerprint(device.signPub)}`;
}
async function fingerprint(pub){const h=await crypto.subtle.digest('SHA-256',unb64(pub));return [...new Uint8Array(h)].slice(0,16).map(x=>x.toString(16).padStart(2,'0')).join('').match(/.{4}/g).join(' ')}
async function encryptEnvelope(plain,recipient,id,type){
 const eph=await crypto.subtle.generateKey({name:'X25519'},true,['deriveBits']);
 const remote=await crypto.subtle.importKey('raw',unb64(recipient.dh_public_key),{name:'X25519'},false,[]);
 const shared=await crypto.subtle.deriveBits({name:'X25519',public:remote},eph.privateKey,256);
 const salt=crypto.getRandomValues(new Uint8Array(16)),nonce=crypto.getRandomValues(new Uint8Array(12));
 const info=new TextEncoder().encode(`SecureShield-E2EE-v1:${id}:${recipient.id}:${type}`);
 const material=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
 const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info},material,{name:'AES-GCM',length:256},false,['encrypt']);
 const meta={version:1,type,messageId:id,senderDeviceId:device.id,recipientDeviceId:recipient.id,ephemeralPublicKey:b64(await crypto.subtle.exportKey('raw',eph.publicKey)),salt:b64(salt),nonce:b64(nonce)};
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:new TextEncoder().encode(canon(meta)),tagLength:128},key,plain);
 const core={...meta,ciphertext:b64(cipher)};
 const signature=await crypto.subtle.sign({name:'Ed25519'},deviceKeys.signPriv,new TextEncoder().encode(canon(core)));
 return {...core,signature:b64(signature)};
}
async function decryptEnvelope(env,senderPub){
 const core={...env};delete core.signature;
 const pub=await crypto.subtle.importKey('raw',unb64(senderPub),{name:'Ed25519'},false,['verify']);
 if(!await crypto.subtle.verify({name:'Ed25519'},pub,unb64(env.signature),new TextEncoder().encode(canon(core))))throw Error('Sender signature verification failed. Do not trust this content.');
 const meta={version:env.version,type:env.type,messageId:env.messageId,senderDeviceId:env.senderDeviceId,recipientDeviceId:env.recipientDeviceId,ephemeralPublicKey:env.ephemeralPublicKey,salt:env.salt,nonce:env.nonce};
 const eph=await crypto.subtle.importKey('raw',unb64(env.ephemeralPublicKey),{name:'X25519'},false,[]);
 const shared=await crypto.subtle.deriveBits({name:'X25519',public:eph},deviceKeys.dhPriv,256);
 const material=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
 const info=new TextEncoder().encode(`SecureShield-E2EE-v1:${env.messageId}:${env.recipientDeviceId}:${env.type}`);
 const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:unb64(env.salt),info},material,{name:'AES-GCM',length:256},false,['decrypt']);
 return await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(env.nonce),additionalData:new TextEncoder().encode(canon(meta)),tagLength:128},key,unb64(env.ciphertext));
}
$('register').onsubmit=async e=>{e.preventDefault();const pw=e.target.elements.password.value;if(pw.length<12||pw.length>256||!/[A-Z]/.test(pw)||!/[a-z]/.test(pw)||!/[0-9]/.test(pw)||!/[\\!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]/.test(pw)||/\s/.test(pw)){say('authStatus','Password needs 12+ characters, uppercase, lowercase, a number and a special character; spaces are not allowed.');return;}try{await api('/api/register',{method:'POST',body:JSON.stringify(formData(e.target))});say('authStatus','Account created. Sign in now.')}catch(x){say('authStatus',x.message)}};
$('login').onsubmit=async e=>{e.preventDefault();try{const d=await api('/api/login',{method:'POST',body:JSON.stringify(formData(e.target))});token=d.token;me=d;$('auth').hidden=true;$('dashboard').hidden=false;$('who').textContent='Signed in as '+d.username;await registerDevice();await loadUsers();await refresh();await loadDevices();}catch(x){say('authStatus',x.message)}};
async function loadUsers(){const users=await api('/api/users');for(const id of ['recipient','fileRecipient'])$(id).innerHTML='<option value="">Choose recipient</option>'+users.map(u=>`<option value="${u.id}">${escapeHtml(u.username)}</option>`).join('')}
async function recipientDevices(uid){return api('/api/e2ee/devices?user_id='+encodeURIComponent(uid));}
async function verifyDeviceBundle(d){const bundle={deviceId:d.id,signingPublicKey:d.signing_public_key,dhPublicKey:d.dh_public_key};const pub=await crypto.subtle.importKey('raw',unb64(d.signing_public_key),{name:'Ed25519'},false,['verify']);return crypto.subtle.verify({name:'Ed25519'},pub,unb64(d.bundle_signature),new TextEncoder().encode(canon(bundle)));}
async function verifyRecipientFingerprints(uid,devices){const users=await api('/api/users');const who=users.find(x=>x.id===uid)?.username||'recipient';const lines=[];for(const d of devices){if(!await verifyDeviceBundle(d))throw Error('Recipient device key bundle signature is invalid.');lines.push(`${d.name} (${d.id})\nSigning-key fingerprint: ${await fingerprint(d.signing_public_key)}`);}return confirm(`Verify ${who}'s device fingerprints with them through a separate trusted channel before sending.\n\n${lines.join('\n\n')}\n\nHave you independently compared these fingerprints?`);}
$('sendMessage').onclick=async()=>{try{const recipientId=Number($('recipient').value),text=$('message').value;if(!recipientId||!text.trim())throw Error('Choose a recipient and enter a message.');const devices=await recipientDevices(recipientId);if(!devices.length)throw Error('Recipient must sign in and register a device first.');if(!await verifyRecipientFingerprints(recipientId,devices))throw Error('Send cancelled: verify recipient device fingerprints first.');const id=randomId(),plain=new TextEncoder().encode(text),envelopes=[];for(const r of devices)envelopes.push(await encryptEnvelope(plain,r,id,'message'));await api('/api/e2ee/messages',{method:'POST',body:JSON.stringify({id,recipient_id:recipientId,sender_device_id:device.id,envelopes})});$('message').value='';say('status','E2EE message sent. Server received ciphertext only.');}catch(e){say('status',e.message)}};
$('sendFile').onclick=async()=>{try{const f=$('file').files[0],recipientId=Number($('fileRecipient').value);if(!f||!recipientId)throw Error('Choose a file and recipient.');if(f.size>10*1024*1024)throw Error('Maximum file size is 10 MB.');const devices=await recipientDevices(recipientId);if(!devices.length)throw Error('Recipient must register a device first.');if(!await verifyRecipientFingerprints(recipientId,devices))throw Error('Send cancelled: verify recipient device fingerprints first.');const id=randomId(),plain=await f.arrayBuffer(),envelopes=[];for(const r of devices)envelopes.push(await encryptEnvelope(plain,r,id,'file'));await api('/api/e2ee/files',{method:'POST',body:JSON.stringify({id,recipient_id:recipientId,sender_device_id:device.id,filename:f.name,envelopes})});$('file').value='';say('status','File encrypted on this device and ciphertext uploaded.');}catch(e){say('status',e.message)}};
async function trustSender(deviceId,username,pub){const store=JSON.parse(localStorage.getItem('ss_trusted_sender_keys_v1')||'{}');if(store[deviceId]){if(store[deviceId]!==pub)throw Error('Sender device signing key changed. Stop and verify identity out of band.');return;}const fp=await fingerprint(pub);if(!confirm(`New sender device key for ${username}. Compare this fingerprint with the sender through a separate trusted channel before accepting:\n\n${fp}\n\nHave you verified it?`))throw Error('Sender identity not verified.');store[deviceId]=pub;localStorage.setItem('ss_trusted_sender_keys_v1',JSON.stringify(store));}
async function refresh(){const [ms,fs]=await Promise.all([api('/api/e2ee/messages'),api('/api/e2ee/files')]);$('messages').replaceChildren();for(const m of ms){const el=document.createElement('div');el.className='item';const title=document.createElement('b');title.textContent=m.sender+' · encrypted message · signing fingerprint '+await fingerprint(m.sender_signing_public_key);const body=document.createElement('div');try{await trustSender(m.sender_device_id,m.sender,m.sender_signing_public_key);body.textContent=new TextDecoder().decode(await decryptEnvelope(m.envelope,m.sender_signing_public_key));}catch(e){body.textContent='[Could not decrypt or verify: '+e.message+']';}el.append(title,body);$('messages').append(el);}if(!ms.length)$('messages').textContent='No E2EE messages for this device yet.';$('files').replaceChildren();for(const f of fs){const el=document.createElement('div');el.className='item';const title=document.createElement('b');title.textContent=f.filename+' · from '+f.sender+' · signing fingerprint '+await fingerprint(f.sender_signing_public_key);const btn=document.createElement('button');btn.textContent='Decrypt & download';btn.onclick=async()=>{try{await trustSender(f.sender_device_id,f.sender,f.sender_signing_public_key);const raw=await decryptEnvelope(f.envelope,f.sender_signing_public_key),blob=new Blob([raw]),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=f.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(e){say('status','File decrypt/verification failed: '+e.message)}};el.append(title,document.createElement('br'),btn);$('files').append(el);}if(!fs.length)$('files').textContent='No E2EE files for this device yet.';}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function loadDevices(){const rows=await api('/api/e2ee/devices');$('deviceList').replaceChildren();for(const r of rows){const el=document.createElement('div');el.className='item';el.textContent=r.name+' · '+r.id+(r.id===device.id?' (this device)':'');if(r.id!==device.id){const b=document.createElement('button');b.textContent='Revoke';b.className='secondary';b.onclick=async()=>{if(confirm('Revoke this device? It will no longer receive new messages.')){await api('/api/e2ee/devices/'+r.id+'/revoke',{method:'POST',body:'{}'});await loadDevices();say('status','Device revoked.');}};el.append(' ',b);} $('deviceList').append(el);}}
$('mfaSetup').onclick=async()=>{try{const d=await api('/api/mfa/setup',{method:'POST',body:'{}'});$('mfaQr').src=d.qr_data_url;$('mfaQrWrap').hidden=false;say('mfaInstructions',`Scan the QR code with an authenticator app supporting a ${d.period_seconds}-second TOTP period. Then enter the current 6-digit code below.`)}catch(e){say('mfaInstructions',e.message)}};
$('mfaEnable').onsubmit=async e=>{e.preventDefault();try{await api('/api/mfa/enable',{method:'POST',body:JSON.stringify(formData(e.target))});say('mfaInstructions','MFA enabled. Future logins require an authenticator code.')}catch(x){say('mfaInstructions',x.message)}};
$('sessions').onclick=async()=>{try{const rows=await api('/api/sessions');$('sessionList').textContent=rows.map(x=>`${x.device_name} · ${x.current?'CURRENT':'OTHER'} · expires ${x.expires_at}`).join('\n')||'No sessions'}catch(e){say('status',e.message)}};
$('revokeOthers').onclick=async()=>{try{await api('/api/sessions/revoke-others',{method:'POST',body:'{}'});say('status','Other sessions revoked.');$('sessions').click()}catch(e){say('status',e.message)}};
$('refresh').onclick=()=>refresh().catch(e=>say('status',e.message));$('deviceRefresh').onclick=()=>loadDevices().catch(e=>say('status',e.message));
$('logout').onclick=async()=>{try{await api('/api/logout',{method:'POST',body:'{}'})}finally{token=null;$('dashboard').hidden=true;$('auth').hidden=false}};
