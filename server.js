require('dotenv').config();
const express=require('express'),crypto=require('crypto'),DB=require('better-sqlite3'),path=require('path');
const app=express(),db=new DB(process.env.DB_FILE||'raddli.sqlite');
db.pragma('journal_mode=WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS stores(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,store_id TEXT UNIQUE,email TEXT UNIQUE,password_hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT,expires_at TEXT);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT,store_id TEXT,keyword TEXT,reply TEXT,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS subscriptions(id INTEGER PRIMARY KEY AUTOINCREMENT,store_id TEXT,plan TEXT,status TEXT DEFAULT 'pending',started_at TEXT,expires_at TEXT);
`);
app.use(express.json({limit:'1mb',verify:(req,res,buf)=>{req.rawBody=Buffer.from(buf)}}));app.use(express.static(path.join(__dirname,'public')));
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const passHash=p=>{const salt=crypto.randomBytes(16).toString('hex');return salt+':'+crypto.scryptSync(p,salt,64).toString('hex')};
const passOK=(p,v)=>{try{const [s,h]=v.split(':');return crypto.timingSafeEqual(crypto.scryptSync(p,s,64),Buffer.from(h,'hex'))}catch{return false}};
function auth(q,r,n){const t=(q.get('authorization')||'').replace(/^Bearer\s+/i,'');const u=db.prepare('SELECT u.*,s.name store_name FROM sessions x JOIN users u ON u.id=x.user_id JOIN stores s ON s.id=u.store_id WHERE x.token_hash=? AND x.expires_at>?').get(hash(t),new Date().toISOString());if(!u)return r.status(401).json({error:'يرجى تسجيل الدخول'});q.user=u;n()}
function sub(id){return db.prepare('SELECT * FROM subscriptions WHERE store_id=? ORDER BY id DESC LIMIT 1').get(id)||{status:'pending'}}
function paid(q,r,n){const s=sub(q.user.store_id);if(s.status!=='active'||!s.expires_at||Date.parse(s.expires_at)<=Date.now())return r.status(402).json({error:'الاشتراك غير فعال حالياً'});n()}
function admin(q,r,n){const a=q.get('x-admin-key')||'',b=process.env.ADMIN_KEY||'';if(!b||hash(a)!==hash(b))return r.status(403).json({error:'صلاحية المدير مطلوبة'});n()}
function issue(u,r){const token=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(token),u.id,new Date(Date.now()+30*864e5).toISOString());r.json({token})}
app.get('/api/health',(_q,r)=>r.json({ok:true,service:'RADDLI AI',version:'0.4.0'}));
app.post('/api/register',(q,r)=>{const email=String(q.body.email||'').trim().toLowerCase(),name=String(q.body.storeName||'').trim(),p=String(q.body.password||'');if(!/^\S+@\S+\.\S+$/.test(email)||p.length<10||!name)return r.status(400).json({error:'أدخل اسم المتجر وبريداً صحيحاً وكلمة مرور من 10 محارف على الأقل'});try{const sid=crypto.randomUUID(),uid=crypto.randomUUID();db.prepare('INSERT INTO stores(id,name) VALUES(?,?)').run(sid,name);db.prepare('INSERT INTO users VALUES(?,?,?,?)').run(uid,sid,email,passHash(p));issue({id:uid},r)}catch{return r.status(409).json({error:'البريد مسجل مسبقاً'})}});
app.post('/api/login',(q,r)=>{const u=db.prepare('SELECT * FROM users WHERE email=?').get(String(q.body.email||'').trim().toLowerCase());if(!u||!passOK(String(q.body.password||''),u.password_hash))return r.status(401).json({error:'بيانات الدخول غير صحيحة'});issue(u,r)});
app.get('/api/me',auth,(q,r)=>r.json({email:q.user.email,store:{id:q.user.store_id,name:q.user.store_name},subscription:sub(q.user.store_id)}));
app.get('/api/rules',auth,paid,(q,r)=>r.json(db.prepare('SELECT * FROM rules WHERE store_id=? ORDER BY id DESC').all(q.user.store_id)));
app.post('/api/rules',auth,paid,(q,r)=>{const k=String(q.body.keyword||'').trim(),v=String(q.body.reply||'').trim();if(!k||!v)return r.status(400).json({error:'الكلمة والرد مطلوبان'});const x=db.prepare('INSERT INTO rules(store_id,keyword,reply) VALUES(?,?,?)').run(q.user.store_id,k,v);r.json({id:x.lastInsertRowid,keyword:k,reply:v})});
app.post('/api/demo-reply',auth,paid,(q,r)=>{const m=String(q.body.message||'').toLocaleLowerCase('ar');const a=db.prepare('SELECT keyword,reply FROM rules WHERE store_id=? AND active=1').all(q.user.store_id).find(x=>m.includes(x.keyword.toLocaleLowerCase('ar')));r.json({reply:a?.reply||'أهلاً بك 👋 وصلت رسالتك، وسيقوم فريق المتجر بالرد عليك قريباً.'})});
app.get('/admin/api/customers',admin,(_q,r)=>r.json(db.prepare('SELECT u.email,s.id store_id,s.name store_name,(SELECT status FROM subscriptions z WHERE z.store_id=s.id ORDER BY id DESC LIMIT 1) status,(SELECT expires_at FROM subscriptions z WHERE z.store_id=s.id ORDER BY id DESC LIMIT 1) expires_at FROM users u JOIN stores s ON s.id=u.store_id ORDER BY s.created_at DESC').all()));
app.post('/admin/api/subscription/:id',admin,(q,r)=>{const d=Number(q.body.days);if(!Number.isInteger(d)||d<1||d>3650)return r.status(400).json({error:'المدة من يوم إلى 3650'});if(!db.prepare('SELECT 1 FROM stores WHERE id=?').get(q.params.id))return r.status(404).json({error:'المتجر غير موجود'});const a=new Date(),b=new Date(Date.now()+d*864e5);db.prepare("INSERT INTO subscriptions(store_id,plan,status,started_at,expires_at) VALUES(?,'basic','active',?,?)").run(q.params.id,a.toISOString(),b.toISOString());r.json({ok:true,expires_at:b.toISOString()})});
app.post('/admin/api/suspend/:id',admin,(q,r)=>{const x=db.prepare('SELECT id FROM subscriptions WHERE store_id=? ORDER BY id DESC LIMIT 1').get(q.params.id);if(!x)return r.status(404).json({error:'لا يوجد اشتراك'});db.prepare("UPDATE subscriptions SET status='suspended' WHERE id=?").run(x.id);r.json({ok:true})});

/* Meta webhook integration. Safe by default: receiving events is enabled,
   outbound replies require META_AUTO_REPLY_ENABLED=true and valid credentials. */
db.exec(`
CREATE TABLE IF NOT EXISTS meta_events(event_id TEXT PRIMARY KEY,event_type TEXT,received_at TEXT DEFAULT CURRENT_TIMESTAMP,processed INTEGER DEFAULT 0);
`);
const claimMetaEvent=id=>db.prepare('UPDATE meta_events SET processed=2 WHERE event_id=? AND processed=0').run(id).changes===1;\nconst finishMetaEvent=id=>db.prepare('UPDATE meta_events SET processed=1 WHERE event_id=?').run(id);\nconst META_GRAPH_VERSION=process.env.META_GRAPH_VERSION||'v23.0';
const metaReady=()=>Boolean(process.env.META_PAGE_ACCESS_TOKEN&&process.env.META_APP_SECRET&&process.env.META_STORE_ID);
app.get('/webhooks/meta',(q,r)=>{
  const mode=q.query['hub.mode'],token=q.query['hub.verify_token'],challenge=q.query['hub.challenge'];
  if(mode==='subscribe'&&process.env.META_VERIFY_TOKEN&&token===process.env.META_VERIFY_TOKEN)return r.status(200).send(String(challenge||''));
  return r.sendStatus(403);
});
async function metaPost(pathname,payload){
  const url='https://graph.facebook.com/'+META_GRAPH_VERSION+'/'+pathname;
  const response=await fetch(url,{method:'POST',headers:{'content-type':'application/json','authorization':'Bearer '+process.env.META_PAGE_ACCESS_TOKEN},body:JSON.stringify(payload)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok)throw new Error('Meta API '+response.status+': '+JSON.stringify(data).slice(0,500));
  return data;
}
async function handleMetaMessage(m){
  if(!m||m.is_echo||!m.text||!m.sender?.id||!metaReady()||process.env.META_AUTO_REPLY_ENABLED!=='true')return;
  const storeId=process.env.META_STORE_ID;
  const textIn=String(m.text).toLocaleLowerCase('ar');
  const rule=db.prepare('SELECT reply FROM rules WHERE store_id=? AND active=1 ORDER BY id DESC').all(storeId).find(x=>textIn.includes(String(x.keyword).toLocaleLowerCase('ar')));
  if(!rule)return; // Never invent prices, availability, or product facts.
  await metaPost('me/messages',{recipient:{id:m.sender.id},messaging_type:'RESPONSE',message:{text:rule.reply}});
}
async function handleMetaComment(c){
  if(!c||!c.id||!c.message||!metaReady()||process.env.META_AUTO_REPLY_ENABLED!=='true')return;
  const storeId=process.env.META_STORE_ID,textIn=String(c.message).toLocaleLowerCase('ar');
  const rule=db.prepare('SELECT reply FROM rules WHERE store_id=? AND active=1 ORDER BY id DESC').all(storeId).find(x=>textIn.includes(String(x.keyword).toLocaleLowerCase('ar')));
  if(!rule)return;
  await metaPost(c.id+'/comments',{message:rule.reply});
}
app.post('/webhooks/meta',async(q,r)=>{
  const sig=String(q.get('x-hub-signature-256')||''),secret=process.env.META_APP_SECRET;
  if(!secret||!q.rawBody||!sig.startsWith('sha256='))return r.sendStatus(401);
  const expected='sha256='+crypto.createHmac('sha256',secret).update(q.rawBody).digest('hex');
  const a=Buffer.from(sig),b=Buffer.from(expected);
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return r.sendStatus(401);
  // Acknowledge quickly; process asynchronously after durable deduplication.
  const body=q.body||{};
  for(const entry of body.entry||[]){
    for(const m of entry.messaging||[]){
      const id=m.message?.mid||m.postback?.mid||crypto.createHash('sha256').update(JSON.stringify(m)).digest('hex');
      try{db.prepare('INSERT OR IGNORE INTO meta_events(event_id,event_type) VALUES(?,?)').run(id,'message');}catch{}
      if(db.prepare('SELECT processed FROM meta_events WHERE event_id=?').get(id)?.processed===0){
        handleMetaMessage(m.message).then(()=>db.prepare('UPDATE meta_events SET processed=1 WHERE event_id=?').run(id)).catch(e=>console.error('Meta message handling failed:',e.message));
      }
    }
    for(const change of entry.changes||[]){
      const v=change.value||{},id=v.comment_id||v.id;
      if(change.field!=='feed'||!id)continue;
      const eventId='comment:'+id;
      try{db.prepare('INSERT OR IGNORE INTO meta_events(event_id,event_type) VALUES(?,?)').run(eventId,'comment');}catch{}
      if(db.prepare('SELECT processed FROM meta_events WHERE event_id=?').get(eventId)?.processed===0){
        handleMetaComment({id,message:v.message}).then(()=>db.prepare('UPDATE meta_events SET processed=1 WHERE event_id=?').run(eventId)).catch(e=>console.error('Meta comment handling failed:',e.message));
      }
    }
  }
  r.sendStatus(200);
});
app.get('/api/meta/status',(_q,r)=>r.json({webhook:'available',credentials_configured:metaReady(),auto_reply_enabled:process.env.META_AUTO_REPLY_ENABLED==='true',note:'Automatic replies remain off until explicitly enabled in hosting environment.'}));

app.listen(process.env.PORT||3000,()=>console.log('RADDLI AI 0.4.0 started'));
