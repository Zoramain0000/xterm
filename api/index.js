import { sql } from "@vercel/postgres";
import crypto from "node:crypto";

const COOKIE="ztzd_session";
const SESSION_MS=1000*60*60*24*14;
const json=(res,status,data)=>res.status(status).setHeader("Content-Type","application/json").json(data);
const parseCookies=(s="")=>Object.fromEntries(s.split(";").map(x=>x.trim().split(/=(.*)/s).slice(0,2)).filter(x=>x.length===2));
const hash=(s,salt)=>crypto.scryptSync(s,salt,64).toString("hex");
const safeUser=u=>({id:u.id,username:u.username,email:u.email,created_at:u.created_at});
async function init(){
 await sql`CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,username TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,salt TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())`;
 await sql`CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,expires_at TIMESTAMPTZ NOT NULL)`;
 await sql`CREATE TABLE IF NOT EXISTS posts(id BIGSERIAL PRIMARY KEY,user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,body TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())`;
 await sql`CREATE TABLE IF NOT EXISTS tasks(id BIGSERIAL PRIMARY KEY,user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,title TEXT NOT NULL,done BOOLEAN DEFAULT FALSE,created_at TIMESTAMPTZ DEFAULT NOW())`;
 await sql`CREATE TABLE IF NOT EXISTS messages(id BIGSERIAL PRIMARY KEY,sender_id BIGINT REFERENCES users(id) ON DELETE CASCADE,recipient_id BIGINT REFERENCES users(id) ON DELETE CASCADE,body TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())`;
 await sql`CREATE TABLE IF NOT EXISTS business_records(id BIGSERIAL PRIMARY KEY,user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,kind TEXT NOT NULL,name TEXT NOT NULL,details TEXT DEFAULT '',amount NUMERIC(12,2) DEFAULT 0,created_at TIMESTAMPTZ DEFAULT NOW())`;
}
async function auth(req,res){
 const raw=parseCookies(req.headers.cookie)[COOKIE]; if(!raw)return null;
 const tokenHash=crypto.createHash("sha256").update(raw).digest("hex");
 const q=await sql`SELECT u.id,u.username,u.email,u.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=${tokenHash} AND s.expires_at>NOW()`;
 return q.rows[0]||null;
}
export default async function handler(req,res){
 res.setHeader("Access-Control-Allow-Credentials","true");
 res.setHeader("X-Content-Type-Options","nosniff");
 res.setHeader("Cache-Control","no-store");
 if(req.method==="OPTIONS")return res.status(204).setHeader("Access-Control-Allow-Methods","GET,POST,PATCH,DELETE,OPTIONS").end();
 try{
  await init();
  const path="/"+String(req.query?.path||"").replace(/^\/|\/$/g,"");
  const body=req.body||{};
  if(path==="/health"&&req.method==="GET")return json(res,200,{ok:true,service:"ZTZD API",database:"connected"});
  if(path==="/auth/register"&&req.method==="POST"){
   const username=String(body.username||"").trim().toLowerCase(),email=String(body.email||"").trim().toLowerCase(),password=String(body.password||"");
   if(!/^[a-z0-9_]{3,24}$/.test(username))return json(res,400,{error:"Username must be 3–24 letters, numbers or underscores."});
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json(res,400,{error:"Enter a valid email address."});
   if(password.length<12)return json(res,400,{error:"Use a password with at least 12 characters."});
   const salt=crypto.randomBytes(16).toString("hex"),pw=hash(password,salt);
   const u=await sql`INSERT INTO users(username,email,password_hash,salt) VALUES(${username},${email},${pw},${salt}) RETURNING id,username,email,created_at`;
   const token=crypto.randomBytes(32).toString("base64url"),th=crypto.createHash("sha256").update(token).digest("hex");
   await sql`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(${th},${u.rows[0].id},NOW()+INTERVAL '14 days')`;
   res.setHeader("Set-Cookie",`${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MS/1000}`);
   return json(res,201,{user:safeUser(u.rows[0])});
  }
  if(path==="/auth/login"&&req.method==="POST"){
   const identity=String(body.identity||"").trim().toLowerCase(),password=String(body.password||"");
   const q=await sql`SELECT * FROM users WHERE username=${identity} OR email=${identity} LIMIT 1`;
   const u=q.rows[0]; if(!u||hash(password,u.salt)!==u.password_hash)return json(res,401,{error:"Invalid login credentials."});
   const token=crypto.randomBytes(32).toString("base64url"),th=crypto.createHash("sha256").update(token).digest("hex");
   await sql`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(${th},${u.id},NOW()+INTERVAL '14 days')`;
   res.setHeader("Set-Cookie",`${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MS/1000}`);
   return json(res,200,{user:safeUser(u)});
  }
  if(path==="/auth/logout"&&req.method==="POST"){
   const raw=parseCookies(req.headers.cookie)[COOKIE]; if(raw){const th=crypto.createHash("sha256").update(raw).digest("hex");await sql`DELETE FROM sessions WHERE token_hash=${th}`;}
   res.setHeader("Set-Cookie",`${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);return json(res,200,{ok:true});
  }
  const user=await auth(req,res);
  if(path==="/auth/me"&&req.method==="GET")return json(res,200,{user:user?safeUser(user):null});
  if(!user)return json(res,401,{error:"Sign in required."});
  if(path==="/posts"&&req.method==="GET"){const q=await sql`SELECT p.id,p.body,p.created_at,u.username FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 100`;return json(res,200,{items:q.rows});}
  if(path==="/posts"&&req.method==="POST"){const text=String(body.body||"").trim();if(!text||text.length>5000)return json(res,400,{error:"Post must contain 1–5000 characters."});const q=await sql`INSERT INTO posts(user_id,body) VALUES(${user.id},${text}) RETURNING id,body,created_at`;return json(res,201,{item:{...q.rows[0],username:user.username}});}
  if(path==="/tasks"&&req.method==="GET"){const q=await sql`SELECT id,title,done,created_at FROM tasks WHERE user_id=${user.id} ORDER BY created_at DESC`;return json(res,200,{items:q.rows});}
  if(path==="/tasks"&&req.method==="POST"){const title=String(body.title||"").trim();if(!title||title.length>240)return json(res,400,{error:"Task title must contain 1–240 characters."});const q=await sql`INSERT INTO tasks(user_id,title) VALUES(${user.id},${title}) RETURNING *`;return json(res,201,{item:q.rows[0]});}
  const taskMatch=path.match(/^tasks\/(\d+)$/);
  if(taskMatch&&req.method==="PATCH"){const done=Boolean(body.done);const q=await sql`UPDATE tasks SET done=${done} WHERE id=${Number(taskMatch[1])} AND user_id=${user.id} RETURNING *`;return q.rowCount?json(res,200,{item:q.rows[0]}):json(res,404,{error:"Task not found."});}
  if(taskMatch&&req.method==="DELETE"){const q=await sql`DELETE FROM tasks WHERE id=${Number(taskMatch[1])} AND user_id=${user.id}`;return json(res,200,{ok:q.rowCount>0});}
  if(path==="/messages"&&req.method==="GET"){const q=await sql`SELECT m.id,m.body,m.created_at,s.username AS sender,r.username AS recipient FROM messages m JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.recipient_id WHERE m.sender_id=${user.id} OR m.recipient_id=${user.id} ORDER BY m.created_at DESC LIMIT 100`;return json(res,200,{items:q.rows});}
  if(path==="/messages"&&req.method==="POST"){const recipient=String(body.recipient||"").trim().toLowerCase(),text=String(body.body||"").trim();if(!recipient||!text||text.length>4000)return json(res,400,{error:"Recipient and message (up to 4000 characters) are required."});const r=await sql`SELECT id FROM users WHERE username=${recipient}`;if(!r.rowCount)return json(res,404,{error:"Recipient account not found."});const q=await sql`INSERT INTO messages(sender_id,recipient_id,body) VALUES(${user.id},${r.rows[0].id},${text}) RETURNING id,body,created_at`;return json(res,201,{item:q.rows[0]});}
  if(path==="/business"&&req.method==="GET"){const q=await sql`SELECT id,kind,name,details,amount,created_at FROM business_records WHERE user_id=${user.id} ORDER BY created_at DESC`;return json(res,200,{items:q.rows});}
  if(path==="/business"&&req.method==="POST"){const kind=String(body.kind||"customer"),name=String(body.name||"").trim(),details=String(body.details||"").trim(),amount=Number(body.amount||0);if(!name||name.length>180||!["customer","product","order","invoice"].includes(kind)||!Number.isFinite(amount))return json(res,400,{error:"Provide a valid record type, name and amount."});const q=await sql`INSERT INTO business_records(user_id,kind,name,details,amount) VALUES(${user.id},${kind},${name},${details},${amount}) RETURNING *`;return json(res,201,{item:q.rows[0]});}
  return json(res,404,{error:"Endpoint not found."});
 }catch(e){
  if(e.code==="23505")return json(res,409,{error:"That username or email is already registered."});
  console.error("ZTZD API error",e);return json(res,500,{error:"Server error. Check database connection and deployment logs."});
 }
}