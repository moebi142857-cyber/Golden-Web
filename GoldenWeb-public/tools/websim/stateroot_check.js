// 1:1 port of State::root / proveAccount / verifyStateProof (meshledger.h v59) — design validation.
//   · during 5,000 random commands, incremental root == fully recomputed root at every block
//   · account and absence proofs verified, tampering refused
//   node tools/websim/stateroot_check.js
"use strict";
const crypto = require("crypto");
const sha = s => crypto.createHash("sha256").update(s, "utf8").digest("hex");
function dump(v){
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(Math.trunc(v));
  if (typeof v === "string") return '"' + v.replace(/\\/g,"\\\\").replace(/"/g,'\\"').replace(/\n/g,"\\n") + '"';
  if (Array.isArray(v)) return "[" + v.map(dump).join(",") + "]";
  const ks = Object.keys(v).sort();
  return "{" + ks.map(k => '"' + k + '":' + dump(v[k])).join(",") + "}";
}
const hex64 = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const bucketOf = k => parseInt(sha(k).slice(0,2),16);
const leafHash = (k,v) => sha("GWL|"+k+"|"+dump(v));
const bucketHash = m => sha("GWB|"+Object.keys(m).sort().map(k=>k+":"+m[k]+";").join(""));
const rootOf = bh => sha("GWR2|"+bh.join(""));
const has = (o,k) => Object.prototype.hasOwnProperty.call(o,k);

function newState(){ return { bal:{}, keys:{}, nonces:{}, members:{}, last_active:{}, hub_id:"hub", hub_key:"k".repeat(64), refs:{},
  params:{fee_bps:150,min_fee:1,trade_burn_bps:100,evict_after:20,hub_probe_every:10}, height:0, last_hash:"0".repeat(64),
  last_proposer:"", gold_minted:0, gold_burned:0, _c:{built:false,leaves:null,bh:null,dirty:new Set()} }; }
// v60: copying State clears the root cache (RootCache's copy constructor) — the copy rebuilds it when needed
function copyState(s){ const c=JSON.parse(JSON.stringify({...s,_c:undefined})); c._c={built:false,leaves:null,bh:null,dirty:new Set()}; return c; }
const fresh = copyState;                                                                   // fromJson

function leafValue(s,k){
  if(k.startsWith("a:")){ const a=k.slice(2); const j={}; let any=false;
    if(has(s.bal,a)){ any=true; j.bal={...s.bal[a]}; }
    if(has(s.keys,a)){ any=true; j.key=s.keys[a]; }
    if(has(s.nonces,a)){ any=true; j.nonce=s.nonces[a]; }
    return any?j:null; }
  if(k.startsWith("r:")) return has(s.refs,k.slice(2)) ? true : null;
  if(k==="members") return {members:s.members,last_active:s.last_active,banned:[...(s.banned||[])].sort()};
  if(k==="g") return {hub_id:s.hub_id,hub_key:s.hub_key,params:s.params,height:s.height,last_hash:s.last_hash,
    last_proposer:s.last_proposer,gold_minted:s.gold_minted,gold_burned:s.gold_burned};
  return null;
}
const touch=(s,k)=>{ if(s._c.built) s._c.dirty.add(k); };
function root(s){
  const c=s._c;
  if(!c.built){
    c.leaves=Array.from({length:256},()=>({})); c.bh=new Array(256);
    const ks=new Set(["members","g"]);
    for(const a of Object.keys(s.bal)) ks.add("a:"+a);
    for(const a of Object.keys(s.keys)) ks.add("a:"+a);
    for(const a of Object.keys(s.nonces)) ks.add("a:"+a);
    for(const r of Object.keys(s.refs)) ks.add("r:"+r);
    for(const k of ks){ const v=leafValue(s,k); if(v!==null) c.leaves[bucketOf(k)][k]=leafHash(k,v); }
    for(let i=0;i<256;i++) c.bh[i]=bucketHash(c.leaves[i]);
    c.built=true; c.dirty.clear(); return rootOf(c.bh);
  }
  c.dirty.add("members"); c.dirty.add("g");
  const changed=new Set();
  for(const k of c.dirty){ const b=bucketOf(k), v=leafValue(s,k);
    if(v===null) delete c.leaves[b][k]; else c.leaves[b][k]=leafHash(k,v); changed.add(b); }
  c.dirty.clear();
  for(const b of changed) c.bh[b]=bucketHash(c.leaves[b]);
  return rootOf(c.bh);
}
function prove(s,acct){
  const r=root(s);
  const leafJ=k=>{ const b=bucketOf(k); return {key:k,value:leafValue(s,k),bucket:b,entries:{...s._c.leaves[b]}}; };
  return JSON.parse(JSON.stringify({account:acct,height:s.height,root:r,acct:leafJ("a:"+acct),members:leafJ("members"),buckets:[...s._c.bh]}));
}
function verifyLeaf(leaf,bh){
  const k=leaf.key; if(!k || !("value" in leaf) || typeof leaf.entries!=="object") return "BAD_LEAF";
  if(leaf.bucket!==bucketOf(k)) return "WRONG_BUCKET";
  for(const [kk,h] of Object.entries(leaf.entries)) if(bucketOf(kk)!==leaf.bucket || !hex64(h)) return "BAD_ENTRY";
  const e=leaf.entries[k];
  if(leaf.value===null){ if(e!==undefined) return "ABSENCE_CONTRADICTED"; }
  else if(e===undefined || e!==leafHash(k,leaf.value)) return "LEAF_MISMATCH";
  if(bucketHash(leaf.entries)!==bh[leaf.bucket]) return "BUCKET_MISMATCH";
  return "";
}
function verifyProof(p){
  if(!p || !Array.isArray(p.buckets) || p.buckets.length!==256 || !p.acct || !p.members) return "BAD_PROOF";
  if(!p.buckets.every(hex64)) return "BAD_PROOF";
  if(p.acct.key!=="a:"+p.account) return "WRONG_ACCOUNT";
  if(p.members.key!=="members") return "BAD_PROOF";
  const w=verifyLeaf(p.acct,p.buckets)||verifyLeaf(p.members,p.buckets); if(w) return w;
  if(rootOf(p.buckets)!==p.root) return "ROOT_MISMATCH";
  return "";
}

// ── state changes + marking from meshledger.h apply() (signatures and checks omitted — only tracks the root) ──
function addBal(s,a,asset,d){ if(!has(s.bal,a)) s.bal[a]={}; s.bal[a][asset]=(s.bal[a][asset]||0)+d; }
function applyCmd(s,c,at){
  const b=c.body;
  if(c.type==="transfer"||c.type==="hub_transfer"){ const fee=Math.max(1,Math.floor(b.amount*s.params.fee_bps/10000));
    if((s.bal[b.from]?.USD||0)<b.amount+fee) return false;
    if(c.type==="hub_transfer" && has(s.refs,b.ref)) return false;
    addBal(s,b.from,"USD",-(b.amount+fee)); addBal(s,b.to,"USD",b.amount); addBal(s,"@fee_revenue","USD",fee);
    if(c.type==="transfer") s.nonces[b.from]=(s.nonces[b.from]||0)+1; else s.refs[b.ref]=1; }
  else if(c.type==="deposit"){ if(has(s.refs,b.ref)) return false; addBal(s,b.account,"USD",b.amount); addBal(s,"@bank","USD",-b.amount); s.refs[b.ref]=1; }
  else if(c.type==="withdraw"){ if(has(s.refs,b.ref)||(s.bal[b.account]?.USD||0)<b.amount) return false; addBal(s,b.account,"USD",-b.amount); addBal(s,"@bank","USD",b.amount); s.refs[b.ref]=1; }
  else if(c.type==="mint_gold"){ if(has(s.refs,b.ref)) return false; const bn=Math.floor(b.amount*s.params.trade_burn_bps/10000);
    addBal(s,b.account,"GOLD",b.amount-bn); addBal(s,"@gold_burned","GOLD",bn); addBal(s,"@gold_issuance","GOLD",-b.amount);
    s.gold_minted+=b.amount; s.gold_burned+=bn; s.refs[b.ref]=1; }
  else if(c.type==="burn_gold"){ if((s.bal[b.account]?.GOLD||0)<b.amount) return false; addBal(s,b.account,"GOLD",-b.amount); addBal(s,"@gold_burned","GOLD",b.amount); s.gold_burned+=b.amount; s.nonces[b.account]=(s.nonces[b.account]||0)+1; }
  else if(c.type==="register_key"){ s.keys[b.account]=b.pubkey; if(!has(s.bal,b.account)) s.bal[b.account]={}; }
  else if(c.type==="add_members"){ for(const [id,pk] of Object.entries(b.members)){ s.members[id]=pk; s.last_active[id]=at; } }
  else if(c.type==="evict_member"){ if(Object.keys(s.members).length<=1) return false; delete s.members[b.id]; delete s.last_active[b.id]; }
  else if(c.type==="set_params"){ s.params.fee_bps=b.fee_bps; }
  // touches — same rule as meshledger.h
  if("from" in b) touch(s,"a:"+b.from); if("to" in b) touch(s,"a:"+b.to);
  if("account" in b) touch(s,"a:"+b.account); if("ref" in b) touch(s,"r:"+b.ref);
  for(const a of ["@fee_revenue","@bank","@gold_issuance","@gold_burned"]) touch(s,"a:"+a);
  return true;
}

let PASS=0, FAIL=0;
const CHECK=(c,m)=>{ if(c){PASS++; console.log("  ✓ "+m);} else {FAIL++; console.log("  ✗ FAIL "+m);} };

let seed=7; const R=()=>{ seed=(seed*1103515245+12345)&0x7fffffff; return seed/0x7fffffff; };
const users=Array.from({length:60},(_,i)=>"u"+i);
let s=newState(); s.members={hub:"a".repeat(64),e1:"b".repeat(64)}; s.bal.u0={USD:1000000}; s.bal["@bank"]={USD:-1000000};
let mismatches=0, blocks=0, refN=0; const snapshots=[];
for(let h=1; h<=500; h++){
  root(s);                                  // app_hash at proposal time
  const scratch=copyState(s);               // tryPropose's scratch copy — must not touch the original's cache
  for(let i=0;i<10;i++) applyCmd(scratch,{type:"deposit",body:{account:"zz",amount:1,ref:"S"+h+"-"+i}},h);
  if(root(copyState(s))!==root(s)) mismatches++;
  // commit: activity record → commands → height (Node::commit order)
  s.last_active.e1=h-1;
  for(let i=0;i<10;i++){
    const r=R(), a=users[(R()*60)|0], b2=users[(R()*60)|0];
    let c;
    if(r<0.35) c={type:"transfer",body:{from:a,to:b2===a?"u0":b2,amount:1+((R()*500)|0),nonce:0}};
    else if(r<0.5) c={type:"deposit",body:{account:a,amount:1+((R()*10000)|0),ref:"D"+(refN++)}};
    else if(r<0.58) c={type:"withdraw",body:{account:a,amount:1+((R()*100)|0),ref:"W"+(refN++)}};
    else if(r<0.66) c={type:"mint_gold",body:{account:a,amount:1000+((R()*10000)|0),ref:"M"+(refN++)}};
    else if(r<0.72) c={type:"burn_gold",body:{account:a,amount:1+((R()*50)|0),nonce:0}};
    else if(r<0.8) c={type:"register_key",body:{account:"new"+h+"_"+i,pubkey:"c".repeat(64)}};
    else if(r<0.85) c={type:"hub_transfer",body:{from:a,to:b2===a?"u1":b2,amount:1+((R()*50)|0),ref:(R()<0.3?"D0":"H"+(refN++))}};
    else if(r<0.9) c={type:"add_members",body:{members:{["m"+h]:"d".repeat(64)}}};
    else if(r<0.95) { const ms=Object.keys(s.members).filter(x=>x!=="hub"); if(ms.length) c={type:"evict_member",body:{id:ms[(R()*ms.length)|0]}}; }
    else c={type:"set_params",body:{fee_bps:100+((R()*100)|0)}};
    if(c) applyCmd(s,c,h);
  }
  s.height=h; s.last_hash=sha("blk"+h); s.last_proposer=h%3?"hub":"e1";
  if(h%7===0) s=copyState(s);               // the cache must still be right after copying state (stateCopy)
  if(h%50===0) s=fresh(s);                  // restart (fromJson) — from scratch
  if(root(s)!==root(fresh(s))) mismatches++;
  blocks++;
  if(h%100===0) snapshots.push(copyState(s));
}
console.log("\n── State root (incremental) ──");
CHECK(mismatches===0, "blocks "+blocks+", commands "+blocks*10+" — incremental root == full recomputation (mismatches "+mismatches+")");

console.log("\n── Light proofs ──");
const acct=users.find(u=>s.bal[u]&&s.bal[u].GOLD>0)||"u0";
const p=prove(s,acct), pn=prove(s,"nobody");
CHECK(verifyProof(p)==="" && p.acct.value.bal.GOLD===s.bal[acct].GOLD, acct+" proof verified (GOLD "+s.bal[acct].GOLD+")");
CHECK(verifyProof(pn)==="" && pn.acct.value===null, "absence proof for a missing account verified");
const f1=JSON.parse(JSON.stringify(p)); f1.acct.value.bal.GOLD+=1000000;
const f2=JSON.parse(JSON.stringify(p)); f2.account="u1";
const f3=JSON.parse(JSON.stringify(pn)); { const other=prove(s,acct); f3.acct.entries=other.acct.entries; f3.acct.key="a:"+acct; f3.account=acct; f3.acct.value=null; }
const f4=JSON.parse(JSON.stringify(p)); f4.members.value.members.evil="e".repeat(64);
const f5=JSON.parse(JSON.stringify(p)); f5.buckets[3]=sha("x");
const w=[verifyProof(f1),verifyProof(f2),verifyProof(f3),verifyProof(f4),verifyProof(f5)];
CHECK(w.every(x=>x!==""), "5 kinds of tampering rejected ("+w.join(", ")+")");
const old=snapshots[0]; const po=prove(old,acct);
CHECK(verifyProof(po)==="" && po.root!==p.root, "a proof from a past height matches only that height's root (different root)");
const size=JSON.stringify(p).length;
CHECK(size<40000, "proof size "+size+" bytes (independent of account count: 256 bucket hashes + one bucket)");

console.log("\nPASS "+PASS+"  FAIL "+FAIL);
process.exit(FAIL?1:0);
