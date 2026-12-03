// 1:1 port of meshledger.h + meshbft.h (v65) — design validation. Shared by mesh_sim.js / mesh_fuzz*.js.
//   v59 app_hash (here the full state hash = same meaning as the root; the incremental Merkle is checked separately by stateroot_check.js)
//   v61 mempool limits, expiry, revive   v62 certificate scores, sync tokens, reconfiguration evidence   v63 evidence, banned, distant rounds
//   v64 no records when signing is refused    v65 safe start
"use strict";
const crypto = require("crypto");

// ── helpers mirroring C++ ──
const sha = s => crypto.createHash("sha256").update(s, "utf8").digest("hex");
const ZERO = "0".repeat(64);
const MAX_AMOUNT = 9007199254740991;      // 2^53−1 — meshledger.h MAX_AMOUNT
const hex64 = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
// Json::dump — sorted keys (std::map), ints
function dump(v){
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(Math.trunc(v));
  if (typeof v === "string") return '"' + v.replace(/\\/g,"\\\\").replace(/"/g,'\\"').replace(/\n/g,"\\n") + '"';
  if (Array.isArray(v)) return "[" + v.map(dump).join(",") + "]";
  const ks = Object.keys(v).sort();
  return "{" + ks.map(k => '"' + k + '":' + dump(v[k])).join(",") + "}";
}
function genKey(){
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).slice(-32).toString("hex");
  return { pub, priv: privateKey };
}
const pubObj = {};
function keyObj(pubhex){
  if (!pubObj[pubhex]) pubObj[pubhex] = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100","hex"), Buffer.from(pubhex,"hex")]), format:"der", type:"spki" });
  return pubObj[pubhex];
}
const signMsg = (msg, priv) => crypto.sign(null, Buffer.from(msg), priv).toString("hex");
// same as C++ verifyCached — remembers only true results
const okSigs = new Set();
function verifyMsg(msg, sig, pub){
  if (!hex64(pub) || typeof sig !== "string" || sig.length !== 128) return false;
  const k = pub+sig+msg;
  if (okSigs.has(k)) return true;
  let ok=false;
  try { ok = crypto.verify(null, Buffer.from(msg), keyObj(pub), Buffer.from(sig,"hex")); } catch(e){ ok=false; }
  if (ok){ if (okSigs.size>200000) okSigs.clear(); okSigs.add(k); }
  return ok;
}
const validId = s => typeof s==="string" && s.length>0 && s.length<=64 && s[0]!=="." && s[0]!=="@" && /^[A-Za-z0-9_.\-]+$/.test(s);
const clone = o => JSON.parse(JSON.stringify(o));

// ── Command ──
const cmdPayload = c => "GWC1|"+c.type+"|"+c.signer+"|"+dump(c.body);
const cmdId = c => sha(cmdPayload(c));
// size caps (meshledger.h MAX_CMD_BYTES / MAX_BLOCK_BYTES)
const MAX_CMD_BYTES = 8*1024, MAX_BLOCK_BYTES = 400*1024;
const cmdBytes = c => Buffer.byteLength(cmdPayload(c),"utf8") + (typeof c.sig==="string" ? c.sig.length : 0);
const withdrawAuthMsg = (account,amount,ref,chain) => (chain ? "GWWD2|"+chain+"|" : "GWWD1|")+account+"|"+amount+"|"+ref;
// chain identifier (chain) — everything signed carries "which ledger it belongs to". Empty means the old format (for tests).
const voteMsg = (v,chain) => chain ? "GWV2|"+chain+"|"+v.type+"|"+v.height+"|"+v.round+"|"+v.block+"|"+v.voter
                                   : "GWV1|"+v.type+"|"+v.height+"|"+v.round+"|"+v.block+"|"+v.voter;

// ── State ──
function newState(){ return { chain_id:"", bal:{}, keys:{}, nonces:{}, members:{}, last_active:{}, hub_id:"hub", hub_key:"", refs:{}, banned:{},
  work:{}, payout:{}, fee_accrued:0,
  params:{fee_bps:150,min_fee:1,trade_burn_bps:100,evict_after:20,hub_probe_every:10,gold_target:0,max_trade_burn_bps:2000,gold_transfer:0,operator_share_bps:5000}, height:0, last_hash:ZERO, last_proposer:"", gold_minted:0, gold_burned:0 }; }
// operator fee payout plan (meshledger.h payoutPlan) — fees accumulated since the last payout × operator share, split by work done (precommit signature count)
function payoutPlan(s){ const pool=Math.floor((s.fee_accrued||0)*(s.params.operator_share_bps||0)/10000), work=s.work||{}, po=s.payout||{};
  const ms=Object.keys(work).filter(m=>work[m]>0 && typeof po[m]==="string" && validId(po[m])).sort();
  const W=ms.reduce((a,m)=>a+work[m],0); const pay={}; let total=0;
  if(pool>0 && W>0 && balance(s,"@fee_revenue","USD")>=pool) for(const m of ms){ const x=Number(BigInt(pool)*BigInt(work[m])/BigInt(W)); if(x>0){ pay[m]=x; total+=x; } }
  return {pay,total,pool}; }
const balance = (s,a,asset) => (s.bal[a] && s.bal[a][asset]) || 0;
const isMember = (s,id) => Object.prototype.hasOwnProperty.call(s.members,id);
const isBanned = (s,id,pk) => !!(s.banned[pk] || s.banned["id:"+id]);
const quorum = s => { const n=Object.keys(s.members).length; return Math.floor(n*2/3)+1; };
const quorumOf = n => Math.floor(n*2/3)+1;
const fPlusOne = s => { const n=Object.keys(s.members).length; return n-quorum(s)+1; };
const feeOf = (s,a) => { const f=Math.floor(a*s.params.fee_bps/10000); return f<s.params.min_fee?s.params.min_fee:f; };
// target supply (same as meshledger.h effBurnBps / mintRoom)
const circulating = s => s.gold_minted-s.gold_burned;
function effBurnBps(s){ const base=s.params.trade_burn_bps; if(base<=0) return 0;
  let cap=s.params.max_trade_burn_bps>0?s.params.max_trade_burn_bps:10000; if(cap>10000) cap=10000;
  if(!(s.params.gold_target>0)) return Math.min(base,cap);
  const c=Math.max(0,circulating(s)); return Math.min(cap, Math.floor(base*c/s.params.gold_target)); }
const burnOf = (s,a) => Math.floor(a*effBurnBps(s)/10000);
function mintRoom(s){ if(!(s.params.gold_target>0)) return -1; const room=s.params.gold_target-circulating(s); if(room<=0) return 0;
  const bb=effBurnBps(s); let gross = bb<10000 ? Math.floor(room*10000/(10000-bb)) : room;
  while(gross>0 && gross-Math.floor(gross*bb/10000)>room) gross--; return gross; }
function stateHash(s){
  const j={chain_id:s.chain_id||"",bal:s.bal,keys:s.keys,nonces:s.nonces,members:s.members,last_active:s.last_active,refs:Object.keys(s.refs).sort(),banned:Object.keys(s.banned||{}).sort(),
    hub_id:s.hub_id,hub_key:s.hub_key,params:s.params,height:s.height,last_hash:s.last_hash,last_proposer:s.last_proposer,
    gold_minted:s.gold_minted,gold_burned:s.gold_burned};
  return sha("GWS1|"+dump(j));
}
const stateRoot = stateHash;     // C++: State::root() — same state ⇔ same value
function addBal(s,a,asset,d){ if(!s.bal[a]) s.bal[a]={}; s.bal[a][asset]=(s.bal[a][asset]||0)+d; }
function check(s,c,at){
  const F=e=>({ok:false,error:e}), OK={ok:true,error:""}; const b=c.body||{};
  const hubSigned=()=> c.signer===s.hub_id && hex64(s.hub_key) && verifyMsg(cmdPayload(c), c.sig, s.hub_key);
  const userSigned=a=> c.signer===a && s.keys[a] && verifyMsg(cmdPayload(c), c.sig, s.keys[a]);
  const nonceOk=a=> (b.nonce===undefined?-1:b.nonce)===(s.nonces[a]||0)+1;
  const freshRef=()=> typeof b.ref==="string" && b.ref.length>0 && b.ref.length<=128 && !s.refs[b.ref];
  // C++'s b.get_int("amount") — 0 if outside the integer range (±2^53) or not a number, fractions dropped
  const amount=(typeof b.amount==="number" && b.amount>=-MAX_AMOUNT-1 && b.amount<=MAX_AMOUNT+1) ? Math.trunc(b.amount) : 0;
  if(amount>MAX_AMOUNT) return F("BAD_AMOUNT");
  // the signed body's chain must be this ledger's — so commands signed on another ledger (test network, old genesis) can't be reused here
  if(s.chain_id && c.type!=="evict_member" && c.type!=="evidence" && b.chain!==s.chain_id) return F("BAD_CHAIN");
  if(c.type==="transfer"||c.type==="hub_transfer"){
    const from=b.from, to=b.to;
    if(!validId(from)||!validId(to)||from===to) return F("BAD_ACCOUNTS");
    if(amount<=0) return F("BAD_AMOUNT");
    // asset — USD if absent. Before, this field wasn't looked at: a transfer signed with {asset:"GOLD"} moved USD (NO_GOLD_TRANSFER=1 control)
    const asset = process.env.NO_GOLD_TRANSFER ? "USD" : (b.asset===undefined ? "USD" : b.asset);
    if(asset!=="USD" && asset!=="GOLD") return F("BAD_ASSET");
    if(asset==="GOLD" && s.params.gold_transfer!==1) return F("BAD_GOLD_TRANSFER_DISABLED");     // option A — no transfers by default
    if(c.type==="transfer"){ if(!userSigned(from)) return F("BAD_USER_SIGNATURE"); if(!nonceOk(from)) return F("BAD_NONCE"); }
    else { if(!hubSigned()) return F("BAD_HUB_SIGNATURE"); if(s.keys[from]) return F("BAD_KEYED_ACCOUNT"); if(!freshRef()) return F("DUPLICATE_REF"); }
    if(asset==="GOLD"){ if(balance(s,from,"GOLD")<amount) return F("INSUFFICIENT_GOLD"); return OK; }
    if(balance(s,from,"USD")<amount+feeOf(s,amount)) return F("INSUFFICIENT_FUNDS");
    return OK;
  }
  if(c.type==="deposit"||c.type==="withdraw"||c.type==="mint_gold"){
    if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!validId(b.account)||amount<=0) return F("BAD_ARGS");
    if(c.type==="withdraw" && s.keys[b.account] && !verifyMsg(withdrawAuthMsg(b.account,amount,b.ref,s.chain_id), b.user_sig, s.keys[b.account])) return F("BAD_USER_AUTH");
    if(!freshRef()) return F("DUPLICATE_REF");
    if(c.type==="deposit" && -balance(s,"@bank","USD") > MAX_AMOUNT-amount) return F("BAD_AMOUNT_OVERFLOW");
    if(c.type==="mint_gold" && s.gold_minted > MAX_AMOUNT-amount) return F("BAD_AMOUNT_OVERFLOW");
    if(c.type==="withdraw" && balance(s,b.account,"USD")<amount) return F("INSUFFICIENT_FUNDS");
    if(c.type==="mint_gold"){ const room=mintRoom(s); if(room===0) return F("SUPPLY_AT_TARGET"); if(room>0 && amount>room) return F("EXCEEDS_TARGET_SUPPLY"); }
    return OK;
  }
  if(c.type==="burn_gold"){ if(!validId(b.account)||amount<=0) return F("BAD_ARGS");
    if(!userSigned(b.account)) return F("BAD_USER_SIGNATURE"); if(!nonceOk(b.account)) return F("BAD_NONCE");
    if(balance(s,b.account,"GOLD")<amount) return F("INSUFFICIENT_GOLD"); return OK; }
  if(c.type==="register_key"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!validId(b.account)||!hex64(b.pubkey)) return F("BAD_ARGS");
    if(s.keys[b.account] && s.keys[b.account]!==b.pubkey) return F("BAD_KEY_EXISTS"); return OK; }
  if(c.type==="rotate_key"){ if(!validId(b.account)||!hex64(b.pubkey)) return F("BAD_ARGS");
    if(!userSigned(b.account)) return F("BAD_USER_SIGNATURE"); if(!nonceOk(b.account)) return F("BAD_NONCE"); return OK; }
  // ── recovery key (optional) — same as meshbft.h/meshledger.h. The hub isn't involved ──
  if(c.type==="set_recovery"){ if(!validId(b.account)||typeof b.pubkey!=="string"||(b.pubkey!=="" && !hex64(b.pubkey))) return F("BAD_ARGS");
    if(b.pubkey!=="" && !(Number.isInteger(b.delay) && b.delay>=RECOVERY_MIN_DELAY && b.delay<=RECOVERY_MAX_DELAY)) return F("BAD_ARGS");
    if(b.pubkey!=="" && b.pubkey===s.keys[b.account]) return F("BAD_ARGS");
    if(!userSigned(b.account)) return F("BAD_USER_SIGNATURE"); if(!nonceOk(b.account)) return F("BAD_NONCE"); return OK; }
  if(c.type==="recover_key"){ if(!validId(b.account)||!hex64(b.pubkey)) return F("BAD_ARGS");
    const r=(s.recovery||{})[b.account]; if(!r) return F("BAD_NO_RECOVERY");
    if(c.signer!==b.account || !verifyMsg(cmdPayload(c),c.sig,r.pub)) return F("BAD_RECOVERY_SIGNATURE");
    if(!nonceOk(b.account)) return F("BAD_NONCE");
    const pd=(s.pending_rec||{})[b.account]; if(pd && pd.pub===b.pubkey && at<pd.at+r.delay) return F("BAD_RECOVERY_NOT_DUE");
    return OK; }
  if(c.type==="cancel_recovery"){ if(!validId(b.account)) return F("BAD_ARGS"); if(!(s.pending_rec||{})[b.account]) return F("BAD_NO_PENDING_RECOVERY");
    if(!userSigned(b.account)) return F("BAD_USER_SIGNATURE"); if(!nonceOk(b.account)) return F("BAD_NONCE"); return OK; }
  if(c.type==="fee_payout"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE"); if(!freshRef()) return F("DUPLICATE_REF");
    if(payoutPlan(s).total<=0) return F("BAD_NOTHING_TO_PAY"); return OK; }
  if(c.type==="add_member"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!(validId(b.id)||b.id===s.hub_id)||!hex64(b.pubkey)) return F("BAD_ARGS");
    if(b.payout!==undefined && !validId(b.payout)) return F("BAD_ARGS");
    if(isBanned(s,b.id,b.pubkey)) return F("BANNED"); if(!freshRef()) return F("DUPLICATE_REF"); return OK; }
  // v173 remove_member — hub signature, not the hub itself, must be a member, ref once (same as meshledger.h)
  if(c.type==="remove_member"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!validId(b.id)||b.id===s.hub_id) return F("BAD_ARGS"); if(!isMember(s,b.id)) return F("NOT_A_MEMBER");
    if(!freshRef()) return F("DUPLICATE_REF"); return OK; }
  if(c.type==="pardon"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!validId(b.id)||b.id===s.hub_id) return F("BAD_ARGS"); if(!s.banned["id:"+b.id]) return F("BAD_NOT_BANNED");
    if(!freshRef()) return F("DUPLICATE_REF"); return OK; }
  if(c.type==="set_params"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    const fb=b.fee_bps===undefined?s.params.fee_bps:b.fee_bps, tb=b.trade_burn_bps===undefined?s.params.trade_burn_bps:b.trade_burn_bps;
    if(fb<0||fb>5000||tb<0||tb>2000) return F("BAD_ARGS");
    if(b.evict_after!==undefined && b.evict_after<3) return F("BAD_ARGS");
    if(b.gold_target!==undefined && !(b.gold_target>=0 && b.gold_target<=MAX_AMOUNT)) return F("BAD_ARGS");
    if(b.max_trade_burn_bps!==undefined && (b.max_trade_burn_bps<0||b.max_trade_burn_bps>5000)) return F("BAD_ARGS");
    if(b.gold_transfer!==undefined && b.gold_transfer!==0 && b.gold_transfer!==1) return F("BAD_ARGS");
    if(b.operator_share_bps!==undefined && !(Number.isInteger(b.operator_share_bps) && b.operator_share_bps>=0 && b.operator_share_bps<=10000)) return F("BAD_ARGS");
    if(!freshRef()) return F("DUPLICATE_REF"); return OK; }
  if(c.type==="add_members"){ if(!hubSigned()) return F("BAD_HUB_SIGNATURE");
    if(!b.members||typeof b.members!=="object"||!Object.keys(b.members).length) return F("BAD_ARGS");
    for(const id in b.members) if(!(validId(id)||id===s.hub_id)||!hex64(b.members[id])) return F("BAD_ARGS");
    for(const id in b.members) if(isBanned(s,id,b.members[id])) return F("BANNED");
    if(b.payouts!==undefined){ if(!b.payouts||typeof b.payouts!=="object") return F("BAD_ARGS"); for(const id in b.payouts) if(!(id in b.members)||!validId(b.payouts[id])) return F("BAD_ARGS"); }
    if(!freshRef()) return F("DUPLICATE_REF");
    return OK; }
  if(c.type==="evidence"){
    if(c.signer!=="") return F("EVIDENCE_MUST_BE_UNSIGNED");
    const x=b.a, y=b.b; if(!x||!y) return F("BAD_ARGS");
    if(b.kind==="proposal"){
      if(x.proposer!==y.proposer) return F("DIFFERENT_VOTERS");
      const k=s.members[x.proposer]; if(!k) return F("NOT_A_MEMBER"); if(Object.keys(s.members).length<=1) return F("LAST_MEMBER");
      if(x.height!==y.height||x.round!==y.round) return F("DIFFERENT_SLOTS");
      if(!(x.height>0)||x.height>at||x.round<0) return F("BAD_ARGS");
      if(!hex64(x.hash)||!hex64(y.hash)) return F("BAD_ARGS");
      if(x.hash===y.hash) return F("SAME_VOTE");
      const pm=q=>(s.chain_id ? "GWP2|"+s.chain_id+"|" : "GWP1|")+q.height+"|"+q.round+"|"+q.pol_round+"|"+q.hash+"|"+q.proposer;
      if(!verifyMsg(pm(x),x.sig,k)||!verifyMsg(pm(y),y.sig,k)) return F("BAD_SIGNATURE");
      return OK; }
    if(x.voter!==y.voter) return F("DIFFERENT_VOTERS");
    const k=s.members[x.voter]; if(!k) return F("NOT_A_MEMBER");
    if(Object.keys(s.members).length<=1) return F("LAST_MEMBER");
    if(x.type!==y.type||x.height!==y.height||x.round!==y.round) return F("DIFFERENT_SLOTS");
    if((x.type!==1&&x.type!==2)||!(x.height>0)||x.height>at||x.round<0) return F("BAD_ARGS");
    if(x.block===y.block) return F("SAME_VOTE");
    if(!verifyMsg(voteMsg(x,s.chain_id),x.sig,k)||!verifyMsg(voteMsg(y,s.chain_id),y.sig,k)) return F("BAD_SIGNATURE");
    return OK;
  }
  if(c.type==="evict_member"){
    if(c.signer!=="") return F("EVICT_MUST_BE_UNSIGNED");
    const id=b.id; if(!isMember(s,id)) return F("NOT_A_MEMBER");
    if(Object.keys(s.members).length<=1) return F("LAST_MEMBER");
    const seen=s.last_active[id]||0;
    if(seen+s.params.evict_after>=at) return F("STILL_ACTIVE");
    return OK;
  }
  return F("UNKNOWN_COMMAND");
}
function apply(s,c,at){
  const o=check(s,c,at); if(!o.ok) return o; const b=c.body, amount=(typeof b.amount==="number")?Math.trunc(b.amount):0;
  if(c.type==="transfer"||c.type==="hub_transfer"){
    if(!process.env.NO_GOLD_TRANSFER && b.asset==="GOLD"){ const bn=burnOf(s,amount);       // GOLD burns a little every time it moves (instead of a fee)
      addBal(s,b.from,"GOLD",-amount); addBal(s,b.to,"GOLD",amount-bn); addBal(s,"@gold_burned","GOLD",bn); s.gold_burned+=bn; }
    else { const fee=feeOf(s,amount); addBal(s,b.from,"USD",-(amount+fee)); addBal(s,b.to,"USD",amount); addBal(s,"@fee_revenue","USD",fee); s.fee_accrued=(s.fee_accrued||0)+fee; }
    if(c.type==="transfer") s.nonces[b.from]=(s.nonces[b.from]||0)+1; else s.refs[b.ref]=1; }
  else if(c.type==="deposit"){ addBal(s,b.account,"USD",amount); addBal(s,"@bank","USD",-amount); s.refs[b.ref]=1; }
  else if(c.type==="withdraw"){ addBal(s,b.account,"USD",-amount); addBal(s,"@bank","USD",amount); s.refs[b.ref]=1; }
  else if(c.type==="mint_gold"){ const bn=burnOf(s,amount); addBal(s,b.account,"GOLD",amount-bn); addBal(s,"@gold_burned","GOLD",bn); addBal(s,"@gold_issuance","GOLD",-amount); s.gold_minted+=amount; s.gold_burned+=bn; s.refs[b.ref]=1; }
  else if(c.type==="burn_gold"){ addBal(s,b.account,"GOLD",-amount); addBal(s,"@gold_burned","GOLD",amount); s.gold_burned+=amount; s.nonces[b.account]=(s.nonces[b.account]||0)+1; }
  else if(c.type==="register_key"){ s.keys[b.account]=b.pubkey; if(!s.bal[b.account]) s.bal[b.account]={}; }
  else if(c.type==="rotate_key"){ s.keys[b.account]=b.pubkey; s.nonces[b.account]=(s.nonces[b.account]||0)+1; if(s.pending_rec) delete s.pending_rec[b.account]; }   // if the owner changes the key, any recovery in progress ends
  else if(c.type==="set_recovery"){ s.recovery=s.recovery||{}; s.pending_rec=s.pending_rec||{};
    if(b.pubkey==="") delete s.recovery[b.account]; else s.recovery[b.account]={pub:b.pubkey,delay:b.delay};
    delete s.pending_rec[b.account]; s.nonces[b.account]=(s.nonces[b.account]||0)+1; }
  else if(c.type==="recover_key"){ s.pending_rec=s.pending_rec||{}; const r=s.recovery[b.account], pd=s.pending_rec[b.account];
    if(pd && pd.pub===b.pubkey && at>=pd.at+r.delay){ s.keys[b.account]=b.pubkey; delete s.pending_rec[b.account]; }   // the deadline has passed — new key
    else s.pending_rec[b.account]={pub:b.pubkey, at};                                                                 // start (or restart with a different new key)
    s.nonces[b.account]=(s.nonces[b.account]||0)+1; }
  else if(c.type==="cancel_recovery"){ delete s.pending_rec[b.account]; s.nonces[b.account]=(s.nonces[b.account]||0)+1; }
  else if(c.type==="evict_member"){ delete s.members[b.id]; delete s.last_active[b.id]; }
  else if(c.type==="add_member"){ s.members[b.id]=b.pubkey; s.last_active[b.id]=at; if(b.payout!==undefined){ s.payout=s.payout||{}; s.payout[b.id]=b.payout; } s.refs[b.ref]=1; }
  else if(c.type==="add_members"){ for(const id in b.members){ s.members[id]=b.members[id]; s.last_active[id]=at; } if(b.payouts){ s.payout=s.payout||{}; for(const id in b.payouts) s.payout[id]=b.payouts[id]; } }
  else if(c.type==="fee_payout"){ const pl=payoutPlan(s); for(const m in pl.pay) addBal(s,s.payout[m],"USD",pl.pay[m]); addBal(s,"@fee_revenue","USD",-pl.total);
    s.fee_accrued=0; s.work={}; s.refs[b.ref]=1; }
  else if(c.type==="set_params"){ for(const k of ["fee_bps","trade_burn_bps","evict_after","gold_target","max_trade_burn_bps","gold_transfer","operator_share_bps"]) if(b[k]!==undefined) s.params[k]=b[k]; }
  else if(c.type==="evidence"){ const v=b.kind==="proposal"?b.a.proposer:b.a.voter; s.banned[s.members[v]]=1; s.banned["id:"+v]=1; delete s.members[v]; delete s.last_active[v]; if(s.work) delete s.work[v]; }
  else if(c.type==="pardon"){ delete s.banned["id:"+b.id]; }
  else if(c.type==="remove_member"){ delete s.members[b.id]; delete s.last_active[b.id]; }
  if(c.signer===s.hub_id && c.type!=="register_key" && typeof b.ref==="string") s.refs[b.ref]=1;
  return o;
}

// ── consensus ──
const PREVOTE=1, PRECOMMIT=2;
const blockCanon = b => "GWK2|"+b.height+"|"+b.prev+"|"+b.app_hash+"|"+b.proposer+"|"+b.ts+"|"+b.cmds.map(c=>cmdId(c)+(process.env.NO_SIG_IN_HASH?"":":"+(c.sig||""))+";").join("")+"|"+b.last_commit.map(v=>v.voter+":"+v.round+":"+v.sig+";").join("")
  +(b.late_commit&&b.late_commit.length ? "|L"+b.late_commit.map(v=>v.voter+":"+v.round+":"+v.sig+";").join("") : "");   // late precommits (meshbft.h Block::late_commit)
const blockHash = b => sha(blockCanon(b));
const RECOVERY_MIN_DELAY=1000, RECOVERY_MAX_DELAY=10000000;     // recovery wait (blocks)
const propMsg = (p,chain) => (chain ? "GWP2|"+chain+"|" : "GWP1|")+p.height+"|"+p.round+"|"+p.pol_round+"|"+p.block.hash+"|"+p.proposer;
const reconfigMsg = (h,sh,members) => "GWR1|"+h+"|"+sh+"|"+dump(members);
const CFG_DEFAULTS = { max_cmds:500, max_mempool:20000, max_per_signer:64, mempool_ttl_ms:600000, sync_certs_per_s:100, max_round_ahead:1000, safe_start_ms:0, censor_after_ms:5000, keep_rounds:40 };

class Node {
  constructor(cfg, genesis, db){
    this.cfg=Object.assign({},CFG_DEFAULTS,cfg); this.db=db; this.st=clone(genesis); if(!this.st.banned) this.st.banned={};
    this.prev_members=clone(this.st.members); this.last_commit=[];
    this.started=false; this.round=0; this.step=0; this.props={}; this.blocks={}; this.pv={}; this.pc={};
    this.locked=""; this.locked_round=-1; this.valid=""; this.valid_round=-1; this.pv_timer=false; this.pc_timer=false; this.lock_done=false; this.pending_propose=false;
    this.deadline=0; this.timer=0; this.now=0; this.last_commit_ms=0; this.last_rebroadcast=0; this.last_status=0; this.last_sync_req=-1e9;
    this.signed={}; this.mempool=new Map(); this.mempool_at=new Map(); this.per_signer={};
    this.certs={}; this.future={}; this.future_score={}; this.reconfigs={}; this.receipts=db.receipts||(db.receipts={}); this.equivocators=new Set(); this.out=[]; this.mseq=0; this.fprops={}; this.fvotes={}; this.news=0;
    this.sync_tokens=200; this.sync_refill_at=0; this.guard=false; this.last_ahead_ms=0; this.chg=new Set();
    this.load();
  }
  H(){ return this.st.height+1; }
  submit(c){ const why=this.admit(c,true); if(why==="") this.out.push({t:"tx",cmd:c,revive:true,at:this.now}); return why; }
  onMessage(m, now){ this.now=now; const t=m.t; const n0=this.news;
    if(t==="tx") this.admit(m.cmd, !!m.revive); else if(t==="proposal"){ if(Array.isArray(m.pol)) for(const v of m.pol) this.onVote(v); this.onProposal(m.p); } else if(t==="vote") this.onVote(m.v);
    else if(t==="cert") this.onCert(m.c); else if(t==="status") this.onStatus(m.height); else if(t==="sync_req") this.onSyncReq(m.from, (m.by||"")+":"+(m.at||0)); else if(t==="reconfig") this.onReconfig(m);
    this.process();
    return this.news>n0 && (t==="tx"||t==="proposal"||t==="vote"||t==="reconfig"); }
  tick(now){ this.now=now;
    if(!this.started){ this.started=true; this.last_commit_ms=now; this.guard=this.cfg.safe_start_ms>0; this.last_ahead_ms=now; this.startRound(this.round); this.replayWal(); }
    if(this.guard && this.now-this.last_ahead_ms>=this.cfg.safe_start_ms){ this.guard=false; this.startRound(this.round); }
    this.tryPropose();
    if(this.deadline>0 && this.now>=this.deadline){ const t=this.timer; this.deadline=0; this.timer=0;
      if(t===1 && this.step===0){ this.vote(PREVOTE,""); this.step=1; }
      else if(t===2 && this.step===1){ this.vote(PRECOMMIT,""); this.step=2; }
      else if(t===3){ this.startRound(this.round+1); } }
    if(this.now-this.last_rebroadcast>=this.cfg.rebroadcast_ms){ this.last_rebroadcast=this.now; this.rebroadcast(); }
    if(this.now-this.last_status>=this.cfg.status_ms){ this.last_status=this.now; this.out.push({t:"status",height:this.st.height,from:this.cfg.id,at:this.now}); }
    this.process(); }
  takeOutbox(){ const o=this.out; this.out=[]; return o; }
  height(){ return this.st.height; }
  cert(h){ return this.certs[h] || (this.db.blocks[h]) || null; }
  proposer(h,r){ const s=this.st; const others=Object.keys(s.members).sort().filter(id=>id!==s.hub_id);
    const hubm=isMember(s,s.hub_id);
    if(!hubm){ if(!others.length) return ""; return others[(h+r)%others.length]; }
    if(!others.length) return s.hub_id;
    const first = s.last_proposer===s.hub_id || h % s.params.hub_probe_every===0;
    if(first){ if(r===0) return s.hub_id; return others[(h+r-1)%others.length]; }
    const n=others.length+1, i=(h+r)%n; return i<others.length?others[i]:s.hub_id; }
  saveWal(){ this.db.wal={height:this.H(),round:this.round,locked:this.locked,locked_round:this.locked_round,valid:this.valid,valid_round:this.valid_round,signed:clone(this.signed)}; }
  // for WAL replay — keeps **the whole proposal** (including the block) I voted on or made. Remembering only the votes and losing the block
  //   means after a restart it can neither commit that block nor vote for anything else, and stalls forever (measured with a hub-only committee).
  saveWalProp(p){ if(process.env.NO_WAL_REPLAY) return; if(!this.db.walprops) this.db.walprops={}; if(!(p.round in this.db.walprops)) this.db.walprops[p.round]=clone(p); }
  // right after a restart: restore the saved proposals and cast the already-signed votes **identically** again (the same votes — not double votes)
  replayWal(){ if(process.env.NO_WAL_REPLAY) return;
    for(const p of (this.replay_props||[])) this.onProposal(p);
    this.replay_props=[];
    if(!isMember(this.st,this.cfg.id)) return;
    for(const k of Object.keys(this.signed)){ const [h,r,type]=k.split("|").map(Number); if(h!==this.H()||type===0) continue;
      const v={type,height:h,round:r,block:this.signed[k],voter:this.cfg.id,sig:""}; v.sig=this.cfg.sign(voteMsg(v,this.st.chain_id)); if(!v.sig) continue;
      this.out.push({t:"vote",v,rb:this.now}); this.onVote(v); }
    const pc=this.signed[this.H()+"|"+this.round+"|2"], pv=this.signed[this.H()+"|"+this.round+"|1"];
    if(pc!==undefined) this.step=2; else if(pv!==undefined) this.step=1; }
  // ── saving state (incremental) ──  same as meshbft.h saveState/applyBatch/load
  //   Before, the **whole** state was rewritten every block (proportional to account count — even an idle network makes an empty block every 3 seconds).
  //   Now accounts and references are kept separately and **only changed ones** are written. So that several writes can be cut off midway,
  //   first record "everything that changes at this height" in a single write (batch), then apply them one by one.
  //   On restart, if batch's height is higher than meta's, apply again from the start (it rewrites the same values, so it's safe).
  metaOf(){ const s=this.st; return clone({chain_id:s.chain_id||"",height:s.height,last_hash:s.last_hash,last_proposer:s.last_proposer,hub_id:s.hub_id,hub_key:s.hub_key,params:s.params,
      gold_minted:s.gold_minted,gold_burned:s.gold_burned,members:s.members,last_active:s.last_active,banned:s.banned,work:s.work||{},payout:s.payout||{},fee_accrued:s.fee_accrued||0,prev_members:this.prev_members,last_commit:this.last_commit}); }
  acctLeaf(a){ const s=this.st, j={}; let any=false; const has=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
    if(has(s.bal,a)){ any=true; j.bal=s.bal[a]; } if(has(s.keys,a)){ any=true; j.key=s.keys[a]; } if(has(s.nonces,a)){ any=true; j.nonce=s.nonces[a]; }
    if(s.recovery && has(s.recovery,a)){ any=true; j.rec=s.recovery[a]; } if(s.pending_rec && has(s.pending_rec,a)){ any=true; j.prec=s.pending_rec[a]; }
    return any ? clone(j) : null; }
  saveState(){ const db=this.db, s=this.st;
    if(process.env.FULL_STATE_SAVE){ db.state={state:clone(s),prev_members:clone(this.prev_members),last_commit:clone(this.last_commit)}; db.bytes_written=(db.bytes_written||0)+JSON.stringify(db.state).length; return; }   // control: the old way
    const batch={height:s.height,meta:this.metaOf(),acct:{},refs:[]};
    if(!db.meta && !db.batch){ for(const a of new Set([...Object.keys(s.bal),...Object.keys(s.keys),...Object.keys(s.nonces),...Object.keys(s.recovery||{}),...Object.keys(s.pending_rec||{})])) batch.acct[a]=this.acctLeaf(a); batch.refs=Object.keys(s.refs); }
    else for(const k of this.chg){ if(k.startsWith("a:")) batch.acct[k.slice(2)]=this.acctLeaf(k.slice(2)); else if(k.startsWith("r:")) batch.refs.push(k.slice(2)); }
    this.chg=new Set();
    db.batch=batch;                                   // a single write — if it gets this far, this height can be recovered
    db.bytes_written=(db.bytes_written||0)+JSON.stringify(batch).length;
    this.applyBatch(batch); }
  applyBatch(b){ const db=this.db; if(!db.acct) db.acct={}; if(!db.refs) db.refs={};
    for(const a of Object.keys(b.acct)){ if(db.fail_after!==undefined && db.fail_after--<=0) throw new Error("storage write failed");
      if(b.acct[a]===null) delete db.acct[a]; else db.acct[a]=clone(b.acct[a]); }
    for(const r of b.refs) db.refs[r]=1;
    db.meta=clone(b.meta); }
  load(){ const db=this.db; this.chg=new Set();
    if(db.batch && (!db.meta || db.batch.height>db.meta.height)) this.applyBatch(db.batch);        // finish applying an interrupted save
    if(db.meta){ const m=db.meta, s=newState();
      for(const k of ["height","last_hash","last_proposer","hub_id","hub_key","gold_minted","gold_burned"]) s[k]=m[k]; s.chain_id=m.chain_id||"";
      s.params=clone(m.params); s.members=clone(m.members); s.last_active=clone(m.last_active); s.banned=clone(m.banned||{}); s.work=clone(m.work||{}); s.payout=clone(m.payout||{}); s.fee_accrued=m.fee_accrued||0;
      for(const a of Object.keys(db.acct||{})){ const v=db.acct[a]; if(v.bal!==undefined) s.bal[a]=clone(v.bal); if(v.key!==undefined) s.keys[a]=v.key; if(v.nonce!==undefined) s.nonces[a]=v.nonce;
        if(v.rec!==undefined){ s.recovery=s.recovery||{}; s.recovery[a]=clone(v.rec); } if(v.prec!==undefined){ s.pending_rec=s.pending_rec||{}; s.pending_rec[a]=clone(v.prec); } }
      s.refs=clone(db.refs||{});
      this.st=s; this.prev_members=clone(m.prev_members); this.last_commit=clone(m.last_commit); }
    else { const j=db.state; if(j){ this.st=clone(j.state); if(!this.st.banned) this.st.banned={}; this.prev_members=clone(j.prev_members); this.last_commit=clone(j.last_commit); } }
    const w=this.db.wal; if(w && w.height===this.H()){ this.round=w.round; this.locked=w.locked; this.locked_round=w.locked_round; this.valid=w.valid; this.valid_round=w.valid_round; this.signed=clone(w.signed);
      this.replay_props=Object.values(this.db.walprops||{}).filter(p=>p.height===this.H()).map(clone); }
    else this.db.walprops={};
    if(this.db.mempool){ const saved=Object.entries(this.db.mempool).sort((a,b)=>a[1].seq-b[1].seq);
      for(const [id,e] of saved){ if(e.seq>this.mseq) this.mseq=e.seq; if(this.dead(e.c)){ delete this.db.mempool[id]; continue; } this.addToMempool(id,e.c,0); } } }
  addToMempool(id,c,at){ this.mempool.set(id,c); this.mempool_at.set(id,at); this.per_signer[c.signer]=(this.per_signer[c.signer]||0)+1; }
  dropFromMempool(id){ const c=this.mempool.get(id); if(c){ if(--this.per_signer[c.signer]<=0) delete this.per_signer[c.signer]; this.mempool.delete(id); }
    this.mempool_at.delete(id); if(this.db.mempool) delete this.db.mempool[id]; }
  dead(c){ const o=check(this.st,c,this.H()); if(o.ok) return null;
    if(c.type==="evidence") return o.error;
    if(o.error==="BAD_NONCE"){ const cur=this.st.nonces[c.signer]||0; return (c.body.nonce||0)<=cur ? o.error : null; }
    return (o.error==="DUPLICATE_REF"||o.error==="UNKNOWN_COMMAND"||o.error==="BANNED"||o.error.startsWith("BAD_")) ? o.error : null; }
  admit(c, from_client){ if(!c||!c.type) return "EMPTY"; if(c.type==="evict_member") return "EVICT_IS_INTERNAL";
    if(!process.env.NO_SIZE_LIMIT && cmdBytes(c)>MAX_CMD_BYTES) return "BAD_TOO_LARGE";
    const id=cmdId(c); if(this.mempool.has(id)) return "";
    const already=this.receipts[id]; if(already && !(from_client && already.error==="DROPPED_EXPIRED")) return "";
    if(this.mempool.size>=this.cfg.max_mempool) return "MEMPOOL_FULL";
    if(c.signer!==this.st.hub_id){
      if((this.per_signer[c.signer]||0)>=this.cfg.max_per_signer) return "TOO_MANY_PENDING";
      if(c.body && c.body.nonce!==undefined){ const cur=this.st.nonces[c.signer]||0; if(c.body.nonce>cur+this.cfg.max_per_signer) return "NONCE_TOO_FAR"; } }
    const why=this.dead(c); if(why){ if(why==="BAD_NONCE"||why==="DUPLICATE_REF") this.receipts[id]={ok:false,error:"DROPPED_"+why}; return why; }
    this.addToMempool(id,c,this.now); this.news++; if(!this.db.mempool) this.db.mempool={}; this.db.mempool[id]={seq:++this.mseq,c:clone(c)}; return ""; }
  voteSigOk(v,members){ const k=members[v.voter]; return !!k && verifyMsg(voteMsg(v,this.st.chain_id), v.sig, k); }
  validBlock(b){ if(b.height!==this.H()||b.prev!==this.st.last_hash) return false; if(b.hash!==blockHash(b)||b.cmds.length>this.cfg.max_cmds) return false;
    if(b.app_hash!==stateRoot(this.st)) return false;
    const ids=new Set(); let bytes=0; const lim=!process.env.NO_SIZE_LIMIT; for(const c of b.cmds){ const cb=cmdBytes(c); if(lim && cb>MAX_CMD_BYTES) return false; bytes+=cb; if(lim && bytes>MAX_BLOCK_BYTES) return false;
      const id=cmdId(c); if(ids.has(id)) return false; ids.add(id);
      if(c.type==="evict_member"||c.type==="evidence"){ if(c.signer!=="") return false; } else if(!c.signer||!c.sig) return false; }
    if(!process.env.NO_CMD_SIG_CHECK && !this.cmdSigsOk(b)) return false;
    if(b.late_commit && b.late_commit.length && !this.lateOk(b.late_commit)) return false;
    if(this.st.height===0) return b.last_commit.length===0;
    if(b.last_commit.length>Object.keys(this.prev_members).length) return false;
    const voters=new Set();
    for(const v of b.last_commit){ if(v.type!==PRECOMMIT||v.height!==this.st.height||v.block!==this.st.last_hash) return false; if(!this.voteSigOk(v,this.prev_members)) return false; if(voters.has(v.voter)) return false; voters.add(v.voter); }
    return voters.size>=quorumOf(Object.keys(this.prev_members).length); }
  // are the signatures of every command in the block valid — an honest proposer only includes commands that execute. A block carrying a copy with a bad signature
  //   leaves a "refused" result on that command ID and removes the real one from everyone's mempool (meshbft.h cmdSigsOk)
  cmdSigsOk(b){ const s=this.st, nk={}, nr={};
    for(const c of b.cmds){ if(c.type==="evict_member"||c.type==="evidence") continue;
      const pl=cmdPayload(c); let ok=false;
      if(c.type==="recover_key"){ const bd=c.body||{}; const rp=nr[c.signer]!==undefined?nr[c.signer]:((s.recovery||{})[c.signer]||{}).pub;   // signed with the recovery key
        if(!(rp && verifyMsg(pl,c.sig,rp))) return false;
        const pd=(s.pending_rec||{})[bd.account], r=(s.recovery||{})[bd.account];
        if(pd && r && pd.pub===bd.pubkey && this.H()>=pd.at+r.delay) nk[bd.account]=bd.pubkey;
        continue; }
      if(c.signer===s.hub_id && hex64(s.hub_key) && verifyMsg(pl,c.sig,s.hub_key)) ok=true;
      const uk=nk[c.signer]||s.keys[c.signer];
      if(!ok && uk && verifyMsg(pl,c.sig,uk)) ok=true;
      if(!ok) return false;
      const bd=c.body||{};
      if(c.type==="rotate_key" && typeof bd.pubkey==="string") nk[bd.account]=bd.pubkey;
      if(c.type==="set_recovery" && typeof bd.pubkey==="string") nr[bd.account]=bd.pubkey;
      if(c.type==="register_key" && typeof bd.pubkey==="string" && !s.keys[bd.account] && !nk[bd.account]) nk[bd.account]=bd.pubkey; }
    return true; }
  onProposal(p){ if(p.height>this.H() && p.height<=this.H()+2){ const pk=this.st.members[p.proposer]; if(!pk||!verifyMsg(propMsg(p,this.st.chain_id),p.sig,pk)) return;
      const a=(this.fprops[p.height]=this.fprops[p.height]||[]); if(a.length<64){ a.push(p); this.news++; this.last_ahead_ms=this.now; } return; }
    if(p.height!==this.H()||p.round<0) return;
    const had=this.props[p.round];
    if(had){ if(had.proposer===p.proposer && had.block.hash!==p.block.hash && hex64(p.block.hash) && !this.equivocators.has(p.proposer)){
        const pk=this.st.members[p.proposer];
        if(pk && verifyMsg(propMsg(p,this.st.chain_id),p.sig,pk)){ this.equivocators.add(p.proposer);
          const ev=q=>({height:q.height,round:q.round,pol_round:q.pol_round,hash:q.block.hash,proposer:q.proposer,sig:q.sig});
          const a=had.sig<p.sig?had:p, b=had.sig<p.sig?p:had;
          const e={type:"evidence",body:{kind:"proposal",a:ev(a),b:ev(b)},signer:"",sig:""};
          if(this.admit(e,true)==="") this.out.push({t:"tx",cmd:e,revive:true}); } }
      return; }
    if(p.proposer!==this.proposer(p.height,p.round)) return;
    const k=this.st.members[p.proposer]; if(!k||!verifyMsg(propMsg(p,this.st.chain_id),p.sig,k)) return; if(!hex64(p.block.hash)) return;
    this.props[p.round]=p; this.news++; if(this.validBlock(p.block)) this.blocks[p.block.hash]=p.block; }
  // censorship resistance — did this proposal leave out (despite room) a user command I've held long that would still be executable after this block
  censors(b){ if(!(this.cfg.censor_after_ms>0) || b.cmds.length>=this.cfg.max_cmds) return false;
    const inb=new Set(), signers=new Set(), debit={}; let blockBytes=0;
    for(const c of b.cmds){ inb.add(cmdId(c)); blockBytes+=cmdBytes(c); if(c.type==="set_params") return false;
      if(c.signer && c.signer!==this.st.hub_id) signers.add(c.signer);
      if(c.type==="hub_transfer" && c.body.asset!=="GOLD") debit[c.body.from]=(debit[c.body.from]||0)+c.body.amount+feeOf(this.st,c.body.amount);
      if(c.type==="withdraw") debit[c.body.account]=(debit[c.body.account]||0)+c.body.amount; }
    let seen=0;
    for(const [id,c] of this.mempool){ if(++seen>256) break;
      if(!c.signer || c.signer===this.st.hub_id || inb.has(id) || signers.has(c.signer)) continue;
      const at=this.mempool_at.get(id); if(!(at>0) || this.now-at<this.cfg.censor_after_ms) continue;
      if(!check(this.st,c,this.H()).ok) continue;
      if(blockBytes+cmdBytes(c)>MAX_BLOCK_BYTES) continue;
      if(c.type==="transfer" && c.body.asset!=="GOLD" && balance(this.st,c.signer,"USD")-(debit[c.signer]||0) < c.body.amount+feeOf(this.st,c.body.amount)) continue;
      return true; }
    return false; }
  // is it a member whose signed votes I've seen myself recently — the ledger's last_active is updated only through the last_commit the proposer chooses,
  //   so a lying proposer can keep leaving out one member's votes to make it "unseen" and expel it (meshbft.h aliveByMe)
  aliveByMe(m){ if(process.env.NO_EVICT_GUARD) return false; const a=this.alive&&this.alive[m]; return a!==undefined && a+this.st.params.evict_after>=this.H(); }
  // late precommits — for blocks in the last LATE_WINDOW heights that haven't made it into the signing record yet (meshbft.h lateOk)
  //   (v92 looked only at the block before last — votes from edges ~700ms or more one way were more than two blocks late and never got recorded)
  lateWin(){ return process.env.NARROW_LATE ? 1 : 8; }
  lateCredited(h,voter){ const c1=this.cert(h+1); if(!c1) return true;
    if(c1.block.last_commit.some(x=>x.voter===voter)) return true;
    for(let k=h+2;k<=this.st.height;k++){ const ck=this.cert(k); if(ck && (ck.block.late_commit||[]).some(x=>x.voter===voter && x.height===h)) return true; }
    return false; }
  lateOk(arr){ const W=this.lateWin(); if(this.st.height<2 || arr.length>Object.keys(this.prev_members).length*W) return false;
    const seen=new Set();
    for(const v of arr){ if(v.type!==PRECOMMIT||!Number.isInteger(v.height)||v.height<1||v.height>this.st.height-1||v.height<this.st.height-W) return false;
      const c=this.cert(v.height); if(!c||v.block!==c.block.hash) return false;
      const k=v.height+"|"+v.voter; if(seen.has(k)||this.lateCredited(v.height,v.voter)||!this.voteSigOk(v,this.prev_members)) return false; seen.add(k); }
    return true; }
  // has the owner of a previous-height precommit I hold been left out of last_commit again this time, after the previous block too (meshbft.h omitsKnown)
  omitsKnown(b){ if(process.env.NO_OMIT_GUARD || !this.omit) return false; const inb=new Set(b.last_commit.map(v=>v.voter));
    for(const v of this.last_commit) if(!inb.has(v.voter) && (this.omit[v.voter]||0)>=1) return true; return false; }
  wrongEvict(b){ for(const c of b.cmds) if(c.type==="evict_member" && this.aliveByMe(c.body&&c.body.id)) return true; return false; }
  evictDue(){ for(const m of Object.keys(this.st.members)){ if(m===this.cfg.id || this.aliveByMe(m)) continue; if(check(this.st,{type:"evict_member",body:{id:m},signer:"",sig:""},this.H()).ok) return true; } return false; }
  tryPropose(){ if(!this.pending_propose||this.proposer(this.H(),this.round)!==this.cfg.id) return;
    if(this.guard) return;
    let b, pol=-1;
    if(this.valid_round>=0 && this.blocks[this.valid]){ b=this.blocks[this.valid]; pol=this.valid_round; }
    else { if(this.now-this.last_commit_ms<this.cfg.min_block_gap_ms) return;
      if(this.round===0 && this.mempool.size===0 && this.now-this.last_commit_ms<this.cfg.idle_block_ms && !this.evictDue()) return;
      b={height:this.H(),prev:this.st.last_hash,proposer:this.cfg.id,ts:this.now,cmds:[],last_commit:clone(this.last_commit),app_hash:stateRoot(this.st),hash:""};
      if(!process.env.NO_LATE){ const W=this.lateWin(); const lt=(this.late||[]).filter(v=>v.height>=this.st.height-W && v.height<=this.st.height-1 && !this.lateCredited(v.height,v.voter) && this.voteSigOk(v,this.prev_members)); if(lt.length && this.lateOk(lt)) b.late_commit=clone(lt); }
      const scratch=clone(this.st);
      let bytes=0;
      for(const [id,c] of this.mempool){ if(b.cmds.length>=this.cfg.max_cmds) break; const cb=cmdBytes(c); if(!process.env.NO_SIZE_LIMIT && bytes+cb>MAX_BLOCK_BYTES) continue; if(apply(scratch,c,this.H()).ok){ b.cmds.push(c); bytes+=cb; } }
      for(const m of Object.keys(this.st.members).sort()){ if(m===this.cfg.id||b.cmds.length>=this.cfg.max_cmds||this.aliveByMe(m)) continue; const e={type:"evict_member",body:{id:m},signer:"",sig:""}; if(apply(scratch,e,this.H()).ok){ b.cmds.push(e); break; } }
      if(this.byz_block) this.byz_block(b);            // for tests — a lying proposer
      b.hash=blockHash(b); }
    this.pending_propose=false;
    const pkey=this.H()+"|"+this.round+"|0";
    if(!process.env.NO_PROP_WAL && pkey in this.signed && this.signed[pkey]!==b.hash) return;   // NO_PROP_WAL=1 — control (without this rule, does an honest proposer get banned)
    const p={height:this.H(),round:this.round,pol_round:pol,block:b,proposer:this.cfg.id,sig:""}; p.sig=this.cfg.sign(propMsg(p,this.st.chain_id));
    if(!p.sig) return;
    this.signed[pkey]=b.hash; this.saveWalProp(p); this.saveWal();
    const pol_votes = pol>=0 && this.pv[pol] ? Object.values(this.pv[pol]).filter(v=>v.block===b.hash) : [];
    this.out.push({t:"proposal",p,pol:pol_votes}); this.onProposal(p); }
  vote(type,block){ if(!isMember(this.st,this.cfg.id)) return; if(this.guard) return;
    const k=this.H()+"|"+this.round+"|"+type;
    if(k in this.signed && this.signed[k]!==block) return;
    const v={type,height:this.H(),round:this.round,block,voter:this.cfg.id,sig:""}; v.sig=this.cfg.sign(voteMsg(v,this.st.chain_id));
    if(!v.sig) return;
    if(block){ const p=this.props[this.round]; if(p && p.block.hash===block) this.saveWalProp(p); }
    this.signed[k]=block; this.saveWal();
    this.out.push({t:"vote",v}); this.onVote(v); }
  onVote(v){
    if(v.block!=="" && !hex64(v.block)) return; if(typeof v.voter!=="string" || v.voter.length>64) return;
    // liveness — even a late vote for a past height is signed evidence that the member is alive (votes from distant edges always arrive late).
    //   The value recorded is the vote's height — resending an old vote doesn't make it newer (meshbft.h onVote)
    if(!process.env.NO_LATE_ALIVE && Number.isInteger(v.height) && v.height<=this.H()+2 && v.height+this.st.params.evict_after>=this.H()
       && (v.type===PREVOTE||v.type===PRECOMMIT) && ((this.alive=this.alive||{})[v.voter]||0)<v.height && this.voteSigOk(v,this.st.members)) this.alive[v.voter]=v.height;
    if(v.height===this.st.height && this.st.height>0 && v.type===PRECOMMIT && v.block===this.st.last_hash){
      if(this.last_commit.some(x=>x.voter===v.voter)) return; if(this.voteSigOk(v,this.prev_members)){ this.last_commit.push(v); this.news++; (this.alive=this.alive||{})[v.voter]=this.st.height; } return; }
    if(!process.env.NO_LATE && v.type===PRECOMMIT && Number.isInteger(v.height) && v.height>=1 && v.height<=this.st.height-1 && v.height>=this.st.height-this.lateWin()){
      this.late=this.late||[]; const c=this.cert(v.height);
      if(c && v.block===c.block.hash && !this.late.some(x=>x.voter===v.voter&&x.height===v.height) && !this.lateCredited(v.height,v.voter) && this.voteSigOk(v,this.prev_members)){ this.late.push(v); this.news++; }
      return; }
    if(v.height!==this.H()){ if(v.height>this.H()){ if(v.height<=this.H()+2){ const a=(this.fvotes[v.height]=this.fvotes[v.height]||[]); if(a.length<2000 && this.voteSigOk(v,this.st.members)){ a.push(v); this.news++; this.last_ahead_ms=this.now; } } this.requestSync(); } return; }
    if(v.round<0||(v.type!==PREVOTE&&v.type!==PRECOMMIT)) return;
    if(v.round>this.round+this.cfg.max_round_ahead) return;
    if(!this.voteSigOk(v,this.st.members)) return;
    (this.alive=this.alive||{})[v.voter]=this.H();
    const book=v.type===PREVOTE?(this.pv[v.round]=this.pv[v.round]||{}):(this.pc[v.round]=this.pc[v.round]||{});
    const old=book[v.voter];
    if(old){ if(old.block!==v.block && !this.equivocators.has(v.voter)){ this.equivocators.add(v.voter);
        const a=old.sig<v.sig?old:v, b=old.sig<v.sig?v:old;
        const e={type:"evidence",body:{a:clone(a),b:clone(b)},signer:"",sig:""};
        if(this.admit(e,true)==="") this.out.push({t:"tx",cmd:e,revive:true}); }
      return; }
    book[v.voter]=v; this.news++; }
  count(book,r,blk){ const b=book[r]; if(!b) return 0; let n=0; for(const k in b) if(b[k].block===blk) n++; return n; }
  countAny(book,r){ const b=book[r]; return b?Object.keys(b).length:0; }
  proposeTimeout(r){ let t=this.cfg.propose_timeout_ms+r*this.cfg.round_step_ms; if(r===0&&this.mempool.size===0) t+=this.cfg.idle_block_ms; return t; }
  // drop proposals, votes and blocks from old rounds (meshbft.h pruneRounds)
  pruneRounds(){ const cut=this.round-this.cfg.keep_rounds; if(cut<=0) return;
    const pol=new Set(); for(const r of Object.keys(this.props).map(Number)) if(r>=cut && this.props[r].pol_round>=0) pol.add(this.props[r].pol_round);
    const old=r=> r<cut && r!==this.valid_round && r!==this.locked_round && !pol.has(r);
    for(const bk of [this.props,this.pv,this.pc]) for(const r of Object.keys(bk).map(Number)) if(old(r)) delete bk[r];
    if(this.db.walprops) for(const r of Object.keys(this.db.walprops).map(Number)) if(old(r)) delete this.db.walprops[r];
    for(const k of Object.keys(this.signed)){ const [h,r]=k.split("|").map(Number); if(h===this.H() && old(r)) delete this.signed[k]; }
    const live=new Set([this.valid,this.locked]); for(const r in this.props) live.add(this.props[r].block.hash);
    for(const h of Object.keys(this.blocks)) if(!live.has(h)) delete this.blocks[h]; }
  startRound(r){ this.round=r; this.step=0; this.pruneRounds(); this.pv_timer=this.pc_timer=this.lock_done=false; this.timer=1; this.deadline=this.now+this.proposeTimeout(r);
    this.pending_propose=this.proposer(this.H(),r)===this.cfg.id; this.saveWal(); }
  process(){ for(let g=0;g<16;g++) if(!this.processOnce()) break; }
  processOnce(){ const q=quorum(this.st);
    for(const r of Object.keys(this.pc).map(Number).sort((a,b)=>a-b)){ const book=this.pc[r]; const tally={};
      for(const k in book) if(book[k].block) tally[book[k].block]=(tally[book[k].block]||0)+1;
      for(const h of Object.keys(tally).sort()){ if(tally[h]<q) continue; const b=this.blocks[h]; if(!b){ this.requestSync(); continue; }
        const votes=Object.keys(book).sort().map(k=>book[k]).filter(v=>v.block===h); this.guard=false; this.commit(clone(b),votes); return true; } }
    { const seen={}; for(const bk of [this.pv,this.pc]) for(const r of Object.keys(bk).map(Number)) if(r>this.round){ seen[r]=seen[r]||new Set(); for(const k in bk[r]) seen[r].add(k); }
      for(const r of Object.keys(seen).map(Number).sort((a,b)=>a-b)) if(seen[r].size>=fPlusOne(this.st)){ this.startRound(r); return true; } }
    if(this.step===0){ const p=this.props[this.round];
      if(p){ const v=p.block.hash, ok=!!this.blocks[v];
        if(p.pol_round<0){ this.vote(PREVOTE, ok&&(this.locked_round<0||this.locked===v)&&!this.censors(p.block)&&!this.wrongEvict(p.block)&&!this.omitsKnown(p.block)?v:""); this.step=1; return true; }
        if(p.pol_round<this.round && this.count(this.pv,p.pol_round,v)>=q){ this.vote(PREVOTE, ok&&(this.locked_round<=p.pol_round||this.locked===v)?v:""); this.step=1; return true; } } }
    if(this.step===1 && !this.pv_timer && this.countAny(this.pv,this.round)>=q){ this.pv_timer=true; this.timer=2; this.deadline=this.now+this.cfg.vote_timeout_ms+this.round*this.cfg.round_step_ms; return true; }
    { const p=this.props[this.round];
      if(!this.lock_done && this.step>=1 && p){ const v=p.block.hash;
        if(this.blocks[v] && this.count(this.pv,this.round,v)>=q){ this.lock_done=true;
          if(this.step===1){ this.locked=v; this.locked_round=this.round; this.vote(PRECOMMIT,v); this.step=2; }
          this.valid=v; this.valid_round=this.round; this.saveWal(); return true; } } }
    if(this.step===1 && this.count(this.pv,this.round,"")>=q){ this.vote(PRECOMMIT,""); this.step=2; return true; }
    if(!this.pc_timer && this.countAny(this.pc,this.round)>=q){ this.pc_timer=true; this.timer=3; this.deadline=this.now+this.cfg.vote_timeout_ms+this.round*this.cfg.round_step_ms; return true; }
    return false; }
  commit(b,votes){ this.prev_members=clone(this.st.members); const nh=this.H();
    { const inb=new Set(b.last_commit.map(v=>v.voter)); this.omit=this.omit||{};       // who was left out — whose votes I was holding
      for(const v of this.last_commit){ if(inb.has(v.voter)) delete this.omit[v.voter]; else this.omit[v.voter]=(this.omit[v.voter]||0)+1; } }
    for(const v of b.last_commit) if(isMember(this.st,v.voter) && (this.st.last_active[v.voter]||0)<nh-1) this.st.last_active[v.voter]=nh-1;
    if(isMember(this.st,b.proposer)) this.st.last_active[b.proposer]=nh;
    if(!this.st.work) this.st.work={};
    for(const v of b.last_commit) if(isMember(this.st,v.voter)) this.st.work[v.voter]=(this.st.work[v.voter]||0)+1;   // basis for the operator share — precommit signatures
    for(const v of (b.late_commit||[])) if(isMember(this.st,v.voter)){ this.st.work[v.voter]=(this.st.work[v.voter]||0)+1;   // late-arriving precommits too
      if(!process.env.NO_LATE_ALIVE && (this.st.last_active[v.voter]||0)<v.height) this.st.last_active[v.voter]=v.height; }   // the activity record too (that vote's height)
    { const inb=new Set(b.last_commit.map(v=>v.voter)), used=new Set((b.late_commit||[]).map(v=>v.height+"|"+v.voter));
      const keep=(this.late||[]).filter(v=>!used.has(v.height+"|"+v.voter) && v.height>=nh-this.lateWin());
      this.late=keep.concat(this.last_commit.filter(v=>!inb.has(v.voter)).map(clone)); }   // late votes not yet included + previous-height votes this block left out → candidates for the next block
    const forged=new Set();                             // copies with bad signatures — not that ID's result (the real one stays in the mempool)
    for(const c of b.cmds){ const o=apply(this.st,c,nh);
      if(!process.env.NO_CMD_SIG_CHECK && !o.ok && (o.error==="BAD_USER_SIGNATURE"||o.error==="BAD_HUB_SIGNATURE"||o.error==="BAD_RECOVERY_SIGNATURE")){ forged.add(cmdId(c)); continue; }
      this.receipts[cmdId(c)]=o;
      if(o.ok){ const bd=c.body||{};                    // changed leaves — same rule as the touch in meshledger.h apply()
        for(const f of ["from","to","account"]) if(typeof bd[f]==="string") this.chg.add("a:"+bd[f]);
        if(typeof bd.ref==="string") this.chg.add("r:"+bd.ref);
        for(const a of ["@fee_revenue","@bank","@gold_issuance","@gold_burned"]) this.chg.add("a:"+a);
        if(c.type==="fee_payout") for(const a of Object.values(this.st.payout||{})) this.chg.add("a:"+a); } }
    this.st.height=nh; this.st.last_hash=b.hash; this.st.last_proposer=b.proposer;
    const cert={block:b,precommits:votes}; this.certs[nh]=cert; this.db.blocks[nh]=clone(cert);
    this.last_commit=clone(votes);
    // commands that failed within the block but **can still succeed** (nonces included in flipped order, etc.) — not recorded as results; they stay in the mempool.
    //   An honest proposer only includes what executes. Without this a lying proposer could commit valid commands as "refused" (meshbft.h commit)
    const retry=[];
    for(const c of b.cmds){ const id=cmdId(c); if(forged.has(id)) continue;
      const r=this.receipts[id];
      if(!process.env.NO_KEEP_FAILED && r && !r.ok && c.type!=="evict_member" && !this.dead(c)){ delete this.receipts[id]; retry.push(c); continue; }
      this.dropFromMempool(id); }
    for(const c of retry) if(!this.mempool.has(cmdId(c))) this.admit(c,false);
    { const gone=[];
      for(const [id,c] of this.mempool){ const why=this.dead(c); if(why){ this.receipts[id]={ok:false,error:"DROPPED_"+why}; gone.push(id); continue; }
        const at=this.mempool_at.get(id); if(at===undefined||at<=0){ this.mempool_at.set(id,this.now); continue; }
        if(this.now-at>this.cfg.mempool_ttl_ms && !check(this.st,c,this.H()).ok){ this.receipts[id]={ok:false,error:"DROPPED_EXPIRED"}; gone.push(id); } }
      for(const id of gone) this.dropFromMempool(id); }
    this.props={}; this.blocks={}; this.pv={}; this.pc={}; this.locked=""; this.locked_round=-1; this.valid=""; this.valid_round=-1;
    for(const k of Object.keys(this.signed)) if(parseInt(k)<=nh) delete this.signed[k];
    this.last_commit_ms=this.now; this.saveState(); this.db.walprops={}; this.startRound(0);   // clear the proposal records **after** saving state
    for(const k of Object.keys(this.fprops)) if(+k<this.H()) delete this.fprops[k]; for(const k of Object.keys(this.fvotes)) if(+k<this.H()) delete this.fvotes[k];
    for(const k of Object.keys(this.future)) if(+k<this.H()){ delete this.future[k]; delete this.future_score[k]; }
    const fp=this.fprops[this.H()]||[], fv=this.fvotes[this.H()]||[]; delete this.fprops[this.H()]; delete this.fvotes[this.H()];
    for(const p of fp) this.onProposal(p); for(const v of fv) this.onVote(v);
    const f=this.takeFuture(this.H()); if(f) this.onCert(f); }
  certScore(c){ const n=Object.keys(this.st.members).length;
    if(c.block.cmds.length>this.cfg.max_cmds||c.precommits.length>n*4+16) return -1;
    if(c.block.hash!==blockHash(c.block)) return -1;
    const v=new Set(); for(const x of c.precommits) if(x.type===PRECOMMIT&&x.height===c.block.height&&x.block===c.block.hash&&!v.has(x.voter)&&this.voteSigOk(x,this.st.members)) v.add(x.voter);
    return v.size; }
  bufferCert(c,score){ const h=c.block.height; if(score<1||h>this.H()+64) return;
    if(this.future_score[h]!==undefined && this.future_score[h]>=score) return;
    this.future[h]=c; this.future_score[h]=score; this.last_ahead_ms=this.now;
    let ks=Object.keys(this.future).map(Number).sort((a,b)=>a-b); while(ks.length>64){ const last=ks.pop(); delete this.future[last]; delete this.future_score[last]; } }
  takeFuture(h){ const f=this.future[h]; if(!f) return null; delete this.future[h]; delete this.future_score[h]; return f; }
  onCert(c){ const h=c.block.height; if(h<=this.st.height) return;
    if(h>this.H()){ this.bufferCert(c,this.certScore(c)); this.requestSync(); return; }
    const n=Object.keys(this.st.members).length;
    if(c.block.cmds.length>this.cfg.max_cmds||c.precommits.length>n*4+16) return;
    const voters=new Set(), good=[];
    for(const v of c.precommits){ if(v.type!==PRECOMMIT||v.height!==h||v.block!==c.block.hash) continue; if(voters.has(v.voter)||!this.voteSigOk(v,this.st.members)) continue; voters.add(v.voter); good.push(v); }
    if(voters.size<quorum(this.st)){ if(c.block.hash===blockHash(c.block)) this.bufferCert(c,voters.size); return; }
    this.last_ahead_ms=this.now;
    if(!this.validBlock(c.block)) return;
    this.commit(clone(c.block),good); }
  onStatus(t){ if(t>this.st.height) this.requestSync(); }
  requestSync(){ if(this.now-this.last_sync_req<500) return; this.last_sync_req=this.now; this.out.push({t:"sync_req",from:this.H(),by:this.cfg.id,at:this.now}); }
  onSyncReq(from, re){ if(!from||from>this.st.height) return;
    if(this.sync_refill_at===0) this.sync_refill_at=this.now;
    this.sync_tokens=Math.min(this.cfg.sync_certs_per_s*2, this.sync_tokens+(this.now-this.sync_refill_at)*this.cfg.sync_certs_per_s/1000); this.sync_refill_at=this.now;
    for(let h=from; h<=this.st.height && h<from+20; h++){ if(this.sync_tokens<1) break;
      if(this.reconfigs[h-1]) this.out.push(this.reconfigs[h-1]); const c=this.cert(h); if(!c) break; this.out.push({t:"cert",c:clone(c),re}); this.sync_tokens-=1; } }
  onReconfig(m){ const h=m.height; if(h!==this.st.height) return; if(!m.members||!Object.keys(m.members).length) return;
    if(!hex64(this.st.hub_key)||!verifyMsg(reconfigMsg(h,m.state_hash,m.members),m.sig,this.st.hub_key)) return;
    if(m.state_hash!==stateRoot(this.st)) return;
    const stalled=this.now-this.last_commit_ms>=this.cfg.stall_ms;
    const nm={}; for(const k in m.members) if(hex64(m.members[k]) && !isBanned(this.st,k,m.members[k])) nm[k]=m.members[k];
    let evid=false; const fc=this.future[this.H()];
    if(fc){ const vs=new Set(); for(const x of fc.precommits) if(x.type===PRECOMMIT&&x.height===this.H()&&x.block===fc.block.hash&&this.voteSigOk(x,nm)) vs.add(x.voter);
      evid=Object.keys(nm).length>0 && vs.size>=quorumOf(Object.keys(nm).length); }
    if(!stalled&&!evid) return;
    if(!Object.keys(nm).length) return;
    this.st.members=nm;
    for(const k in this.st.members) this.st.last_active[k]=this.st.height;
    this.reconfigs[h]=m; this.news++; this.props={}; this.blocks={}; this.pv={}; this.pc={}; this.saveState(); this.out.push(m); this.startRound(this.round+1);
    const f=this.takeFuture(this.H()); if(f) this.onCert(f); }
  rebroadcast(){ const p=this.props[this.round];
    if(p) this.out.push({t:"proposal",p,pol:(p.pol_round>=0&&this.pv[p.pol_round])?Object.values(this.pv[p.pol_round]).filter(v=>v.block===p.block.hash):[],rb:this.now});
    for(const bk of [this.pv,this.pc]) for(const r of Object.keys(bk).map(Number)){ if(r<this.round-30) continue; const b=bk[r]; if(!b) continue;
      for(const k of Object.keys(b)) if(k===this.cfg.id || r>=this.round-1) this.out.push({t:"vote",v:b[k],rb:this.now}); }
    if(this.valid_round>=0 && this.pv[this.valid_round]) for(const v of Object.values(this.pv[this.valid_round])) if(v.block===this.valid) this.out.push({t:"vote",v,rb:this.now});
    const all=[...this.mempool.values()], total=all.length; this.rb_cursor=this.rb_cursor||0;
    for(let i=0;i<total&&i<50;i++) this.out.push({t:"tx",cmd:all[(this.rb_cursor+i)%total],rb:this.now});
    this.rb_cursor = (total>50 && !process.env.NO_RB_ROTATE) ? (this.rb_cursor+50)%total : 0; }   // NO_RB_ROTATE=1 — control (always just the first 50)
}

// ── harness (the Sim in meshbfttest.cpp) ──
let seed=12345;
const rnd=()=>{ seed=(seed*1103515245+12345)%2147483648; return seed/2147483648; };
const setSeed=s=>{ seed=s; };

class Sim {
  constructor(ids){ this.ids=ids||["hub","e1","e2","e3","e4"]; this.n=this.ids.length; this.keys=this.ids.map(()=>genKey()); this.dbs=this.ids.map(()=>({blocks:{}}));
    this.nodes=[]; this.down=Array(this.n).fill(false); this.cut=new Set(); this.seen=this.ids.map(()=>new Set()); this.q=[]; this.now=0; this.drop=0; this.tap=null; }
  lk(a,b){ return a<b?a+"-"+b:b+"-"+a; }
  linked(a,b){ return a!==b && !this.cut.has(this.lk(a,b)); }
  cutLink(a,b){ this.cut.add(this.lk(a,b)); } isolate(i){ for(let j=0;j<this.n;j++) if(j!==i) this.cutLink(i,j); } heal(){ this.cut.clear(); }
  boot(i){ const priv=this.keys[i].priv; this.nodes[i]=new Node(Object.assign({},this.base,{id:this.ids[i],sign:m=>signMsg(m,priv)}),this.genesis,this.dbs[i]); }
  send(from,m){ const s=JSON.stringify(m); this.seen[from].add(sha(s)); for(let j=0;j<this.n;j++) if(j!==from&&this.linked(from,j)) this.q.push({from,to:j,s,at:this.now+(this.lat?this.lat(from,j):5)}); }
  collect(i){ for(const m of this.nodes[i].takeOutbox()){ if(this.tap) this.tap(i,m); this.send(i,m); } }
  // C++ Sim::inject — relays only what consensus called "new and valid"
  inject(i,m){ if(this.nodes[i].onMessage(m,this.now)) this.send(i,m); this.collect(i); }
  step(dt=10){ this.now+=dt;
    for(let i=0;i<this.n;i++) if(!this.down[i]&&this.nodes[i]){ this.nodes[i].tick(this.now); this.collect(i); }
    const later=[];
    while(this.q.length){ const x=this.q.shift(); if(x.at>this.now){ later.push(x); continue; }
      if(this.down[x.to]||!this.nodes[x.to]||!this.linked(x.from,x.to)) continue;
      if(this.max_msg_bytes && x.s.length>this.max_msg_bytes){ this.too_big=(this.too_big||0)+1; continue; }   // HTTP body limit (the real transport layer is 1MB)
      if(this.mutate) x.s=this.mutate(x.from,x.to,x.s);          // an attacker changing contents in transit (plaintext HTTP)
      if(this.drop>0 && rnd()<this.drop) continue;
      const h=sha(x.s); if(this.seen[x.to].has(h)) continue; this.seen[x.to].add(h);
      const rel=this.nodes[x.to].onMessage(JSON.parse(x.s),this.now); this.collect(x.to);
      if(rel) for(let j=0;j<this.n;j++) if(j!==x.to&&j!==x.from&&this.linked(x.to,j)) this.q.push({from:x.to,to:j,s:x.s,at:this.now+(this.lat?this.lat(x.to,j):5)}); }
    this.q=later; }
  runUntil(ms,cond){ const end=this.now+ms; while(this.now<end){ this.step(); if(cond()) return true; } return cond(); }
  run(ms){ this.runUntil(ms,()=>false); }
  h(i){ return this.nodes[i].height(); }
  rc(i,id){ return this.nodes[i].receipts[id]; }
  allHave(who,id){ return who.every(i=>!!this.rc(i,id)); }
  sameState(who){ return who.every(i=>stateHash(this.nodes[i].st)===stateHash(this.nodes[who[0]].st)); }
  proposerOf(i,id){ for(let k=1;k<=this.h(i);k++){ const c=this.nodes[i].cert(k); if(c && c.block.cmds.some(x=>cmdId(x)===id)) return c.block.proposer; } return ""; }
  noFork(){ let mx=0; for(const nd of this.nodes) if(nd) mx=Math.max(mx,nd.height());
    for(let k=1;k<=mx;k++){ let seen=""; for(const nd of this.nodes){ if(!nd||nd.height()<k) continue; const hh=nd.cert(k).block.hash; if(!seen) seen=hh; else if(hh!==seen) return false; } } return true; }
}
function transfer(from,to,amt,nonce,priv,chain){ const c={type:"transfer",signer:from,body:{from,to,amount:amt,nonce},sig:""}; if(chain) c.body.chain=chain; c.sig=signMsg(cmdPayload(c),priv); return c; }

module.exports = { MAX_CMD_BYTES, MAX_BLOCK_BYTES, cmdBytes, MAX_AMOUNT, circulating, effBurnBps, mintRoom, withdrawAuthMsg, sha, ZERO, hex64, dump, genKey, signMsg, verifyMsg, validId, clone, cmdPayload, cmdId, voteMsg, newState, balance, isMember, quorum, fPlusOne,
  stateHash, stateRoot, check, apply, PREVOTE, PRECOMMIT, blockHash, propMsg, reconfigMsg, Node, Sim, transfer, rnd, setSeed };
