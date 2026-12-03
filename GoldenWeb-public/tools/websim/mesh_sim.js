// JS version of the meshbfttest.cpp scenarios — the consensus core is mesh_core.js (a 1:1 port of meshledger.h + meshbft.h v65).
"use strict";
const { sha, genKey, signMsg, clone, cmdPayload, cmdId, voteMsg, newState, balance, isMember, stateHash, stateRoot,
        PREVOTE, PRECOMMIT, blockHash, reconfigMsg, Node, Sim, transfer, check, apply, withdrawAuthMsg, circulating, effBurnBps, mintRoom, MAX_AMOUNT, cmdBytes, MAX_BLOCK_BYTES } = require("./mesh_core.js");
let PASS=0, FAIL=0;
const CHECK=(c,m)=>{ if(c){PASS++; console.log("  ✓ "+m);} else {FAIL++; console.log("  ✗ FAIL "+m);} };
const sec=s=>console.log("\n── "+s+" ──");
const S=new Sim(); const alice=genKey(), bob=genKey();
const g=newState(); g.hub_id="hub"; g.hub_key=S.keys[0].pub; g.last_proposer="hub";
S.ids.forEach((id,i)=>g.members[id]=S.keys[i].pub); g.params.evict_after=12; g.params.hub_probe_every=5;
g.keys.alice=alice.pub; g.keys.bob=bob.pub; g.bal.alice={USD:100000}; g.bal["@bank"]={USD:-100000};
S.genesis=g;
S.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:3000,min_block_gap_ms:30,max_cmds:500,max_mempool:20000};
for(let i=0;i<5;i++) S.boot(i);
const all=[0,1,2,3,4], edges=[1,2,3,4]; let nonce=0;

sec("1. Normal operation — the hub orders transactions");
S.run(2000);
CHECK(S.h(0)>0 && all.every(i=>S.h(i)===S.h(0)) && S.sameState(all), "empty blocks keep liveness — same height and state (h="+S.h(0)+")");
{ const t=transfer("alice","bob",1000,++nonce,alice.priv); S.nodes[1].submit(t); S.collect(1);
  S.runUntil(5000,()=>S.allHave(all,cmdId(t)));
  CHECK(S.allHave(all,cmdId(t)) && S.rc(3,cmdId(t)).ok && S.sameState(all), "a transfer entering at e1 commits on every node");
  CHECK(S.proposerOf(0,cmdId(t))==="hub", "the hub made that block ("+S.proposerOf(0,cmdId(t))+")"); }

sec("2. The hub dies");
{ S.down[0]=true; const t=transfer("alice","bob",500,++nonce,alice.priv); S.nodes[2].submit(t); S.collect(2);
  const t0=S.now; S.runUntil(10000,()=>S.allHave(edges,cmdId(t)));
  CHECK(S.allHave(edges,cmdId(t)) && S.rc(1,cmdId(t)).ok, "4 edges commit without the hub ("+(S.now-t0)+"ms)");
  CHECK(S.proposerOf(1,cmdId(t))!=="hub" && S.proposerOf(1,cmdId(t))!=="", "an edge proposed it ("+S.proposerOf(1,cmdId(t))+")");
  CHECK(S.sameState(edges), "edge states identical"); }

sec("3. The hub returns");
{ S.down[0]=false; S.runUntil(8000,()=>S.h(0)===S.h(1));
  CHECK(S.h(0)===S.h(1) && S.sameState(all), "the hub caught up");
  const back=S.h(0); const t=transfer("alice","bob",100,++nonce,alice.priv); S.nodes[3].submit(t); S.collect(3);
  const led=S.runUntil(15000,()=>{ for(let k=back+1;k<=S.h(1);k++) if(S.nodes[1].cert(k).block.proposer==="hub") return true; return false; });
  CHECK(led && S.allHave(all,cmdId(t)), "the hub leads again"); }

sec("3b. The hub is cut off long enough to be evicted, then returns");
{ S.down[0]=true;
  S.runUntil(30000,()=>!isMember(S.nodes[1].st,"hub"));
  CHECK(!isMember(S.nodes[1].st,"hub"), "edges remove the hub from membership after evict_after (and keep committing meanwhile)");
  S.down[0]=false; let lastTry=-1e9;
  const rejoin=()=>{ // same as the hub server's rejoin loop
    if(!isMember(S.nodes[0].st,"hub") && S.now-lastTry>=1500){ lastTry=S.now;
      const c={type:"add_member",signer:"hub",body:{id:"hub",pubkey:S.keys[0].pub,ref:"rejoin:"+S.now},sig:""}; c.sig=signMsg(cmdPayload(c),S.keys[0].priv);
      S.nodes[0].submit(c); S.collect(0); } };
  const back=S.h(1);
  const ok=S.runUntil(30000,()=>{ rejoin(); if(!isMember(S.nodes[1].st,"hub")) return false;
    for(let k=back+1;k<=S.h(1);k++) if(S.nodes[1].cert(k).block.proposer==="hub") return true; return false; });
  CHECK(ok && S.sameState(all), "the returning hub rejoins by itself and leads blocks again"); }

sec("4. Double spend");
{ const k=++nonce; const a=transfer("alice","bob",100,k,alice.priv), b=transfer("alice","carol",100,k,alice.priv);
  S.nodes[1].submit(a); S.collect(1); S.nodes[4].submit(b); S.collect(4);
  S.runUntil(10000,()=>S.allHave(all,cmdId(a))&&S.allHave(all,cmdId(b)));
  const oa=S.rc(0,cmdId(a))||{ok:false,error:"none"}, ob=S.rc(0,cmdId(b))||{ok:false,error:"none"};
  CHECK(oa.ok!==ob.ok && (oa.ok?ob:oa).error==="DROPPED_BAD_NONCE", "only one succeeds, the loser gets "+(oa.ok?ob:oa).error);
  CHECK(S.sameState(all), "all nodes reach the same conclusion"); }

sec("5. Forgery");
{ const f=transfer("alice","e1",10,++nonce,S.keys[1].priv); const why=S.nodes[1].submit(f); S.collect(1);
  CHECK(why==="BAD_USER_SIGNATURE", "rejected by the mempool ("+why+")"); S.run(1500);
  CHECK(!all.some(i=>S.rc(i,cmdId(f))), "not committed"); nonce--; }

sec("6. Web detour");
{ S.cutLink(1,0); S.cutLink(1,2); S.cutLink(1,3); const t=transfer("alice","bob",10,++nonce,alice.priv); S.nodes[1].submit(t); S.collect(1);
  S.runUntil(10000,()=>S.allHave(all,cmdId(t))); CHECK(S.allHave(all,cmdId(t)) && S.sameState(all), "e1→e4→the rest"); S.heal(); }

sec("7. Partition");
{ S.isolate(4); const t=transfer("alice","bob",10,++nonce,alice.priv); S.nodes[0].submit(t); S.collect(0); const maj=[0,1,2,3];
  S.runUntil(10000,()=>S.allHave(maj,cmdId(t))); CHECK(S.allHave(maj,cmdId(t)), "the 4/5 side commits");
  CHECK(S.h(4)<S.h(0), "isolated e4 stops ("+S.h(4)+" < "+S.h(0)+")");
  const t2=transfer("alice","bob",10,++nonce,alice.priv); S.nodes[4].submit(t2); S.collect(4); S.run(1000);
  CHECK(S.nodes[4].mempool.size>0 && !S.rc(4,cmdId(t2)), "e4 keeps the request");
  S.heal(); S.runUntil(15000,()=>S.h(4)===S.h(0)&&S.allHave(all,cmdId(t2)));
  CHECK(S.allHave(all,cmdId(t2)), "after rejoining, the kept request commits"); CHECK(S.h(4)===S.h(0)&&S.sameState(all), "e4 caught up"); }

sec("8. 20% message loss");
{ S.drop=0.2; const ts=[]; for(let i=0;i<3;i++){ const t=transfer("alice","bob",5,++nonce,alice.priv); ts.push(t); S.nodes[1+i].submit(t); S.collect(1+i); }
  const t0=S.now; const ok=S.runUntil(30000,()=>ts.every(t=>S.allHave(all,cmdId(t)))); S.drop=0; CHECK(ok, "all three commit ("+(S.now-t0)+"ms)"); }

sec("9. Restart");
{ S.nodes[2]=null; S.down[2]=true; S.run(1500); S.boot(2); S.down[2]=false;
  S.runUntil(10000,()=>S.h(2)===S.h(0)); CHECK(S.h(2)===S.h(0), "e2 caught up"); CHECK(S.sameState(all), "states match"); }

sec("10. Gradual attrition");
{ S.down[4]=true; S.runUntil(30000,()=>!isMember(S.nodes[0].st,"e4"));
  CHECK(!isMember(S.nodes[0].st,"e4") && Object.keys(S.nodes[0].st.members).length===4, "e4 removed");
  const h1=S.h(0); S.run(3000); CHECK(S.h(0)>h1, "continues with 4 members");
  S.down[3]=true; S.runUntil(30000,()=>!isMember(S.nodes[0].st,"e3"));
  CHECK(Object.keys(S.nodes[0].st.members).length===3, "e3 removed — 3 members");
  S.down[2]=true; S.run(1000); const stuck=S.h(0); S.run(3000); CHECK(S.h(0)===stuck, "quorum lost → stops");
  const mem={hub:S.keys[0].pub, e1:S.keys[1].pub}; const hs=stateHash(S.nodes[0].st);
  const m={t:"reconfig",height:S.h(0),state_hash:hs,members:mem,sig:signMsg(reconfigMsg(S.h(0),hs,mem),S.keys[0].priv)};
  S.inject(0,m); S.runUntil(10000,()=>S.h(0)>stuck&&S.h(1)===S.h(0));
  CHECK(S.h(0)>stuck && S.h(1)===S.h(0), "after hub reconfiguration, hub and e1 continue"); }

sec("11. Invariants · GOLD");
{ const mint={type:"mint_gold",signer:"hub",body:{account:"alice",amount:100000,ref:"MINT-1"},sig:""}; mint.sig=signMsg(cmdPayload(mint),S.keys[0].priv);
  S.nodes[1].submit(mint); S.collect(1); S.runUntil(10000,()=>S.allHave([0,1],cmdId(mint)));
  const st=S.nodes[1].st; CHECK(balance(st,"alice","GOLD")===99000 && st.gold_burned===1000, "1% burned");
  const sums={}; for(const a in st.bal) for(const k in st.bal[a]) sums[k]=(sums[k]||0)+st.bal[a][k];
  CHECK(sums.USD===0 && sums.GOLD===0, "sum is 0"); }

sec("12. Safety");
CHECK(S.noFork(), "no fork");
CHECK(S.nodes.every(nd=>!nd||nd.equivocators.size===0), "no double voting");

// ═══ v61–v65 (meshbfttest.cpp sections 14–18) ═══
sec("14. Mempool defenses — per-signer limit · far nonce · expiry");
{ const cur=S.nodes[1].st.nonces.alice||0;
  const wFar=S.nodes[1].submit(transfer("alice","bob",1,cur+65,alice.priv));
  let acc=0; for(let k=cur+2;k<=cur+64;k++) if(S.nodes[1].submit(transfer("alice","bob",1,k,alice.priv))==="") acc++;
  if(S.nodes[1].submit(transfer("alice","bob",2,cur+2,alice.priv))==="") acc++;
  const wMany=S.nodes[1].submit(transfer("alice","bob",3,cur+2,alice.priv));
  CHECK(wFar==="NONCE_TOO_FAR" && acc===64 && wMany==="TOO_MANY_PENDING", "far nonce rejected ("+wFar+"), up to 64 accepted ("+acc+"), the 65th rejected ("+wMany+")");
  const probe=transfer("alice","bob",1,cur+2,alice.priv); S.collect(1);
  const before=S.h(0);
  S.run(600000+5000);
  const o=S.rc(1,cmdId(probe)), left=S.nodes[1].mempool.size, left0=S.nodes[0].mempool.size;
  const again=S.nodes[1].submit(probe);
  CHECK(o && o.error==="DROPPED_EXPIRED" && left===0 && left0===0 && again==="" && S.h(0)>before+100,
        "expired → DROPPED_EXPIRED, both mempools emptied ("+left+","+left0+"), direct resubmission accepted, commits continued meanwhile (+"+(S.h(0)-before)+")");
  // does the revived request reach the hub (proposer) — the revive original has to spread
  S.collect(1); S.run(500);
  CHECK(S.nodes[0].mempool.has(cmdId(probe)), "the resubmitted original (revive) also re-enters the hub that recorded the expiry");
  S.run(1000); }

sec("15. Unauthenticated catch-up input — junk certificates · sync amplification");
{ const h0=S.h(0); const evil=genKey();
  for(let i=1;i<=100;i++){ const b={height:h0+(i===100?1:i),prev:"a".repeat(64),proposer:"hub",ts:i,cmds:[],last_commit:[],app_hash:"b".repeat(64),hash:""}; b.hash=blockHash(b);
    const pcs=["hub","e1","e2","e3"].map(id=>{ const v={type:PRECOMMIT,height:b.height,round:0,block:b.hash,voter:id,sig:""}; v.sig=signMsg(voteMsg(v),evil.priv); return v; });
    S.inject(0,{t:"cert",c:{block:b,precommits:pcs}}); }
  const buffered=Object.keys(S.nodes[0].future).length; const before=S.h(0);
  S.run(3000); S.runUntil(5000,()=>S.h(1)===S.h(0));
  CHECK(buffered===0 && S.h(0)>before && S.h(1)===S.h(0) && S.noFork(), "100 forged certificates — buffered "+buffered+", commits continue, no fork");
  S.collect(0); let certs=0;
  for(let i=0;i<1000;i++){ S.nodes[0].onMessage({t:"sync_req",from:1,by:"x",at:i},S.now); for(const o of S.nodes[0].takeOutbox()) if(o.t==="cert") certs++; }
  CHECK(certs>0 && certs<=220, "1000 sync_req → "+certs+" certificates in reply (limit 220)");
  S.run(2000); }

sec("16. Double-vote evidence — removing a traitor member · banning its key");
{ const mk=(voter,priv,h,r,ch)=>{ const v={type:PREVOTE,height:h,round:r,block:ch.repeat(64),voter,sig:""}; v.sig=signMsg(voteMsg(v),priv); return v; };
  const evil=genKey();
  const fake={type:"evidence",signer:"",body:{a:mk("e1",evil.priv,S.h(0),0,"c"),b:mk("e1",evil.priv,S.h(0),0,"d")},sig:""};
  const wFake=S.nodes[0].submit(fake);
  const H=S.h(0)+1, r=S.nodes[0].round;
  for(const ch of ["c","d"]) S.inject(0,{t:"vote",v:mk("e1",S.keys[1].priv,H,r,ch)});
  const pk=S.keys[1].pub;
  S.runUntil(20000,()=>!isMember(S.nodes[0].st,"e1") && !isMember(S.nodes[1].st,"e1"));
  const hb=S.h(0); S.run(3000);
  CHECK(wFake==="BAD_SIGNATURE" && !isMember(S.nodes[0].st,"e1") && S.nodes[0].st.banned[pk] && S.nodes[1].st.banned[pk] && S.h(0)>hb && S.noFork(),
        "forged evidence rejected ("+wFake+"), real evidence removes and bans e1 → hub continues alone (members "+Object.keys(S.nodes[0].st.members).length+")");
  const add={type:"add_member",signer:"hub",body:{id:"e1",pubkey:pk,ref:"readd:"+S.now},sig:""}; add.sig=signMsg(cmdPayload(add),S.keys[0].priv);
  const wAdd=S.nodes[0].submit(add);
  CHECK(wAdd==="BANNED" && !isMember(S.nodes[0].st,"e1"), "rejoin with a banned key rejected ("+wAdd+")");
  // banning only the key lets it make a new consensus key and come right back — the identity must be banned too. Only the hub operator's pardon lifts it
  const nk=genKey(); const hubC=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),S.keys[0].priv); return c; };
  const wNew=S.nodes[0].submit(hubC("add_member",{id:"e1",pubkey:nk.pub,ref:"readd2:"+S.now}));
  const wHub=check(S.nodes[0].st,hubC("pardon",{id:"hub",ref:"ph"}),S.h(0)+1).error;
  const par=hubC("pardon",{id:"e1",ref:"pardon:"+S.now}); S.nodes[0].submit(par); S.collect(0);
  S.runUntil(10000,()=>!!S.rc(0,cmdId(par)));
  const add2=hubC("add_member",{id:"e1",pubkey:nk.pub,ref:"readd3:"+S.now}); const wAfter=S.nodes[0].submit(add2);
  const wOld=S.nodes[0].submit(hubC("add_member",{id:"e1",pubkey:pk,ref:"readd4:"+S.now}));
  CHECK(wNew==="BANNED" && wHub==="BAD_ARGS" && S.rc(0,cmdId(par)).ok && wAfter==="" && wOld==="BANNED",
        "same identity rejoining with a new key "+wNew+" · hub pardon "+wHub+" → once the operator pardons e1 the new key is accepted, the old key is still "+wOld);
  S.nodes[0].dropFromMempool(cmdId(add2)); }

sec("17. Signing refused (outside the fence) — no votes, proposals or WAL records; a new node takes over");
{ const kp=genKey(); const g1=newState(); g1.hub_key=kp.pub; g1.members.hub=kp.pub; g1.last_proposer="hub";
  const base={id:"hub",propose_timeout_ms:100,vote_timeout_ms:100,round_step_ms:100,idle_block_ms:50,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:10};
  const db={blocks:{}}; let t=0, signedOut=0;
  const old=new Node(Object.assign({},base,{sign:()=>""}),g1,db);
  for(let i=0;i<200;i++){ t+=20; old.tick(t); for(const o of old.takeOutbox()) if(o.t==="vote"||o.t==="proposal") signedOut++; }
  const walClean=!db.wal||Object.keys(db.wal.signed||{}).length===0; const hF=old.height();
  const fresh=new Node(Object.assign({},base,{sign:m=>signMsg(m,kp.priv)}),g1,db);
  for(let i=0;i<400 && fresh.height()<3;i++){ t+=20; fresh.tick(t); fresh.takeOutbox(); }
  CHECK(signedOut===0 && walClean && hF===0 && fresh.height()>=3, "while refusing: 0 votes/proposals, no WAL records, 0 commits → a new node on the same storage commits (height "+fresh.height()+")"); }

sec("18. Safe start — a node returns with the same key after losing its storage");
{ const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
  T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.params.hub_probe_every=5; T.genesis=tg;
  T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
  for(let i=0;i<4;i++) T.boot(i);
  T.runUntil(20000,()=>T.h(0)>=8 && T.h(3)===T.h(0));
  // control: coming back without safe start, does it sign again at old heights (confirms this test catches the real danger)
  const wipe=(safe)=>{ T.down[3]=true; T.nodes[3]=null; T.dbs[3]={blocks:{}}; T.seen[3]=new Set(); T.run(1000);
    const head=T.h(0); let stale=0;
    T.tap=(from,m)=>{ if(from!==3) return; if(m.t==="vote"&&m.v.height<=head&&!m.rb) stale++; if(m.t==="proposal"&&m.p.height<=head&&!m.rb) stale++; };
    T.base.safe_start_ms=safe; T.boot(3); T.base.safe_start_ms=0; T.down[3]=false; let guarded=false;
    // slow down catch-up — on a real network neighbor responses can be late (cut the path to e3 for 2.5 seconds)
    T.isolate(3); T.run(2500); T.heal();
    T.runUntil(30000,()=>{ if(T.h(3)<head && T.nodes[3].guard) guarded=true; return T.h(3)>=T.h(0) && T.h(3)>head && !T.nodes[3].guard; });
    const again=T.runUntil(20000,()=>T.nodes[0].cert(T.h(0)).block.last_commit.some(v=>v.voter==="e3"));
    T.tap=null; return {stale,guarded,again}; };
  const off=wipe(0), on=wipe(5000);
  const ts=T.nodes[0].st;
  CHECK(off.stale>0, "control (safe start off): returning e3 re-signs "+off.stale+" votes at old heights — evidence that could get it banned");
  CHECK(on.guarded && on.stale===0 && isMember(ts,"e3") && Object.keys(ts.banned).length===0 && on.again && T.noFork(),
        "safe start: "+on.stale+" votes/proposals at old heights while catching up, no ban, votes again once at the tip");
  // fake status and forged certificates can't hold it
  const kp=genKey(), evil=genKey(); const g1=newState(); g1.hub_key=kp.pub; g1.members.hub=kp.pub; g1.last_proposer="hub";
  const solo=new Node({id:"hub",propose_timeout_ms:100,vote_timeout_ms:100,round_step_ms:100,idle_block_ms:50,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:10,safe_start_ms:300,sign:m=>signMsg(m,kp.priv)},g1,{blocks:{}});
  let t=0, hEarly=-1, gEarly=false;
  for(let i=0;i<200;i++){ t+=20; solo.tick(t); solo.onMessage({t:"status",height:999999,from:"x",at:t},t);
    const b={height:solo.height()+5,prev:"a".repeat(64),proposer:"hub",ts:t,cmds:[],last_commit:[],app_hash:"b".repeat(64),hash:""}; b.hash=blockHash(b);
    const v={type:PRECOMMIT,height:b.height,round:0,block:b.hash,voter:"hub",sig:""}; v.sig=signMsg(voteMsg(v),evil.priv);
    solo.onMessage({t:"cert",c:{block:b,precommits:[v]}},t); solo.takeOutbox();
    if(t===200){ hEarly=solo.height(); gEarly=solo.guard; } }
  CHECK(gEarly && hEarly===0 && !solo.guard && solo.height()>=3, "held right after start → released and commits even while fake status and forged certificates keep arriving (height "+solo.height()+")"); }

sec("19. Double proposals — an honest proposer that proposed, died and restarted · a lying proposer");
{ const keys=["hub","e1","e2","e3"].map(()=>genKey()); const g4=newState(); g4.hub_key=keys[0].pub; g4.last_proposer="hub";
  ["hub","e1","e2","e3"].forEach((id,i)=>g4.members[id]=keys[i].pub);
  const base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:50,rebroadcast_ms:1e9,status_ms:1e9,stall_ms:1e9,min_block_gap_ms:10};
  const mk=(id,k,db)=>new Node(Object.assign({},base,{id,sign:m=>signMsg(m,k.priv)}),g4,db);
  const firstProposal=(nd,t0)=>{ let t=t0; for(let i=0;i<20;i++){ t+=20; nd.tick(t); for(const o of nd.takeOutbox()) if(o.t==="proposal"&&!o.rb&&o.p.height===1&&o.p.round===0) return o; } return null; };
  const run=(noWal)=>{ if(noWal) process.env.NO_PROP_WAL="1"; else delete process.env.NO_PROP_WAL;
    const db={blocks:{}}; const p1=firstProposal(mk("hub",keys[0],db),0);          // signs a proposal (records it in the WAL) and dies
    const p2=firstProposal(mk("hub",keys[0],db),1000);                             // restart with the same store — same height and round
    delete process.env.NO_PROP_WAL;
    const obs=mk("e1",keys[1],{blocks:{}}); obs.tick(10); let ev=null;
    for(const p of [p1,p2]) if(p){ obs.onMessage(p,20); for(const o of obs.takeOutbox()) if(o.t==="tx"&&o.cmd.type==="evidence") ev=o.cmd; }
    return {p1,p2,ev}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.p1 && ctl.p2 && ctl.p1.p.block.hash!==ctl.p2.p.block.hash && ctl.ev && check(g4,ctl.ev,1).ok,
        "control (proposal WAL off): the restarted honest proposer proposes a different block in the same slot → ban evidence holds");
  CHECK(real.p1 && !real.p2 && !real.ev, "proposal WAL: never proposes again in a slot it already proposed in — no evidence");
  // a lying proposer — signs two different blocks. A node that sees it builds evidence, and the state machine accepts it. Forgeries refused.
  const mkP=(ts,priv)=>{ const b={height:1,prev:g4.last_hash,proposer:"hub",ts,cmds:[],last_commit:[],app_hash:stateRoot(g4),hash:""}; b.hash=blockHash(b);
    const p={height:1,round:0,pol_round:-1,block:b,proposer:"hub",sig:""}; p.sig=signMsg("GWP1|1|0|-1|"+b.hash+"|hub",priv); return {t:"proposal",p,pol:[]}; };
  const obs=mk("e1",keys[1],{blocks:{}}); obs.tick(10); let ev=null;
  for(const m of [mkP(1,keys[0].priv),mkP(2,keys[0].priv)]){ obs.onMessage(m,20); for(const o of obs.takeOutbox()) if(o.t==="tx"&&o.cmd.type==="evidence") ev=o.cmd; }
  const evil=genKey(); const forged=clone(ev||{body:{a:{},b:{}}}); if(ev){ forged.body.b.sig=signMsg("GWP1|1|0|-1|"+forged.body.b.hash+"|hub",evil.priv); }
  const st2=clone(g4); const applied=ev?apply(st2,ev,1):{ok:false};
  CHECK(ev && ev.body.kind==="proposal" && applied.ok && !isMember(st2,"hub") && st2.banned[keys[0].pub] && check(g4,forged,1).error==="BAD_SIGNATURE",
        "double-proposal evidence → proposer removed and key banned; evidence with a forged signature rejected"); }

sec("20. Censorship resistance — the hub silently leaves out one user's transfers");
{ // a censoring hub: breaks no rules at all. Proposes on time, votes, but doesn't put alice's transfers in its mempool.
  class Censor extends Node { admit(c,fc){ if(c&&c.type==="transfer"&&c.signer==="alice") return ""; return super.admit(c,fc); } }
  const run=(censor_after_ms)=>{
    const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(), bo=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.params.hub_probe_every=5; T.genesis=tg;
    tg.keys.alice=al.pub; tg.keys.bob=bo.pub; tg.bal.alice={USD:100000}; tg.bal.bob={USD:100000}; tg.bal["@bank"]={USD:-200000};
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30,censor_after_ms};
    for(let i=1;i<4;i++) T.boot(i);
    // the hub produces even empty blocks right away (before the edges' proposal timeout) — so it's never caught for being slow
    T.nodes[0]=new Censor(Object.assign({},T.base,{id:"hub",idle_block_ms:40,sign:m=>signMsg(m,T.keys[0].priv)}),tg,T.dbs[0]);
    T.run(1500);
    const ta=transfer("alice","bob",100,1,al.priv), tb=transfer("bob","alice",100,1,bo.priv);
    T.nodes[1].submit(ta); T.collect(1); T.nodes[2].submit(tb); T.collect(2);
    const t0=T.now; const done=T.runUntil(15000,()=>[1,2,3].every(i=>T.rc(i,cmdId(ta))));
    const hubBlocks=()=>{ let n=0; for(let k=1;k<=T.h(1);k++) if(T.nodes[1].cert(k).block.proposer==="hub") n++; return n; };
    const hb=hubBlocks(); T.run(5000);
    return {done, ms:T.now-t0-5000, bobOk:!!(T.rc(1,cmdId(tb))&&T.rc(1,cmdId(tb)).ok), who:T.proposerOf(1,cmdId(ta)), fork:!T.noFork(), hubStillLeads:hubBlocks()>hb, h:T.h(1)}; };
  const off=run(0), on=run(1000);
  CHECK(!off.done && off.bobOk, "control (rule off): bob's transfer commits but alice's does not commit for 15 s — censorship works (height "+off.h+")");
  CHECK(on.done && on.who!=="hub" && on.who!=="" && !on.fork, "censorship resistance: edges reject that proposal → an edge proposer includes it and it commits ("+on.ms+"ms, proposer "+on.who+")");
  CHECK(on.hubStillLeads, "the hub still leads blocks afterwards (only the censored slot passes on — the hub is not evicted)"); }

sec("21. User keys really protect — a hub signature alone cannot move a keyed account's money");
{ const hub=genKey(), al=genKey(), al2=genKey(); const g5=newState(); g5.hub_key=hub.pub; g5.members.hub=hub.pub;
  g5.keys.alice=al.pub; g5.bal.alice={USD:10000}; g5.bal.carol={USD:10000}; g5.bal["@bank"]={USD:-20000};      // carol = custodial account with no key
  const hubCmd=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),hub.priv); return c; };
  const userCmd=(type,body,priv,signer="alice")=>{ const c={type,signer,body,sig:""}; c.sig=signMsg(cmdPayload(c),priv); return c; };
  const E=c=>{ const o=check(g5,c,1); return o.ok?"ok":o.error; };
  const steal=E(hubCmd("hub_transfer",{from:"alice",to:"mallory",amount:5000,ref:"x1"}));
  const cust =E(hubCmd("hub_transfer",{from:"carol",to:"bob",amount:100,ref:"x2"}));
  const swap =E(hubCmd("register_key",{account:"alice",pubkey:hub.pub}));
  const same =E(hubCmd("register_key",{account:"alice",pubkey:al.pub}));
  const first=E(hubCmd("register_key",{account:"carol",pubkey:al2.pub}));
  const wNo  =E(hubCmd("withdraw",{account:"alice",amount:5000,ref:"w1"}));
  const sig  =signMsg(withdrawAuthMsg("alice",5000,"w1"),al.priv);
  const wYes =E(hubCmd("withdraw",{account:"alice",amount:5000,ref:"w1",user_sig:sig}));
  const wMore=E(hubCmd("withdraw",{account:"alice",amount:9000,ref:"w1",user_sig:sig}));      // more than was approved
  const wRef =E(hubCmd("withdraw",{account:"alice",amount:5000,ref:"w2",user_sig:sig}));      // reusing the approval for another withdrawal
  const wCust=E(hubCmd("withdraw",{account:"carol",amount:100,ref:"w3"}));
  CHECK(steal==="BAD_KEYED_ACCOUNT" && cust==="ok" && swap==="BAD_KEY_EXISTS" && same==="ok" && first==="ok"
        && wNo==="BAD_USER_AUTH" && wYes==="ok" && wMore==="BAD_USER_AUTH" && wRef==="BAD_USER_AUTH" && wCust==="ok",
        "hub signature alone: transfer from a keyed account "+steal+" · key swap "+swap+" · withdrawal without approval "+wNo+" (custodial account / owner-approved withdrawal "+cust+"/"+wYes+")");
  // key changes are owner-only — after the change the old key doesn't work
  const st=clone(g5);
  const hubRot=check(st,hubCmd("rotate_key",{account:"alice",pubkey:hub.pub,nonce:1}),1).error;
  const rot=apply(st,userCmd("rotate_key",{account:"alice",pubkey:al2.pub,nonce:1},al.priv),1);
  const oldKey=check(st,transfer("alice","bob",10,2,al.priv),2).error;
  const newKey=check(st,transfer("alice","bob",10,2,al2.priv),2).ok;
  CHECK(hubRot==="BAD_USER_SIGNATURE" && rot.ok && oldKey==="BAD_USER_SIGNATURE" && newKey,
        "key replacement: the hub cannot ("+hubRot+"), the owner can → old key rejected, new key accepted"); }

sec("22. GOLD target supply — the amount stays near the target · hub commands are used only once");
{ const hub=genKey(), al=genKey(); const g6=newState(); g6.hub_key=hub.pub; g6.members.hub=hub.pub; g6.keys.alice=al.pub;
  const hubCmd=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),hub.priv); return c; };
  const st=clone(g6); let refN=0, nonce=0; const A=c=>{ const o=apply(st,c,1); return o.ok?"ok":o.error; };
  const mint=amt=>A(hubCmd("mint_gold",{account:"alice",amount:amt,ref:"m"+(refN++)}));
  const burn=amt=>{ const c={type:"burn_gold",signer:"alice",body:{account:"alice",amount:amt,nonce:++nonce},sig:""}; c.sig=signMsg(cmdPayload(c),al.priv); const r=A(c); if(r!=="ok") nonce--; return r; };
  const T=1000000;
  const pA=hubCmd("set_params",{gold_target:T,ref:"p1"}), pB=hubCmd("set_params",{gold_target:T,fee_bps:200,ref:"p2"});
  const s1=A(pA);
  const m1=mint(500000), c1=circulating(st);                 // circulation 0 → burn rate 0
  const bps2=effBurnBps(st), m2=mint(400000), c2=circulating(st);   // circulation half → burn rate half
  const m3=mint(200000);                                      // exceeds the room
  const room=mintRoom(st), m4=mint(room), c4=circulating(st); // exactly the room → exactly the target
  const m5=mint(1);                                           // target reached
  const b1=burn(10000), m6=mint(5000);                        // once someone burns, issuance is possible again
  CHECK(s1==="ok" && m1==="ok" && c1===500000 && bps2===50 && m2==="ok" && c2===898000 && m3==="EXCEEDS_TARGET_SUPPLY"
        && m4==="ok" && c4===T && m5==="SUPPLY_AT_TARGET" && b1==="ok" && m6==="ok" && circulating(st)<=T,
        "circulating 0→burn 0bp, half→"+bps2+"bp, over the room "+m3+", minting the room ("+room+") → exactly the target, then "+m5+", re-mint after burn "+m6);
  // 3,000 random issues and burns — circulation never exceeds the target and stays near it. GOLD total 0
  let seed=99; const R=()=>{ seed=(seed*1103515245+12345)%2147483648; return seed/2147483648; };
  let over=0, atTarget=0, minC=T;
  for(let i=0;i<3000;i++){ if(R()<0.7){ const r=mint(1+Math.floor(R()*30000)); if(r==="SUPPLY_AT_TARGET"||r==="EXCEEDS_TARGET_SUPPLY") atTarget++; }
    else burn(1+Math.floor(R()*20000));
    const c=circulating(st); if(c>T) over++; if(i>500) minC=Math.min(minC,c); }
  const sums={}; for(const a in st.bal) for(const k in st.bal[a]) sums[k]=(sums[k]||0)+st.bal[a][k];
  const held=Object.keys(st.bal).filter(a=>a[0]!=="@").reduce((x,a)=>x+(st.bal[a].GOLD||0),0);
  CHECK(over===0 && atTarget>0 && minC>T*0.8 && sums.GOLD===0 && held===circulating(st),
        "3,000 random runs: over target "+over+" times, rejected at target "+atTarget+" times, circulation kept within "+minC+"~"+T+", holdings sum == circulation, total 0");
  // resubmitting old hub commands doesn't work — reverting parameters, reviving expelled members
  const s2=A(pB), replayA=A(pA), feeAfter=st.params.fee_bps;
  const e1=genKey(); const add=hubCmd("add_member",{id:"e1",pubkey:e1.pub,ref:"j1"}); const a1=A(add);
  delete st.members.e1; const a2=A(add);                      // after being expelled, submit the same join command again
  const noRef=check(st,hubCmd("set_params",{fee_bps:100}),1).error;
  CHECK(s2==="ok" && replayA==="DUPLICATE_REF" && feeAfter===200 && a1==="ok" && a2==="DUPLICATE_REF" && !isMember(st,"e1") && noRef==="DUPLICATE_REF",
        "reusing an old set_params "+replayA+" (fee stays "+feeAfter+"), reusing an old add_member "+a2+", hub command without ref "+noRef); }

sec("23. Mempool rebroadcast — a command whose first broadcast was lost still spreads");
{ const run=(noRotate)=>{ if(noRotate) process.env.NO_RB_ROTATE="1"; else delete process.env.NO_RB_ROTATE;
    const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(), bo=genKey(), ca=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; T.genesis=tg;
    for(const [n,k] of [["alice",al],["bob",bo],["carol",ca]]){ tg.keys[n]=k.pub; tg.bal[n]={USD:100000}; } tg.bal["@bank"]={USD:-300000};
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i); T.run(1000);
    // 120 commands that can't execute take up the front of e1's mempool (an earlier nonce is missing)
    for(let k=2;k<=61;k++){ T.nodes[1].submit(transfer("alice","bob",1,k,al.priv)); T.nodes[1].submit(transfer("bob","alice",1,k,bo.priv)); }
    T.collect(1); T.run(500);
    // carol's normal transfer — its first propagation was lost (the outgoing message is dropped)
    const tc=transfer("carol","alice",100,1,ca.priv); T.nodes[1].submit(tc); T.nodes[1].takeOutbox();
    const t0=T.now; const done=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(tc))&&T.rc(i,cmdId(tc)).ok));
    delete process.env.NO_RB_ROTATE; return {done, ms:T.now-t0, pool:T.nodes[1].mempool.size}; };
  const ctl=run(true), real=run(false);
  CHECK(!ctl.done, "control (always rebroadcast only the first 50): a transfer whose first broadcast was lost does not commit after 10 s (e1 mempool "+ctl.pool+")");
  CHECK(real.done, "rotating rebroadcast: the same transfer commits in "+real.ms+"ms"); }

sec("24. Amount limits — overflow cannot create money");
{ // the old C++ arithmetic as is (int64 two's-complement overflow): a user with balance 100 "transfers" 9.2×10^18
  const wrap=x=>BigInt.asIntN(64,x); const bal=100n, amt=9200000000000000000n, fee=amt*150n/10000n;
  const need=wrap(amt+fee);                       // overflows to negative
  const passedOld = !(bal < need);                // the old check: refuse if(balance < amount+fee)
  const fromAfter=wrap(bal-need), toAfter=amt;
  CHECK(need<0n && passedOld && fromAfter>9000000000000000000n,
        "old rule reproduced: amount+fee overflows to "+need+" and passes the balance check → sender balance "+fromAfter+", receiver +"+toAfter+" (money from nowhere)");
  const hub=genKey(), al=genKey(); const g7=newState(); g7.hub_key=hub.pub; g7.members.hub=hub.pub; g7.keys.alice=al.pub; g7.bal.alice={USD:100}; g7.bal["@bank"]={USD:-100};
  const hubCmd=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),hub.priv); return c; };
  const E=(st,c)=>{ const o=check(st,c,1); return o.ok?"ok":o.error; };
  const big=E(g7,transfer("alice","bob",9200000000000000000,1,al.priv));
  const edge=E(g7,transfer("alice","bob",MAX_AMOUNT+1,1,al.priv));
  const huge=E(g7,transfer("alice","bob",1e300,1,al.priv));
  const normal=E(g7,transfer("alice","bob",50,1,al.priv));
  const st=clone(g7);
  const d1=apply(st,hubCmd("deposit",{account:"alice",amount:MAX_AMOUNT-100,ref:"d1"}),1).ok;      // total deposits exactly at the cap
  const d2=E(st,hubCmd("deposit",{account:"alice",amount:1,ref:"d2"}));                             // even 1 more is refused
  const m1=apply(st,hubCmd("mint_gold",{account:"alice",amount:MAX_AMOUNT,ref:"m1"}),1).ok;
  const m2=E(st,hubCmd("mint_gold",{account:"alice",amount:1,ref:"m2"}));
  const pT=E(st,hubCmd("set_params",{gold_target:MAX_AMOUNT+1,ref:"p1"}));
  const maxBal=Math.max(...Object.values(st.bal).flatMap(m=>Object.values(m).map(Math.abs)));
  CHECK(big==="BAD_AMOUNT" && edge==="BAD_AMOUNT" && huge==="BAD_AMOUNT" && normal==="ok" && d1 && d2==="BAD_AMOUNT_OVERFLOW" && m1 && m2==="BAD_AMOUNT_OVERFLOW" && pT==="BAD_ARGS" && maxBal<=MAX_AMOUNT,
        "9.2e18 transfer "+big+", 2^53 "+edge+", 1e300 "+huge+" / total deposits and minting only up to the limit ("+d2+") — no balance exceeds 2^53"); }

sec("25. Restart after a storage write failure — replay the signing record and continue (hub-only committee)");
{ const run=(noReplay)=>{ if(noReplay) process.env.NO_WAL_REPLAY="1"; else delete process.env.NO_WAL_REPLAY;
    const kp=genKey(); const g1=newState(); g1.hub_key=kp.pub; g1.members.hub=kp.pub; g1.last_proposer="hub";
    const cfg={id:"hub",propose_timeout_ms:100,vote_timeout_ms:100,round_step_ms:100,idle_block_ms:50,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:10,sign:m=>signMsg(m,kp.priv)};
    let failAt=-1; const db={blocks:new Proxy({},{set(t,k,v){ if(+k===failAt) throw new Error("storage write failed"); t[k]=v; return true; }})};
    let n=new Node(cfg,g1,db), t=0;
    for(let i=0;i<200 && n.height()<3;i++){ t+=20; n.tick(t); n.takeOutbox(); }
    failAt=n.height()+1; let threw=false;                    // saving the next block's certificate fails — the vote has already been cast
    for(let i=0;i<50 && !threw;i++){ t+=20; try{ n.tick(t); n.takeOutbox(); }catch(e){ threw=true; } }
    const saved=db.meta.height; failAt=-1;
    n=new Node(cfg,g1,db);                                   // the store is back — a new node on the same store
    for(let i=0;i<500;i++){ t+=20; n.tick(t); n.takeOutbox(); }
    delete process.env.NO_WAL_REPLAY;
    return {threw, saved, after:n.height(), first:db.blocks[saved+1]?db.blocks[saved+1].block.height:0}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.threw && ctl.after===ctl.saved, "control (no replay): even after restarting it stops forever at height "+ctl.saved+" — it remembers the vote but lost the block");
  CHECK(real.threw && real.after>real.saved+10 && real.first===real.saved+1, "signing-record replay: commits the stalled block and goes from height "+real.saved+" → "+real.after+" onward"); }

sec("26. Size limits — one large command cannot stop the network");
{ const run=(noLimit)=>{ if(noLimit) process.env.NO_SIZE_LIMIT="1"; else delete process.env.NO_SIZE_LIMIT;
    const T=new Sim(["hub","e1","e2","e3"]); T.max_msg_bytes=1000000;          // the transport layer's body limit
    const al=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; T.genesis=tg;
    tg.keys.alice=al.pub; tg.bal.alice={USD:100000000}; tg.bal["@bank"]={USD:-100000000};
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i); T.run(1500);
    const big=(n,memo)=>{ const c={type:"transfer",signer:"alice",body:{from:"alice",to:"bob",amount:1,nonce:n,memo},sig:""}; c.sig=signMsg(cmdPayload(c),al.priv); return c; };
    // four "valid transfers" carrying 300KB of useless fields — each passes the transport layer alone, but gathered in a block they're 1.2MB
    const why=[]; for(let n=1;n<=4;n++) why.push(T.nodes[0].submit(big(n,"x".repeat(300000)))); T.collect(0);      // the proposer ends up putting all four in one block
    const h0=T.h(0); T.run(15000); const stalled=T.h(0)-h0;
    // a normal transfer after that
    const ok=transfer("alice","carol",5,noLimit?5:1,al.priv); T.nodes[2].submit(ok); T.collect(2);
    const done=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(ok))));
    delete process.env.NO_SIZE_LIMIT;
    return {why, advanced:stalled, done, tooBig:T.too_big||0, T, al}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.why.every(w=>w==="") && ctl.advanced===0 && !ctl.done && ctl.tooBig>0,
        "control (no limit): 4 large transfers are accepted, then "+ctl.advanced+" blocks in 15 s — proposals exceed the limit and nobody accepts them (dropped messages "+ctl.tooBig+")");
  CHECK(real.why.every(w=>w==="BAD_TOO_LARGE") && real.advanced>10 && real.done, "limit: large transfers get "+real.why[0]+", the network keeps committing (+"+real.advanced+"), normal transfer commits");
  // 150 normal-size (about 6KB) transfers = 900KB — split across blocks rather than all in one. No message exceeds the limit
  const T=real.T; let maxMsg=0; T.tap=(i,m)=>{ const n=JSON.stringify(m).length; if(n>maxMsg) maxMsg=n; };
  const cur=T.nodes[0].st.nonces.alice||0; const txs=[];
  const mid=(n)=>{ const c={type:"transfer",signer:"alice",body:{from:"alice",to:"bob",amount:1,nonce:n,memo:"y".repeat(6000)},sig:""}; c.sig=signMsg(cmdPayload(c),real.al.priv); return c; };
  T.base.max_per_signer=1000; for(const nd of T.nodes) nd.cfg.max_per_signer=1000;
  for(let k=1;k<=150;k++){ const c=mid(cur+k); txs.push(c); T.nodes[0].submit(c); } T.collect(0);      // the proposer (hub) holds all 150 at once
  const all=T.runUntil(60000,()=>txs.every(c=>T.rc(0,cmdId(c))&&T.rc(0,cmdId(c)).ok));
  let maxBlock=0, blocksUsed=0; for(let k=1;k<=T.h(0);k++){ const b=T.nodes[0].cert(k).block; const bytes=b.cmds.reduce((s,c)=>s+cmdBytes(c),0); if(b.cmds.some(c=>c.body.memo&&c.body.memo[0]==="y")) blocksUsed++; if(bytes>maxBlock) maxBlock=bytes; }
  CHECK(all && maxBlock<=MAX_BLOCK_BYTES && maxBlock>300000 && blocksUsed>=3 && maxMsg<1000000 && (T.too_big||0)===0 && T.noFork(),
        "150 transfers worth 900KB all commit, split over "+blocksUsed+" blocks (largest block "+maxBlock+" bytes, largest message "+maxMsg+" bytes < 1MB)"); }

sec("27. Rounds that fail to reach agreement do not pile up records");
{ // a height where the quorum is alive but no agreement forms — every round brings a new proposal (block) and votes. 300 rounds are pushed in directly.
  //   (if fewer than a quorum are alive, rounds don't even advance — nothing piles up in that case)
  const run=(keep)=>{ const ids=["hub","e1","e2","e3"]; const keys=ids.map(()=>genKey()); const g=newState(); g.hub_key=keys[0].pub; g.last_proposer="hub";
    ids.forEach((id,i)=>g.members[id]=keys[i].pub);
    const nd=new Node({id:"e1",propose_timeout_ms:1e9,vote_timeout_ms:1e9,round_step_ms:1,idle_block_ms:1e9,rebroadcast_ms:1e9,status_ms:1e9,stall_ms:1e9,min_block_gap_ms:1e9,keep_rounds:keep,sign:m=>signMsg(m,keys[1].priv)},g,{blocks:{}});
    nd.tick(10); nd.takeOutbox(); let t=10;
    for(let r=1;r<=300;r++){ t+=10;
      const who=nd.proposer(1,r), wi=ids.indexOf(who);
      const b={height:1,prev:g.last_hash,proposer:who,ts:r,cmds:[],last_commit:[],app_hash:stateRoot(g),hash:""}; b.hash=blockHash(b);
      const p={height:1,round:r,pol_round:-1,block:b,proposer:who,sig:""}; p.sig=signMsg("GWP1|1|"+r+"|-1|"+b.hash+"|"+who,keys[wi].priv);
      nd.onMessage({t:"proposal",p,pol:[]},t);
      for(const vi of [2,3]){ const v={type:PREVOTE,height:1,round:r,block:"",voter:ids[vi],sig:""}; v.sig=signMsg(voteMsg(v),keys[vi].priv); nd.onMessage({t:"vote",v},t); }   // f+1 votes → follow to that round
      nd.takeOutbox(); }
    return {round:nd.round, props:Object.keys(nd.props).length, blocks:Object.keys(nd.blocks).length, pv:Object.keys(nd.pv).length,
            wal:Object.keys(nd.db.walprops||{}).length, signed:Object.keys(nd.signed).length}; };
  const ctl=run(1e9), real=run(40);
  CHECK(ctl.round===300 && ctl.props>=300 && ctl.blocks>=300, "control (no pruning): after 300 rounds "+ctl.props+" proposals, "+ctl.blocks+" blocks, "+ctl.pv+" vote sets, "+ctl.wal+" saved proposals and "+ctl.signed+" signing records remain");
  CHECK(real.round===300 && real.props<=45 && real.blocks<=45 && real.pv<=45 && real.wal<=45 && real.signed<=90,
        "old rounds are pruned: stays at "+real.props+" proposals, "+real.blocks+" blocks, "+real.pv+" vote sets, "+real.wal+" saved proposals, "+real.signed+" signing records"); }
sec("28. State storage — writes only what changed, and stays intact if interrupted mid-write");
{ const kp=genKey(), al=genKey();
  const mkG=(extra)=>{ const g=newState(); g.hub_key=kp.pub; g.members.hub=kp.pub; g.last_proposer="hub"; g.keys.alice=al.pub; g.bal.alice={USD:1000000}; let tot=1000000;
    for(let i=0;i<extra;i++){ g.bal["acct"+i]={USD:1000}; tot+=1000; } g.bal["@bank"]={USD:-tot}; return g; };
  const cfg={id:"hub",propose_timeout_ms:100,vote_timeout_ms:100,round_step_ms:100,idle_block_ms:50,rebroadcast_ms:1e9,status_ms:1e9,stall_ms:1e9,min_block_gap_ms:10,sign:m=>signMsg(m,kp.priv)};
  // (1) volume written — 2,000 accounts, 50 idle blocks
  const vol=(full)=>{ if(full) process.env.FULL_STATE_SAVE="1"; else delete process.env.FULL_STATE_SAVE;
    const db={blocks:{}}; const n=new Node(cfg,mkG(2000),db); let t=0; n.tick(t+=20); n.takeOutbox();
    while(n.height()<2){ n.tick(t+=20); n.takeOutbox(); } const b0=db.bytes_written, h0=n.height();
    while(n.height()<h0+50){ n.tick(t+=20); n.takeOutbox(); }
    delete process.env.FULL_STATE_SAVE; return Math.round((db.bytes_written-b0)/50); };
  const perFull=vol(true), perInc=vol(false);
  CHECK(perFull>40000 && perInc<2000 && perInc*20<perFull, "2,000 accounts, storage per empty block: before "+perFull+" bytes → now "+perInc+" bytes");
  // (2) cut off while saving — fails after writing k changed accounts. The restarted node has store and memory in agreement, and each transfer is applied exactly once
  let allOk=true, detail=[];
  for(let k=0;k<=4;k++){ const g=mkG(3); const db={blocks:{}}; let n=new Node(cfg,g,db), t=0, nonce=0, threw=false;
    const send=()=>{ n.submit(transfer("alice","acct"+(nonce%3),100,++nonce,al.priv)); };
    for(let i=0;i<60;i++){ if(i%20===0) send(); n.tick(t+=20); n.takeOutbox(); }             // a few normal blocks
    db.fail_after=k; send();
    for(let i=0;i<100 && !threw;i++){ try{ n.tick(t+=20); n.takeOutbox(); }catch(e){ threw=true; } }
    delete db.fail_after;
    n=new Node(cfg,g,db);                                                                    // restart
    for(let i=0;i<60;i++){ n.tick(t+=20); n.takeOutbox(); }
    send(); for(let i=0;i<60;i++){ n.tick(t+=20); n.takeOutbox(); }
    const s=n.st; let sum=0; for(const a in s.bal) sum+=(s.bal[a].USD||0);
    const paid=1000000-s.bal.alice.USD, fees=s.bal["@fee_revenue"].USD, got=[0,1,2].reduce((x,i)=>x+s.bal["acct"+i].USD-1000,0);
    const reloaded=new Node(cfg,g,db);
    const ok = threw && sum===0 && s.nonces.alice===nonce && got===100*nonce && paid===got+fees && stateHash(reloaded.st)===stateHash(s);
    if(!ok) allOk=false; detail.push(k+":"+(ok?"ok":"X")); }
  CHECK(allOk, "cut storage at the 0th–4th write and restart — sum 0, each transfer once, storage and memory agree ("+detail.join(" ")+")"); }

sec("29. Chain ID — what was signed on another ledger cannot be used here");
{ const hub=genKey(), e1=genKey(), al=genKey();
  const mkG=(chain)=>{ const g=newState(); g.chain_id=chain; g.hub_key=hub.pub; g.members.hub=hub.pub; g.members.e1=e1.pub; g.keys.alice=al.pub; g.bal.alice={USD:1000}; g.bal["@bank"]={USD:-1000}; return g; };
  const vote=(chain,blk)=>{ const v={type:PREVOTE,height:1,round:0,block:blk.repeat(64),voter:"e1",sig:""}; v.sig=signMsg(voteMsg(v,chain),e1.priv); return v; };
  const ev=(a,b)=>({type:"evidence",signer:"",body:{a,b},sig:""});
  const E=(g,c)=>{ const o=check(g,c,1); return o.ok?"ok":o.error; };
  // honest member e1 taking part in two ledgers (A, B) with the same key — at the same height and round it voted for a different block on each ledger (naturally)
  // control: without the chain identifier those two votes become "double-vote evidence" as is
  const g0=mkG(""); const ctl=E(g0, ev(vote("","c"), vote("","d")));
  const gA=mkG("chain-A"), gB=mkG("chain-B");
  const cross=E(gA, ev(vote("chain-A","c"), vote("chain-B","d")));     // ledger B's vote used as evidence on ledger A
  const real =E(gA, ev(vote("chain-A","c"), vote("chain-A","d")));     // a real double vote within ledger A
  CHECK(ctl==="ok" && cross==="BAD_SIGNATURE" && real==="ok",
        "control (no ID): votes from another ledger make ban evidence ("+ctl+") → with ID: another ledger's votes "+cross+", double vote on the same ledger "+real);
  // commands — a transfer signed for ledger B can't be resubmitted on ledger A
  const tB=transfer("alice","bob",100,1,al.priv,"chain-B"), tA=transfer("alice","bob",100,1,al.priv,"chain-A"), tNone=transfer("alice","bob",100,1,al.priv);
  const hubNo={type:"deposit",signer:"hub",body:{account:"alice",amount:5,ref:"d1"},sig:""}; hubNo.sig=signMsg(cmdPayload(hubNo),hub.priv);
  const wSig=signMsg(withdrawAuthMsg("alice",50,"w1","chain-B"),al.priv);
  const wd={type:"withdraw",signer:"hub",body:{account:"alice",amount:50,ref:"w1",user_sig:wSig,chain:"chain-A"},sig:""}; wd.sig=signMsg(cmdPayload(wd),hub.priv);
  CHECK(E(gA,tB)==="BAD_CHAIN" && E(gA,tNone)==="BAD_CHAIN" && E(gA,tA)==="ok" && E(gA,hubNo)==="BAD_CHAIN" && E(gA,wd)==="BAD_USER_AUTH",
        "another ledger's transfer "+E(gA,tB)+", command without ID "+E(gA,tNone)+", this ledger's transfer "+E(gA,tA)+", another ledger's withdrawal approval "+E(gA,wd));
  // consensus — a network with an identifier runs as usual (signing, verification, evidence, restart replay all in chain format)
  const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.chain_id="chain-live"; tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
  T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub; tg.bal.alice={USD:100000}; tg.bal["@bank"]={USD:-100000}; T.genesis=tg;
  T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
  for(let i=0;i<4;i++) T.boot(i); T.run(1000);
  const t1=transfer("alice","bob",100,1,al.priv,"chain-live"); T.nodes[1].submit(t1); T.collect(1);
  const okTx=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(t1))&&T.rc(i,cmdId(t1)).ok));
  T.nodes[2]=null; T.down[2]=true; T.run(1000); T.boot(2); T.down[2]=false;                  // restart — carries on with the saved chain_id
  const back=T.runUntil(10000,()=>T.h(2)===T.h(0)) && T.nodes[2].st.chain_id==="chain-live" && T.sameState([0,1,2,3]);
  CHECK(okTx && back && T.noFork(), "network with an ID: transfer commits, a restarted node catches up with the same ID, no fork"); }

sec("30. The block hash covers command signatures — swapping a signature in transit cannot split the nodes");
{ const run=(noSig)=>{ if(noSig){ process.env.NO_SIG_IN_HASH="1"; process.env.NO_CMD_SIG_CHECK="1"; } else delete process.env.NO_SIG_IN_HASH;   // the control also turns off v84's signature check (as before v83)
    const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub; tg.bal.alice={USD:100000}; tg.bal["@bank"]={USD:-100000}; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i); T.run(1000);
    // an attacker on the path to e3: changes the signature bytes of commands inside proposals and certificates (command IDs and block hashes stay the same)
    let tampered=0, attack=true;
    T.mutate=(from,to,s)=>{ if(!attack||to!==3) return s; const m=JSON.parse(s); const b=m.t==="proposal"?m.p.block:(m.t==="cert"?m.c.block:null);
      if(!b||!b.cmds.length) return s; for(const c of b.cmds) if(c.sig){ c.sig=(c.sig[0]==="0"?"1":"0")+c.sig.slice(1); tampered++; } return JSON.stringify(m); };
    // e3 can't receive this transfer directly (submitted to another node, txs to e3 are blocked) — it only sees it in blocks
    const t1=transfer("alice","bob",1000,1,al.priv); const m0=T.mutate; T.mutate=(f,to,s)=>{ if(to===3 && s.includes('"t":"tx"')) return '{"t":"noop"}'; return m0(f,to,s); };
    T.nodes[1].submit(t1); T.collect(1);
    T.runUntil(10000,()=>[0,1,2].every(i=>T.rc(i,cmdId(t1)))); T.run(2000);
    const bob3=(T.nodes[3].st.bal.bob||{}).USD||0, bob0=(T.nodes[0].st.bal.bob||{}).USD||0, h3=T.h(3), h0=T.h(0);
    attack=false; T.mutate=null;                                  // the attack is over
    const healed=T.runUntil(30000,()=>T.h(3)===T.h(0) && T.sameState([0,1,2,3]));
    delete process.env.NO_SIG_IN_HASH; delete process.env.NO_CMD_SIG_CHECK;
    return {tampered, bob0, bob3, split:(h3>=h0-1 && bob3!==bob0), healed, h3:T.h(3), h0:T.h(0)}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.tampered>0 && ctl.bob0===1000 && ctl.bob3===0 && !ctl.healed,
        "control (hash does not cover signatures): same block, but only e3 fails to apply the transfer (bob: hub "+ctl.bob0+", e3 "+ctl.bob3+") — does not recover after the attack ends (height "+ctl.h3+" / "+ctl.h0+")");
  CHECK(real.tampered>0 && real.healed && real.bob0===1000, "hash covering signatures: a changed block fails the hash and is not accepted → after the attack ends it catches up and states match (height "+real.h3+" / "+real.h0+")"); }

sec("31. A lying proposer cannot kill someone else's command by including a 'bad signature' copy");
{ const run=(noChk)=>{ if(noChk) process.env.NO_CMD_SIG_CHECK="1"; else delete process.env.NO_CMD_SIG_CHECK;
    const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub; tg.bal.alice={USD:100000}; tg.bal["@bank"]={USD:-100000}; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30,censor_after_ms:0};
    for(let i=0;i<4;i++) T.boot(i); T.run(1000);
    // the hub betrays: changes the signatures of user transfers in the blocks it makes (the block hash is computed honestly over the altered content)
    let forgedN=0;
    T.nodes[0].byz_block=b=>{ for(let i=0;i<b.cmds.length;i++){ const c=b.cmds[i]; if(c.type==="transfer"){ b.cmds[i]=Object.assign({},c,{sig:(c.sig[0]==="0"?"1":"0")+c.sig.slice(1)}); forgedN++; } } };
    const t1=transfer("alice","bob",1000,1,al.priv); const id=cmdId(t1);
    T.nodes[1].submit(t1); T.collect(1);
    T.runUntil(10000,()=>[1,2,3].every(i=>T.rc(i,id)));
    T.run(3000);
    const r=T.rc(1,id); const again=T.nodes[1].submit(t1); T.collect(1); T.run(5000);        // the user tries submitting again
    const bob=(T.nodes[1].st.bal.bob||{}).USD||0;
    delete process.env.NO_CMD_SIG_CHECK;
    return {forgedN, r, bob, again, pool:T.nodes[1].mempool.size, same:T.sameState([1,2,3]), fork:!T.noFork()}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.forgedN>0 && ctl.r && !ctl.r.ok && ctl.r.error==="BAD_USER_SIGNATURE" && ctl.bob===0 && ctl.pool===0,
        "control (no check): a correctly signed transfer is finally rejected with '"+(ctl.r&&ctl.r.error)+"' and vanishes from every mempool — resubmitting is refused (bob "+ctl.bob+")");
  CHECK(real.forgedN>0 && real.r && real.r.ok && real.bob===1000 && real.same && !real.fork,
        "no votes for a block carrying a command with a bad signature → the next proposer includes the real one (bob "+real.bob+", result "+(real.r&&real.r.ok?"committed":"rejected")+")"); }

sec("32. A lying proposer reordering commands cannot make a valid command end as 'rejected'");
{ const run=(noKeep)=>{ if(noKeep) process.env.NO_KEEP_FAILED="1"; else delete process.env.NO_KEEP_FAILED;
    const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub; tg.bal.alice={USD:100000}; tg.bal["@bank"]={USD:-100000}; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30,censor_after_ms:0};
    for(let i=0;i<4;i++) T.boot(i); T.run(1000);
    // the hub betrays: puts alice's two transfers (nonce 1, 2) in reverse — all signatures are valid. nonce 2 comes first, so it fails with BAD_NONCE
    let flipped=0;
    T.nodes[0].byz_block=b=>{ const tx=b.cmds.filter(c=>c.type==="transfer"); if(tx.length>=2){ b.cmds.reverse(); flipped++; } };
    const t1=transfer("alice","bob",1000,1,al.priv), t2=transfer("alice","carol",500,2,al.priv);
    T.nodes[1].submit(t1); T.nodes[1].submit(t2); T.collect(1);
    T.runUntil(10000,()=>[1,2,3].every(i=>T.rc(i,cmdId(t1))));
    T.run(3000);
    const again=T.nodes[1].submit(t2); T.collect(1); T.run(5000);                 // the user tries submitting again
    const r2=T.rc(1,cmdId(t2)); const carol=(T.nodes[1].st.bal.carol||{}).USD||0, bob=(T.nodes[1].st.bal.bob||{}).USD||0;
    delete process.env.NO_KEEP_FAILED;
    return {flipped, r2, carol, bob, same:T.sameState([0,1,2,3]), fork:!T.noFork()}; };
  const ctl=run(true), real=run(false);
  CHECK(ctl.flipped>0 && ctl.bob===1000 && ctl.carol===0 && ctl.r2 && !ctl.r2.ok,
        "control: the valid second transfer is finally rejected with '"+(ctl.r2&&ctl.r2.error)+"' and resubmitting is refused (carol "+ctl.carol+")");
  CHECK(real.flipped>0 && real.bob===1000 && real.carol===500 && real.r2 && real.r2.ok && real.same && !real.fork,
        "a transfer that failed in the reordered block stays in the mempool and commits in the next block (carol "+real.carol+"), states match"); }

sec("33. GOLD transfers — part burns on every move (web mode had no way to move GOLD)");
{ const hub=genKey(), al=genKey();
  const mk=()=>{ const g=newState(); g.hub_key=hub.pub; g.members.hub=hub.pub; g.keys.alice=al.pub; g.params.trade_burn_bps=100;
    g.bal.alice={USD:50000}; g.bal["@bank"]={USD:-50000}; return g; };
  const hubCmd=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),hub.priv); return c; };
  const gtx=(to,amount,nonce,asset)=>{ const c={type:"transfer",signer:"alice",body:{from:"alice",to,amount,nonce},sig:""}; if(asset!==undefined) c.body.asset=asset; c.sig=signMsg(cmdPayload(c),al.priv); return c; };
  const goldSum=s=>Object.values(s.bal).reduce((a,m)=>a+(m.GOLD||0),0);
  // control — the old rule: asset isn't looked at
  process.env.NO_GOLD_TRANSFER="1";
  const s0=mk(); apply(s0,hubCmd("mint_gold",{account:"alice",amount:1000000,ref:"m1"}),1);
  const o0=apply(s0,gtx("bob",10000,1,"GOLD"),1); const ctlUsd=balance(s0,"bob","USD"), ctlGold=balance(s0,"bob","GOLD");
  delete process.env.NO_GOLD_TRANSFER;
  CHECK(o0.ok && ctlUsd===10000 && ctlGold===0, "control: a transfer signed with {asset:\"GOLD\"} moves USD (bob USD "+ctlUsd+", GOLD "+ctlGold+")");
  const st=mk(); const E=c=>{ const o=apply(st,c,1); return o.ok?"ok":o.error; };
  E(hubCmd("mint_gold",{account:"alice",amount:1000000,ref:"m1"}));            // 1% burns, 990000
  const c0=circulating(st), usd0=balance(st,"alice","USD");
  const rOff=E(gtx("bob",100000,1,"GOLD")), rOn=E(hubCmd("set_params",{gold_transfer:1,ref:"p1"})), rBadP=E(hubCmd("set_params",{gold_transfer:2,ref:"p2"}));   // no transfers by default (option A)
  const r1=E(gtx("bob",100000,1,"GOLD"));
  const bobG=balance(st,"bob","GOLD"), alG=balance(st,"alice","GOLD"), c1=circulating(st);
  const rBad=E(gtx("bob",1,2,"BTC")), rNum=E(gtx("bob",1,2,5)), rMuch=E(gtx("bob",10000000,2,"GOLD"));
  const rUsd=E(gtx("bob",1000,2)), rUsd2=E(gtx("bob",1000,3,"USD"));
  CHECK(rOff==="BAD_GOLD_TRANSFER_DISABLED" && rOn==="ok" && rBadP==="BAD_ARGS" && r1==="ok" && bobG===99000 && alG===890000 && c0-c1===1000 && balance(st,"alice","USD")<=usd0-2000 && balance(st,"alice","USD")>usd0-2100 && goldSum(st)===0
        && rBad==="BAD_ASSET" && rNum==="BAD_ASSET" && rMuch==="INSUFFICIENT_GOLD" && rUsd==="ok" && rUsd2==="ok" && balance(st,"bob","USD")===2000,
        "default "+rOff+" · after the hub enables it, a GOLD 100000 transfer → receiver "+bobG+", burned "+(c0-c1)+", circulation "+c0+" → "+c1+" · unknown asset "+rBad+" · over balance "+rMuch+" · USD transfers unchanged");
  // on the network — four nodes commit with the same result
  const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub"; tg.params.trade_burn_bps=100; tg.params.gold_transfer=1;
  T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub;
  tg.bal.alice={GOLD:500000}; tg.bal["@gold_issuance"]={GOLD:-500000}; tg.gold_minted=500000; T.genesis=tg;
  T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
  for(let i=0;i<4;i++) T.boot(i); T.run(1000);
  const g1=gtx("bob",200000,1,"GOLD"); T.nodes[2].submit(g1); T.collect(2);
  const done=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(g1)))); T.run(1000);
  const n0=T.nodes[0].st;
  CHECK(done && T.rc(0,cmdId(g1)).ok && balance(n0,"bob","GOLD")===198000 && circulating(n0)===498000 && T.sameState([0,1,2,3]) && T.noFork(),
        "network: GOLD 200000 transfer committed — bob "+balance(n0,"bob","GOLD")+", circulation "+circulating(n0)+", all four node states match"); }

sec("34. A lying hub cannot evict a member by repeatedly leaving its votes out of last_commit");
{ const run=(noGuard)=>{ if(noGuard) process.env.NO_EVICT_GUARD="1"; else delete process.env.NO_EVICT_GUARD; process.env.NO_OMIT_GUARD="1";   // looks only at the eviction rule (section 36's omission rule is turned off)
    const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=20; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:300,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i);
    let tried=0;
    T.nodes[0].byz_block=b=>{ b.last_commit=b.last_commit.filter(v=>v.voter!=="e3"); if(b.late_commit) b.late_commit=b.late_commit.filter(v=>v.voter!=="e3");   // e3's votes are always left out (late votes too)
      const e={type:"evict_member",body:{id:"e3"},signer:"",sig:""};
      if(!b.cmds.some(c=>c.type==="evict_member") && check(T.nodes[0].st,e,T.nodes[0].H()).ok){ b.cmds.push(e); tried++; } };
    T.run(40000);
    delete process.env.NO_EVICT_GUARD; delete process.env.NO_OMIT_GUARD;
    return {tried, member:isMember(T.nodes[1].st,"e3"), h:T.h(1), fork:!T.noFork(), same:T.sameState([1,2,3])}; };
  const ctl=run(true), real=run(false);
  CHECK(!ctl.member, "control: honest e3, alive and voting every time, is evicted from the committee by height "+ctl.h+" at the latest");
  CHECK(real.tried>0 && real.member && real.h>40 && !real.fork && real.same,
        "no prevote for a block that evicts a member whose votes we saw → e3 stays (hub attempts "+real.tried+", height "+real.h+")"); }

sec("35. Operator fee split — the ledger divides by work done (precommit signatures); the hub cannot choose amounts");
{ const T=new Sim(["hub","e1","e2","e3"]); const al=genKey(); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
  T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=al.pub;
  tg.bal.alice={USD:10000000}; tg.bal["@bank"]={USD:-10000000}; tg.payout={e1:"op1",e2:"op2",e3:"op3"}; T.genesis=tg;
  T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:300,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
  for(let i=0;i<4;i++) T.boot(i); T.run(1000);
  const hubCmd=(type,body)=>{ const c={type,signer:"hub",body,sig:""}; c.sig=signMsg(cmdPayload(c),T.keys[0].priv); return c; };
  // at first there are no accumulated fees
  const early=check(T.nodes[0].st, hubCmd("fee_payout",{ref:"pay0"}), T.nodes[0].H());
  let last=null; for(let k=1;k<=20;k++){ last=transfer("alice","bob",100000,k,al.priv); T.nodes[1].submit(last); T.collect(1); T.run(150); }
  T.runUntil(20000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(last)))); T.run(2000);
  // outage: turn e3 off briefly right now — while off it doesn't sign, so its share should shrink
  T.down[3]=true; T.run(4000); T.down[3]=false; T.run(3000);
  const s0=T.nodes[0].st, acc=s0.fee_accrued, fr0=balance(s0,"@fee_revenue","USD"), w=clone(s0.work);
  const pay=hubCmd("fee_payout",{ref:"pay1"}); T.nodes[0].submit(pay); T.collect(0);
  const ok=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(pay)))); T.run(1000);
  const s=T.nodes[1].st, o1=balance(s,"op1","USD"), o2=balance(s,"op2","USD"), o3=balance(s,"op3","USD"), tot=o1+o2+o3;
  const again=hubCmd("fee_payout",{ref:"pay1"}); const rAgain=check(s,again,T.nodes[1].H());
  const sums=Object.values(s.bal).reduce((a,m)=>a+(m.USD||0),0);
  CHECK(early.error==="BAD_NOTHING_TO_PAY" && ok && T.rc(1,cmdId(pay)).ok && acc>0 && tot>0 && tot<=Math.floor(acc*0.5) && tot>=Math.floor(acc*0.5)-3
        && Math.abs(o1-o2)<=Math.max(2,o1*0.1) && o3<o1 && balance(s,"@fee_revenue","USD")===fr0-tot && s.fee_accrued<=fr0 && sums===0,
        "50% of accumulated fees "+acc+" = "+Math.floor(acc*0.5)+" → op1 "+o1+", op2 "+o2+", op3 "+o3+" (e3 gets less for the time it was off, signatures "+w.e1+"/"+w.e2+"/"+w.e3+") · at first "+early.error+" · total 0");
  CHECK(rAgain.error==="DUPLICATE_REF" && T.sameState([0,1,2,3]) && T.noFork(), "reusing the same payout command "+rAgain.error+" · all four node states match");
  // signing records and accumulated fees carry over a restart
  T.nodes[2]=null; T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false;
  const back=T.runUntil(10000,()=>T.h(2)===T.h(0) && T.sameState([0,1,2,3]));
  CHECK(back && JSON.stringify(T.nodes[2].st.payout)===JSON.stringify(T.nodes[0].st.payout), "a restarted node continues with the same state, including signing records and payout accounts"); }

sec("36. A lying hub leaves one edge's votes out of last_commit to cut that edge's share");
{ const run=(noGuard)=>{ if(noGuard) process.env.NO_OMIT_GUARD="1"; else delete process.env.NO_OMIT_GUARD;
    const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:300,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i);
    T.nodes[0].byz_block=b=>{ b.last_commit=b.last_commit.filter(v=>v.voter!=="e3"); if(b.late_commit) b.late_commit=b.late_commit.filter(v=>v.voter!=="e3"); };
    T.run(30000);
    delete process.env.NO_OMIT_GUARD;
    const w=T.nodes[1].st.work; return {e1:w.e1||0, e3:w.e3||0, h:T.h(1), fork:!T.noFork(), same:T.sameState([0,1,2,3])}; };
  // an honest network (the hub leaves nothing out) — does this rule make rounds get abandoned needlessly
  const honest=(()=>{ const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; T.genesis=tg;
    T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:300,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
    for(let i=0;i<4;i++) T.boot(i); T.run(30000);
    let hubBlocks=0, seen=0; for(let k=1;k<=T.h(1);k++){ const c=T.nodes[1].certs[k]; if(!c) continue; seen++; if(c.block.proposer==="hub") hubBlocks++; }
    return {h:T.h(1), hubShare:hubBlocks/Math.max(1,seen)}; })();
  const ctl=run(true), real=run(false);
  CHECK(ctl.e3 < ctl.e1*0.1, "control: when the hub drops e3's votes, e3's signing record is "+ctl.e3+" (e1 "+ctl.e1+") — its share disappears");
  CHECK(real.e3 >= real.e1*0.45 && !real.fork && real.same && real.h>=ctl.h*0.6,
        "no prevote for a proposal that drops them two blocks in a row → e3 "+real.e3+" / e1 "+real.e1+" (height "+real.h+", control "+ctl.h+")");
  CHECK(honest.h>0 && honest.hubShare>=0.9, "no spurious rejections in an honest network — the hub keeps making "+Math.round(honest.hubShare*100)+"% of blocks (height "+honest.h+")"); }

sec("37. A distant edge — gets its signing record (operator share) even when its precommits always arrive late");
{ const run=(noLate,lat)=>{ if(noLate) process.env.NO_LATE="1"; else delete process.env.NO_LATE;
    const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; T.genesis=tg;
    T.base={propose_timeout_ms:1500,vote_timeout_ms:1000,round_step_ms:500,idle_block_ms:300,rebroadcast_ms:1000,status_ms:2000,stall_ms:1e9,min_block_gap_ms:100};
    T.lat=(a,b)=>(a===3||b===3)?lat:5;                      // e3 is far (lat ms one way)
    for(let i=0;i<4;i++) T.boot(i); T.run(60000);
    // even after a restart, what's needed to verify late votes (the previous certificate) is in the store
    T.nodes[2]=null; T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false; T.run(5000);
    delete process.env.NO_LATE;
    const w=T.nodes[1].st.work; return {e1:w.e1||0, e3:w.e3||0, h:T.h(1), same:T.sameState([0,1,2]), fork:!T.noFork()}; };   // e3 is always a little behind — compare the three near ones; forks across all four
  const ctl=run(true,300), real=run(false,300), far=run(false,700);
  CHECK(ctl.e3===0, "control: honest e3 with 300ms one-way latency votes every time yet has signing record "+ctl.e3+" (e1 "+ctl.e1+") — no share");
  CHECK(real.e3>=real.e1*0.9 && real.same && !real.fork && real.h>=ctl.h*0.9,
        "late precommits are carried in the next block → e3 "+real.e3+" / e1 "+real.e1+" (height "+real.h+", control "+ctl.h+"), states match after restart");
  CHECK(far.same && !far.fork, "no fork even at 700ms one-way (e3 "+far.e3+" / e1 "+far.e1+" — recorded thanks to the 8-height window of section 39)"); }

sec("38. A distant edge is not evicted as 'dead' — it is the quorum when the hub dies");
{ const run=(noFix)=>{ if(noFix) process.env.NO_LATE_ALIVE="1"; else delete process.env.NO_LATE_ALIVE;
    const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); T.genesis=tg;                 // evict_after default 20
    T.base={propose_timeout_ms:1500,vote_timeout_ms:1000,round_step_ms:500,idle_block_ms:300,rebroadcast_ms:1000,status_ms:2000,stall_ms:1e9,min_block_gap_ms:100};
    T.lat=(a,b)=>(a===3||b===3)?700:5;                                                // e3 is 700ms one way — its votes are always more than two blocks late
    for(let i=0;i<4;i++) T.boot(i); T.run(40000);
    const member=isMember(T.nodes[1].st,"e3");
    T.down[0]=true; const h0=T.h(1); T.run(40000); const h1=T.h(1);                   // the hub dies
    delete process.env.NO_LATE_ALIVE;
    return {member, h0, h1, fork:!T.noFork()}; };
  const ctl=run(true), real=run(false);
  CHECK(!ctl.member && ctl.h1===ctl.h0, "control: distant e3, voting every time, is evicted, and when the hub dies the remaining two cannot reach quorum and stop (height "+ctl.h0+" → "+ctl.h1+")");
  CHECK(real.member && real.h1>real.h0+5 && !real.fork,
        "late votes count as proof of life → e3 stays, and when the hub dies e1, e2 and e3 keep committing (height "+real.h0+" → "+real.h1+")"); }

sec("39. A very distant edge — votes several blocks late still enter the signing record if within the last 8 heights");
{ const run=(narrow,lat)=>{ if(narrow) process.env.NARROW_LATE="1"; else delete process.env.NARROW_LATE;
    const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
    T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); T.genesis=tg;
    T.base={propose_timeout_ms:1500,vote_timeout_ms:1000,round_step_ms:500,idle_block_ms:300,rebroadcast_ms:1000,status_ms:2000,stall_ms:1e9,min_block_gap_ms:100};
    T.lat=(a,b)=>(a===3||b===3)?lat:5;
    for(let i=0;i<4;i++) T.boot(i); T.run(60000);
    T.nodes[2]=null; T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false; T.run(5000);
    delete process.env.NARROW_LATE;
    // was the same vote recorded twice — at most once per height for e3
    let dup=0; const seen=new Set();
    for(let k=1;k<=T.h(1);k++){ const c=T.nodes[1].cert(k); if(!c) continue;
      for(const v of c.block.last_commit) if(v.voter==="e3"){ const key=v.height; if(seen.has(key)) dup++; seen.add(key); }
      for(const v of (c.block.late_commit||[])) if(v.voter==="e3"){ const key=v.height; if(seen.has(key)) dup++; seen.add(key); } }
    const w=T.nodes[1].st.work; return {e1:w.e1||0, e3:w.e3||0, h:T.h(1), dup, same:T.sameState([0,1,2]), fork:!T.noFork()}; };
  const ctl=run(true,700), real=run(false,700), far=run(false,1200);
  CHECK(ctl.e3<=ctl.e1*0.05, "control (only the block before last): 700ms one-way e3 signing record "+ctl.e3+" / e1 "+ctl.e1);
  CHECK(real.e3>=real.e1*0.9 && real.dup===0 && real.same && !real.fork,
        "last-8-heights window: 700ms one-way e3 "+real.e3+" / e1 "+real.e1+" · same vote recorded twice "+real.dup+" · states match after restart");
  CHECK(far.e3>=far.e1*0.85 && far.dup===0 && !far.fork, "1200ms one-way, e3 "+far.e3+" / e1 "+far.e1+", duplicate records "+far.dup); }

sec("40. Recovery key (optional) — lose your key and recover with a recovery key you chose, after a wait, which the owner can block");
{ const ak=genKey(), rk=genKey(), nk=genKey(), nk2=genKey(), hk=genKey();
  const mk=()=>{ const g=newState(); g.hub_key=hk.pub; g.members.hub=hk.pub; g.keys.alice=ak.pub; g.keys.carol=genKey().pub; g.bal.alice={USD:100000}; g.bal["@bank"]={USD:-100000}; return g; };
  const sc=(type,signer,body,priv)=>{ const c={type,signer,body,sig:""}; c.sig=signMsg(cmdPayload(c),priv); return c; };
  const st=mk(); let n=0; const E=(c,h)=>{ const o=apply(st,c,h); return o.ok?"ok":o.error; };
  const short=E(sc("set_recovery","alice",{account:"alice",pubkey:rk.pub,delay:999,nonce:n+1},ak.priv),10);
  const set=E(sc("set_recovery","alice",{account:"alice",pubkey:rk.pub,delay:1000,nonce:++n},ak.priv),10);
  const wrongKey=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:n+1},ak.priv),20);
  const start=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:++n},rk.priv),20);
  const stillOld=st.keys.alice===ak.pub;
  const early=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:n+1},rk.priv),500);
  const cancel=E(sc("cancel_recovery","alice",{account:"alice",nonce:++n},ak.priv),510);      // the owner blocks it (a recovery attempt by someone who stole the key)
  const afterCancel=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:n+1},rk.priv),1100);   // even past the wait — it was cancelled, so this is just a new start
  n++; const keyStill=st.keys.alice===ak.pub;
  const rot=E(sc("rotate_key","alice",{account:"alice",pubkey:nk2.pub,nonce:++n},ak.priv),1200);         // if the owner changes the key, the recovery in progress ends too
  const pendGone=!(st.pending_rec||{}).alice;
  // the owner really lost the key — start with the recovery key, complete after the wait
  const s2=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:++n},rk.priv),2000);
  const fin=E(sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:++n},rk.priv),3000);
  const oldDead=E(transfer("alice","bob",100,n+1,nk2.priv),3001), newOk=E(transfer("alice","bob",100,n+1,nk.priv),3001);
  const none=E(sc("recover_key","carol",{account:"carol",pubkey:nk.pub,nonce:1},rk.priv),10);
  CHECK(short==="BAD_ARGS" && set==="ok" && wrongKey==="BAD_RECOVERY_SIGNATURE" && start==="ok" && stillOld && early==="BAD_RECOVERY_NOT_DUE"
        && cancel==="ok" && afterCancel==="ok" && keyStill && rot==="ok" && pendGone && s2==="ok" && fin==="ok" && st.keys.alice===nk.pub
        && oldDead==="BAD_USER_SIGNATURE" && newOk==="ok" && none==="BAD_NO_RECOVERY",
        "delay under 1000 blocks "+short+" · recovery with another key "+wrongKey+" · completing before the deadline "+early+" · the owner's cancel or key replacement ends recovery · new key after the wait "+fin+" · old key "+oldDead+" · account without a recovery key "+none);
  // on the network — recovery key registration and start commit identically on every node, and the recovery in progress survives a restart
  const T=new Sim(["hub","e1","e2","e3"]); const tg=newState(); tg.hub_key=T.keys[0].pub; tg.last_proposer="hub";
  T.ids.forEach((id,i)=>tg.members[id]=T.keys[i].pub); tg.params.evict_after=1000; tg.keys.alice=ak.pub; tg.bal.alice={USD:100000}; tg.bal["@bank"]={USD:-100000}; T.genesis=tg;
  T.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:300,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30};
  for(let i=0;i<4;i++) T.boot(i); T.run(1000);
  const c1=sc("set_recovery","alice",{account:"alice",pubkey:rk.pub,delay:1000,nonce:1},ak.priv);
  T.nodes[1].submit(c1); T.collect(1); T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(c1))));
  const c2=sc("recover_key","alice",{account:"alice",pubkey:nk.pub,nonce:2},rk.priv);
  T.nodes[2].submit(c2); T.collect(2); const ok2=T.runUntil(10000,()=>[0,1,2,3].every(i=>T.rc(i,cmdId(c2)))); T.run(1000);
  T.nodes[3]=null; T.down[3]=true; T.run(500); T.boot(3); T.down[3]=false;
  const back=T.runUntil(10000,()=>T.h(3)===T.h(0) && T.sameState([0,1,2,3]));
  const pd=(T.nodes[3].st.pending_rec||{}).alice;
  CHECK(ok2 && T.rc(0,cmdId(c2)).ok && back && pd && pd.pub===nk.pub && T.nodes[3].st.keys.alice===ak.pub && T.noFork(),
        "network: recovery start committed on four nodes; a restarted node remembers the recovery in progress (still the old key)"); }

console.log("\nPASS "+PASS+"  FAIL "+FAIL+"  (sim time "+S.now+"ms)");
process.exit(FAIL?1:0);