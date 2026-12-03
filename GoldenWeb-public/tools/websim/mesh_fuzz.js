// random failure injection — the consensus core is mesh_core.js (v65 port).
"use strict";
const { genKey, cmdId, newState, Sim, transfer, rnd, setSeed } = require("./mesh_core.js");
// ── FUZZ: random partitions / crashes / loss / double-spends. Safety checked every step. ──
const SEEDS = parseInt(process.env.SEEDS||"20");
let bad=0, totalHeights=0, totalOk=0, totalDrop=0;
for(let run=parseInt(process.env.FROM||"1"); run<=SEEDS; run++){
  setSeed(1000+run*7919);
  const S=new Sim(); const alice=genKey(), bob=genKey();
  const g=newState(); g.chain_id="fuzz-"+run; g.hub_id="hub"; g.hub_key=S.keys[0].pub; g.last_proposer="hub";
  S.ids.forEach((id,i)=>g.members[id]=S.keys[i].pub); g.params.evict_after=1000; g.params.hub_probe_every=5;   // eviction left out — pure safety
  g.keys.alice=alice.pub; g.keys.bob=bob.pub; g.bal.alice={USD:10000000}; g.bal["@bank"]={USD:-10000000};
  S.genesis=g;
  S.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30,max_cmds:500,max_mempool:20000,max_per_signer:1000,censor_after_ms:parseInt(process.env.CENSOR||"5000"),safe_start_ms:parseInt(process.env.SAFE_START||"0")};
  for(let i=0;i<5;i++) S.boot(i);
  let nonce=0; const txs=[]; let forkAt=-1;
  for(let sec=0; sec<60; sec++){
    // random events — kill at most 1 at a time (n=5, f=1), cut links freely
    const r=rnd();
    if(r<0.15){ const a=Math.floor(rnd()*5), b=Math.floor(rnd()*5); if(a!==b) S.cutLink(a,b); }
    else if(r<0.25){ S.heal(); }
    else if(r<0.32){ S.isolate(Math.floor(rnd()*5)); }
    else if(r<0.42){ const i=Math.floor(rnd()*5); if(!S.down.some(x=>x)){ S.down[i]=true; if(rnd()<0.5){ S.nodes[i]=null; (S._log=S._log||[]).push(sec+':reset'+i); } else (S._log=S._log||[]).push(sec+':down'+i); } }
    else if(r<0.55){ for(let i=0;i<5;i++) if(S.down[i]){ if(!S.nodes[i]) S.boot(i); S.down[i]=false; } }
    S.drop = rnd()<0.3 ? rnd()*0.3 : 0;
    // transactions — occasionally two with the same nonce (double-spend attempt)
    const alive=[0,1,2,3,4].filter(i=>!S.down[i]&&S.nodes[i]);
    if(alive.length){
      const k=++nonce; const t=transfer("alice","bob",1+Math.floor(rnd()*100),k,alice.priv,g.chain_id);
      const at=alive[Math.floor(rnd()*alive.length)]; t._at=at; t._sec=sec; t._why=S.nodes[at].submit(t); t._hAt=S.nodes[at].height(); t._nAt=S.nodes[at].st.nonces.alice; S.collect(at); txs.push(t);
      if(rnd()<0.3){ const t2=transfer("alice","carol",1+Math.floor(rnd()*100),k,alice.priv,g.chain_id);
        const at2=alive[Math.floor(rnd()*alive.length)]; t2._at=at2; t2._sec=sec; const w2=S.nodes[at2].submit(t2); t2._why=w2; S.collect(at2); txs.push(t2); }
    }
    for(let s=0;s<100;s++){ S.step(); if(forkAt<0 && s%10===0 && !S.noFork()) forkAt=S.now; }
  }
  // revive and connect everything — must converge
  S.heal(); S.drop=0; for(let i=0;i<5;i++){ if(!S.nodes[i]) S.boot(i); S.down[i]=false; }
  const conv=S.runUntil(30000,()=>[0,1,2,3,4].every(i=>S.h(i)===S.h(0)) && S.sameState([0,1,2,3,4]) && [0,1,2,3,4].every(i=>S.nodes[i].mempool.size===0));
  const safe = forkAt<0 && S.noFork();
  // at most 1 success per nonce
  const okByNonce={}; for(const t of txs){ const o=S.rc(0,cmdId(t)); if(o&&o.ok){ okByNonce[t.body.nonce]=(okByNonce[t.body.nonce]||0)+1; } }
  const noDouble=Object.values(okByNonce).every(v=>v===1);
  const sums={}; const st=S.nodes[0].st; for(const a in st.bal) for(const k in st.bal[a]) sums[k]=(sums[k]||0)+st.bal[a][k];
  const decided=txs.filter(t=>[0,1,2,3,4].some(i=>S.rc(i,cmdId(t)))).length;
  const nobodyBanned=[0,1,2,3,4].every(i=>Object.keys(S.nodes[i].st.banned||{}).length===0);   // only honest nodes — a ban means a defect
  const ok = safe && conv && noDouble && sums.USD===0 && decided===txs.length && nobodyBanned;
  if(!ok && process.env.DEBUG){
    const und=txs.filter(t=>!S.rc(0,cmdId(t)));
    console.log("  node0 alice nonce", S.nodes[0].st.nonces.alice, " heights", [0,1,2,3,4].map(i=>S.h(i)).join(","), " rounds", [0,1,2,3,4].map(i=>S.nodes[i].round).join(","));
    console.log("  mempools", [0,1,2,3,4].map(i=>S.nodes[i].mempool.size).join(","));
    for(const t of und.slice(0,4)){ const id=cmdId(t);
      console.log("   undecided nonce", t.body.nonce, "to", t.body.to, "inMempool", [0,1,2,3,4].map(i=>S.nodes[i].mempool.has(id)?1:0).join(""), "receipts", [0,1,2,3,4].map(i=>S.rc(i,id)?(S.rc(i,id).ok?"ok":S.rc(i,id).error):"-").join(" ")); }
    const n0=S.nodes[0]; console.log("  node0 step", n0.step, "props", Object.keys(n0.props).join(","), "pv rounds", Object.keys(n0.pv).join(","), "pc rounds", Object.keys(n0.pc).join(","), "proposer", n0.proposer(n0.H(), n0.round), "locked", n0.locked_round, "valid", n0.valid_round);
    // why can't the lagging node get the next certificate
    for(let i=0;i<5;i++) if(S.h(i)<S.h(0)){ const nd=S.nodes[i], c=S.nodes[0].cert(S.h(i)+1), b=c.block; const core=require("./mesh_core.js");
      const okSigs=c.precommits.filter(v=>nd.voteSigOk(v,nd.st.members)).length;
      console.log(`  n${i} @${S.h(i)} next cert: prev ${b.prev===nd.st.last_hash} hash ${b.hash===core.blockHash(b)} app_hash ${b.app_hash===core.stateRoot(nd.st)} sigs ${okSigs}/${c.precommits.length} q ${core.quorum(nd.st)} valid ${nd.validBlock(b)} guard ${nd.guard} future ${Object.keys(nd.future).join(",")} scores ${JSON.stringify(nd.future_score)} tokens0 ${S.nodes[0].sync_tokens.toFixed(1)} lastSync ${S.now-nd.last_sync_req}`); }
  }  if(!ok && process.env.DEBUG2){
    const sh=x=>x?x.slice(0,6):"nil";
    for(let i=0;i<5;i++){ const nd=S.nodes[i]; console.log(`  n${i} locked ${sh(nd.locked)}@${nd.locked_round} valid ${sh(nd.valid)}@${nd.valid_round} blocks ${Object.keys(nd.blocks).map(sh).join(",")} step ${nd.step} round ${nd.round}`); }
    const nd=S.nodes[0];
    for(const r of Object.keys(nd.pv).map(Number).slice(-6)){ const p=nd.props[r];
      const tally={}; for(const k in nd.pv[r]) { const b=sh(nd.pv[r][k].block); tally[b]=(tally[b]||0)+1; }
      console.log(`  r${r} proposer ${nd.proposer(nd.H(),r)} prop ${p?sh(p.block.hash)+" pol "+p.pol_round+" valid? "+nd.validBlock(p.block):"none"} prevotes ${JSON.stringify(tally)}`); }
  }  if(!ok && process.env.DEBUG3){
    for(const t of txs.filter(t=>![0,1,2,3,4].some(i=>S.rc(i,cmdId(t))))){ const winner=txs.find(x=>x!==t && x.body.nonce===t.body.nonce);
      console.log("  no-result tx why",JSON.stringify(t._why),"node height",t._hAt,"node alice nonce",t._nAt,"mempools now",[0,1,2,3,4].map(i=>S.nodes[i].mempool.has(cmdId(t))?1:0).join(""),"nonce",t.body.nonce,"to",t.body.to,"submittedAt",t._at,"at sec",t._sec,"| twin",winner?winner.body.to+" "+JSON.stringify([0,1,2,3,4].map(i=>S.rc(i,cmdId(winner))?S.rc(i,cmdId(winner)).ok:null)):"none"); }
    console.log("  events:", S._log.join(" | ")); }  if(!ok) bad++;
  totalHeights+=S.h(0); totalOk+=Object.keys(okByNonce).length; totalDrop+=txs.length-Object.keys(okByNonce).length;
  console.log(`seed ${run}: ${ok?"OK  ":"FAIL"} height ${S.h(0)}  tx ${txs.length} decided ${decided}  fork ${forkAt<0?"none":"@"+forkAt}  converged ${conv}  noDoubleSpend ${noDouble}  sumUSD ${sums.USD}`);
}
console.log(`\n${SEEDS-bad}/${SEEDS} runs passed — heights ${totalHeights}, committed transfers ${totalOk}, rejected duplicates/loser ${totalDrop}`);
process.exit(bad?1:0);
