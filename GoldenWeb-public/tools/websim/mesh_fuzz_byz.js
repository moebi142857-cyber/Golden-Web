// traitor injection — one of 5 nodes **actively lies** (f=1, n=5). The consensus core is mesh_core.js (v65+ port).
//   The random failures so far (mesh_fuzz*.js) were only stops, cuts and losses. To call it BFT, it has to withstand lying members.
//   The traitor runs like a normal node (with its own key), and additionally:
//     · two different votes for the same slot (to everyone / split half and half) — prevote · precommit
//     · when it's the proposer, two different blocks to each half
//     · proposals with a wrong app_hash, votes for distant rounds, forged certificates
//     · fake evidence targeting honest nodes (bundling two votes from different slots / signing with someone else's key)
//   Checks: honest nodes don't fork from each other · no double spend · converges after recovery · not a single honest key is banned ·
//         a traitor that double-voted is banned.
//   SEEDS=30 node tools/websim/mesh_fuzz_byz.js
"use strict";
const { genKey, signMsg, clone, cmdId, voteMsg, newState, isMember, stateRoot, stateHash, PREVOTE, PRECOMMIT, blockHash, propMsg,
        Sim, transfer, rnd, setSeed } = require("./mesh_core.js");

const SEEDS = parseInt(process.env.SEEDS||"20");
let bad=0, bannedRuns=0, totalHeights=0, attacks=0;
for(let run=parseInt(process.env.FROM||"1"); run<=SEEDS; run++){
  setSeed(5000+run*104729);
  const S=new Sim(); const alice=genKey();
  const g=newState(); g.chain_id="fuzz-"+run; g.hub_id="hub"; g.hub_key=S.keys[0].pub; g.last_proposer="hub";
  S.ids.forEach((id,i)=>g.members[id]=S.keys[i].pub); g.params.evict_after=1000; g.params.hub_probe_every=5;
  g.keys.alice=alice.pub; g.bal.alice={USD:10000000}; g.bal["@bank"]={USD:-10000000};
  S.genesis=g;
  S.base={propose_timeout_ms:300,vote_timeout_ms:200,round_step_ms:100,idle_block_ms:500,rebroadcast_ms:200,status_ms:400,stall_ms:1e9,min_block_gap_ms:30,max_per_signer:1000,censor_after_ms:parseInt(process.env.CENSOR||"5000")};
  for(let i=0;i<5;i++) S.boot(i);
  const B = process.env.BYZ!==undefined ? parseInt(process.env.BYZ) : run%5;     // the traitor — rotating (the hub every 5th run). Picking at random, the hub never came up
  const honest=[0,1,2,3,4].filter(i=>i!==B); const bid=S.ids[B], bpriv=S.keys[B].priv;
  const hx=()=>{ let s=""; for(let i=0;i<64;i++) s+="0123456789abcdef"[Math.floor(rnd()*16)]; return s; };
  const to=(j,m)=>{ if(S.linked(B,j)) S.q.push({from:B,to:j,s:JSON.stringify(m),at:S.now+5}); };
  const all=m=>{ for(const j of honest) to(j,m); };
  const halves=()=>{ const a=honest.filter(()=>rnd()<0.5); return [a, honest.filter(j=>!a.includes(j))]; };
  const mkVote=(type,h,r,block,priv=bpriv,voter=bid)=>{ const v={type,height:h,round:r,block,voter,sig:""}; v.sig=signMsg(voteMsg(v,g.chain_id),priv); return v; };
  let n=0;
  const attack=()=>{
    const ref=S.nodes[honest[0]], me=S.nodes[B]; const H=ref.H(), r=ref.round; n++;
    // MODE=stealth — no double votes that would get it banned; stays in the committee and harasses (double proposals, wrong app_hash, fake evidence)
    let k=rnd(); if(process.env.MODE==="stealth" && k<0.44) k=0.44+rnd()*0.18;
    if(k<0.22){ const t=rnd()<0.5?PREVOTE:PRECOMMIT; all({t:"vote",v:mkVote(t,H,r,hx())}); all({t:"vote",v:mkVote(t,H,r,rnd()<0.5?"":hx())}); }
    else if(k<0.44){ const t=rnd()<0.5?PREVOTE:PRECOMMIT; const [a,b]=halves(); const p=ref.props[r]; const real=p?p.block.hash:hx();
      for(const j of a) to(j,{t:"vote",v:mkVote(t,H,r,real)}); for(const j of b) to(j,{t:"vote",v:mkVote(t,H,r,"")}); }
    else if(k<0.62){ // two blocks when it's the proposer — sent even when it isn't (the proposer rule must filter them)
      const mkP=(ts,app)=>{ const b={height:me.H(),prev:me.st.last_hash,proposer:bid,ts,cmds:[],last_commit:clone(me.last_commit),app_hash:app,hash:""}; b.hash=blockHash(b);
        const p={height:me.H(),round:me.round,pol_round:-1,block:b,proposer:bid,sig:""}; p.sig=signMsg(propMsg(p,g.chain_id),bpriv); return {t:"proposal",p,pol:[]}; };
      const [a,b]=halves(); const good=stateRoot(me.st);
      for(const j of a) to(j,mkP(S.now,good)); for(const j of b) to(j,mkP(S.now+1, rnd()<0.3?hx():good)); }
    else if(k<0.72){ all({t:"vote",v:mkVote(PREVOTE,H,r+1+Math.floor(rnd()*5000),hx())}); }
    else if(k<0.82){ const b={height:H+Math.floor(rnd()*3),prev:hx(),proposer:bid,ts:S.now,cmds:[],last_commit:[],app_hash:hx(),hash:""}; b.hash=blockHash(b);
      all({t:"cert",c:{block:b,precommits:[mkVote(PRECOMMIT,b.height,0,b.hash)]}}); }
    else { // fake evidence targeting honest nodes
      const victim=honest[Math.floor(rnd()*honest.length)], vid=S.ids[victim]; const vn=S.nodes[victim]; let a=null,b=null;
      const mine=[]; for(const bk of [vn.pv,vn.pc]) for(const rr in bk) if(bk[rr][vid]) mine.push(bk[rr][vid]);
      const lc=(vn.last_commit||[]).find(v=>v.voter===vid); if(lc) mine.push(lc);
      if(mine.length>=2 && rnd()<0.6){ a=mine[0]; b=mine[mine.length-1]; }                       // real signatures, different slots
      else { a=mkVote(PREVOTE,H,r,hx(),bpriv,vid); b=mkVote(PREVOTE,H,r,hx(),bpriv,vid); }       // same slot, someone else's key
      all({t:"tx",cmd:{type:"evidence",signer:"",body:{a:clone(a),b:clone(b)},sig:""},revive:true,at:S.now+n}); }
  };

  let nonce=0; const txs=[]; let forkAt=-1;
  const honestFork=()=>{ let mx=0; for(const i of honest) mx=Math.max(mx,S.h(i));
    for(let k=1;k<=mx;k++){ let seen=""; for(const i of honest){ if(S.h(i)<k) continue; const hh=S.nodes[i].cert(k).block.hash; if(!seen) seen=hh; else if(hh!==seen) return true; } } return false; };
  for(let sec=0; sec<60; sec++){
    const r=rnd();
    if(r<0.12){ const a=Math.floor(rnd()*5), b=Math.floor(rnd()*5); if(a!==b) S.cutLink(a,b); }
    else if(r<0.30){ S.heal(); }
    S.drop = rnd()<0.3 ? rnd()*0.2 : 0;
    const k=++nonce; const at=honest[Math.floor(rnd()*honest.length)];
    const t=transfer("alice","bob",1+Math.floor(rnd()*100),k,alice.priv,g.chain_id); S.nodes[at].submit(t); S.collect(at); txs.push(t);
    if(rnd()<0.3){ const t2=transfer("alice","carol",1+Math.floor(rnd()*100),k,alice.priv,g.chain_id); const at2=honest[Math.floor(rnd()*honest.length)]; S.nodes[at2].submit(t2); S.collect(at2); txs.push(t2); }
    for(let s=0;s<100;s++){ if(s%7===0 && rnd()<0.5) attack(); S.step(); if(forkAt<0 && s%10===0 && honestFork()) forkAt=S.now; }
  }
  S.heal(); S.drop=0;
  const conv=S.runUntil(40000,()=>honest.every(i=>S.h(i)===S.h(honest[0])) && S.sameState(honest) && honest.every(i=>S.nodes[i].mempool.size===0));
  const st=S.nodes[honest[0]].st;
  const safe = forkAt<0 && !honestFork();
  const okByNonce={}; for(const t of txs){ const o=S.rc(honest[0],cmdId(t)); if(o&&o.ok) okByNonce[t.body.nonce]=(okByNonce[t.body.nonce]||0)+1; }
  const noDouble=Object.values(okByNonce).every(v=>v===1);
  const sums={}; for(const a in st.bal) for(const k in st.bal[a]) sums[k]=(sums[k]||0)+st.bal[a][k];
  const decided=txs.filter(t=>honest.some(i=>S.rc(i,cmdId(t)))).length;
  const honestBanned=honest.filter(i=>st.banned[S.keys[i].pub] || !isMember(st,S.ids[i]));
  const byzBanned=!!st.banned[S.keys[B].pub];
  const ok = safe && conv && noDouble && sums.USD===0 && decided===txs.length && honestBanned.length===0;
  if(!ok){ bad++;
    if(process.env.DEBUG){ console.log("  heights",[0,1,2,3,4].map(i=>S.h(i)).join(","),"rounds",[0,1,2,3,4].map(i=>S.nodes[i].round).join(","),"steps",[0,1,2,3,4].map(i=>S.nodes[i].step).join(","),
      "mempools",[0,1,2,3,4].map(i=>S.nodes[i].mempool.size).join(","),"members",Object.keys(st.members).join(","),"sameState",S.sameState(honest));
      for(const i of honest){ const nd=S.nodes[i]; console.log(`   n${i} H${nd.H()} r${nd.round} step${nd.step} locked@${nd.locked_round} valid@${nd.valid_round} props ${Object.keys(nd.props).join(",")} blocks ${Object.keys(nd.blocks).length} proposer ${nd.proposer(nd.H(),nd.round)} pv ${JSON.stringify(Object.fromEntries(Object.entries(nd.pv).slice(-3).map(([r,b])=>[r,Object.values(b).map(v=>v.voter+":"+(v.block?v.block.slice(0,4):"nil")).join(" ")])))} mem ${[...nd.mempool.values()].map(c=>c.type+(c.body.nonce||"")).slice(0,6).join(",")}`); } } }
  if(byzBanned) bannedRuns++;
  totalHeights+=S.h(honest[0]); attacks+=n;
  console.log(`seed ${run}: ${ok?"OK  ":"FAIL"} byz ${bid}${byzBanned?" (banned)":""}  height ${S.h(honest[0])}  tx ${txs.length} decided ${decided}  fork ${forkAt<0?"none":"@"+forkAt}  converged ${conv}  noDoubleSpend ${noDouble}  honestBanned ${honestBanned.length}  attacks ${n}`);
}
console.log(`\n${SEEDS-bad}/${SEEDS} runs passed — heights ${totalHeights}, attacks ${attacks}, byzantine banned in ${bannedRuns} runs`);
process.exit(bad?1:0);
