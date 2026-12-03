#pragma once
// ═══════════════════════════════════════════════════
// meshbft.h — web consensus: the hub leads, and when there is no hub the nodes take over
//
//   Tendermint-style BFT consensus. Each height runs in rounds through
//     propose (PROPOSE) → prevote (PREVOTE) → precommit (PRECOMMIT)
//   and when more than 2/3 of members precommit the same block, that block is committed.
//
//   "The hub normally, the nodes when the hub dies" — implemented with a single proposer rule
//     · the proposer of round 0 is **the hub**. While the hub is alive, it always sets the order.
//     · if the hub doesn't propose in time, the proposal times out → round 1 → an edge proposer.
//       Every node computes the edge proposer with the same rule (rotating by height+round).
//     · while the hub is absent (the hub didn't make the previous block), an edge takes round 0 too so
//       every height doesn't pay a timeout, and every hub_probe_every heights round 0 is given back
//       to the hub. When the hub returns, it leads again from that height.
//
//   Safety (never forks)
//     With n members of which f < n/3 betray or fail, two different blocks are never
//     committed at the same height. Even if the network splits, or messages are delayed or lost.
//     Reason: committing needs more than 2/3 precommits, and any two such sets must overlap in at least
//     one honest node. Because of the lock rule, that node doesn't vote for both
//     blocks. Double votes are recorded in the store so they're blocked even after a restart.
//
//   Liveness (doesn't stop)
//     As long as more than 2/3 are connected to each other, commits continue. Even if the hub dies, even if fewer than 1/3
//     of members die. The disconnected side stops and queues requests, and when it reconnects it receives signed
//     commit certificates and catches up (nothing is lost).
//     Members that don't sign for a long time are evicted, so if nodes die **one at a time**
//     the quorum shrinks along with them and it keeps running.
//
//   This file knows nothing about the network. It takes input through onMessage/tick and hands out
//   messages to send through takeOutbox. Transport is meshnet.h; verification is meshbfttest.cpp.
// ═══════════════════════════════════════════════════
#include <functional>
#include <string>
#include <map>
#include <set>
#include <vector>
#include <sstream>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include "meshledger.h"
#include "store.h"

namespace mesh {

enum VoteType { PREVOTE=1, PRECOMMIT=2 };

struct Vote {
    int type=0; uint64_t height=0; int round=0;
    std::string block;          // block hash, empty = nil (nothing this round)
    std::string voter, sig;
    std::string msg() const { return voteMsg(type, height, round, block, voter); }   // format without the chain identifier (tests, old genesis)
    // actual signing and verification use the format that includes the ledger's chain identifier (meshledger.h voteMsg)
    std::string msgFor(const std::string& chain) const { return voteMsg(chain, type, height, round, block, voter); }
    Json toJson() const {
        Json j=Json::object();
        j["type"]=(int64_t)type; j["height"]=(int64_t)height; j["round"]=(int64_t)round;
        j["block"]=block; j["voter"]=voter; j["sig"]=sig; return j;
    }
    static Vote fromJson(const Json& j){
        Vote v; if(j.type!=Json::OBJ) return v;
        v.type=(int)j.get_int("type"); v.height=(uint64_t)j.get_int("height"); v.round=(int)j.get_int("round");
        v.block=j.get_str("block"); v.voter=j.get_str("voter"); v.sig=j.get_str("sig"); return v;
    }
};

inline Json votesJson(const std::vector<Vote>& v){ Json a=Json::array(); for(auto& x : v) a.push(x.toJson()); return a; }
inline std::vector<Vote> votesFrom(const Json& a){
    std::vector<Vote> v; if(a.type!=Json::ARR) return v;
    for(auto& x : a.arr) v.push_back(Vote::fromJson(x));
    return v;
}

struct Block {
    uint64_t height=0;
    std::string prev, proposer;
    int64_t ts=0;                       // informational. Not used in state calculations (determinism)
    std::vector<Command> cmds;
    std::vector<Vote> last_commit;      // precommits for the previous block — the chain proves itself
    // late precommits — for the block before last (this block's height − 2) that didn't make it into the previous block's last_commit.
    //   Votes from a distant edge (hundreds of ms one way) always arrive after the next block is made — without this they'd vote every time and still have a signing record (operator share) of 0.
    std::vector<Vote> late_commit;
    std::string app_hash;               // root of the state **before** applying this block (height-1) — State::root()
    std::string hash;

    std::string canonical() const {
        std::ostringstream o;
        o<<"GWK3|"<<height<<'|'<<prev<<'|'<<app_hash<<'|'<<proposer<<'|'<<ts<<'|';
        // binds the commands' signatures too. id() doesn't include the signature — binding only the id would let someone change signature bytes
        //   in transit (plaintext HTTP) while the block hash stayed the same, so only the receiving node would skip that command as "bad signature" and state would diverge on the same block.
        for(auto& c : cmds) o<<c.id()<<':'<<c.sig<<';';
        o<<'|';
        for(auto& v : last_commit) o<<v.voter<<':'<<v.round<<':'<<v.sig<<';';
        if(!late_commit.empty()){ o<<"|L"; for(auto& v : late_commit) o<<v.voter<<':'<<v.round<<':'<<v.sig<<';'; }   // if empty, the same hash as before
        return o.str();
    }
    std::string computeHash() const { return crypto::sha256(canonical()); }
    Json toJson() const {
        Json j=Json::object();
        j["height"]=(int64_t)height; j["prev"]=prev; j["proposer"]=proposer; j["ts"]=(int64_t)ts;
        Json c=Json::array(); for(auto& x : cmds) c.push(x.toJson()); j["cmds"]=c;
        j["last_commit"]=votesJson(last_commit); j["app_hash"]=app_hash; j["hash"]=hash;
        if(!late_commit.empty()) j["late_commit"]=votesJson(late_commit);
        return j;
    }
    static Block fromJson(const Json& j){
        Block b; if(j.type!=Json::OBJ) return b;
        b.height=(uint64_t)j.get_int("height"); b.prev=j.get_str("prev"); b.proposer=j.get_str("proposer");
        b.app_hash=j.get_str("app_hash");
        b.ts=j.get_int("ts");
        if(j.has("cmds") && j.obj.at("cmds").type==Json::ARR)
            for(auto& x : j.obj.at("cmds").arr) b.cmds.push_back(Command::fromJson(x));
        if(j.has("last_commit")) b.last_commit=votesFrom(j.obj.at("last_commit"));
        if(j.has("late_commit")) b.late_commit=votesFrom(j.obj.at("late_commit"));
        b.hash=j.get_str("hash"); return b;
    }
};

struct Proposal {
    uint64_t height=0; int round=0; int pol_round=-1;
    Block block; std::string proposer, sig;
    std::string msg() const {
        return proposalMsg(height, round, pol_round, block.hash, proposer);    // format without the chain identifier
    }
    std::string msgFor(const std::string& chain) const { return proposalMsg(chain, height, round, pol_round, block.hash, proposer); }
    // what goes into evidence — not the whole block, only the values the signature covers
    Json evidenceJson() const {
        Json j=Json::object();
        j["height"]=(int64_t)height; j["round"]=(int64_t)round; j["pol_round"]=(int64_t)pol_round;
        j["hash"]=block.hash; j["proposer"]=proposer; j["sig"]=sig; return j;
    }
    Json toJson() const {
        Json j=Json::object();
        j["height"]=(int64_t)height; j["round"]=(int64_t)round; j["pol_round"]=(int64_t)pol_round;
        j["block"]=block.toJson(); j["proposer"]=proposer; j["sig"]=sig; return j;
    }
    static Proposal fromJson(const Json& j){
        Proposal p; if(j.type!=Json::OBJ) return p;
        p.height=(uint64_t)j.get_int("height"); p.round=(int)j.get_int("round");
        p.pol_round=(int)j.get_int("pol_round",-1);
        if(j.has("block")) p.block=Block::fromJson(j.obj.at("block"));
        p.proposer=j.get_str("proposer"); p.sig=j.get_str("sig"); return p;
    }
};

// commit certificate — a block + more than 2/3 precommits. With just this, anyone can verify the commit.
struct Cert {
    Block block; std::vector<Vote> precommits;
    Json toJson() const { Json j=Json::object(); j["block"]=block.toJson(); j["precommits"]=votesJson(precommits); return j; }
    static Cert fromJson(const Json& j){
        Cert c; if(j.type!=Json::OBJ) return c;
        if(j.has("block")) c.block=Block::fromJson(j.obj.at("block"));
        if(j.has("precommits")) c.precommits=votesFrom(j.obj.at("precommits"));
        return c;
    }
};

// ═══════════════════════════════════════
//  light verification — checks one account's balance without the whole ledger
// ═══════════════════════════════════════
//   proof = State::proveAccount (state at height H),  cert = commit certificate for height H+1.
//     1) the proof checks out up to the root (meshledger.h verifyStateProof)
//     2) the cert block is at height H+1, its hash matches its contents, and app_hash == root
//     3) more than a quorum of the proven committee (members leaf) precommitted that block (signatures checked)
//     4) if trusted is given: at least f+1 of that committee signed too — the trust anchor against a fake committee
//        fabricated **together** with the proof and certificate (the 1/3 trust rule of Tendermint light clients).
//        Without it, you can trust it unless two different nodes (proof and certificate) collude to deceive.
inline bool verifyLightProof(const Json& proof, const Cert& cert,
                             const std::map<std::string,std::string>* trusted, std::string& why){
    std::string root;
    if(!verifyStateProof(proof, root, why)) return false;
    uint64_t h=(uint64_t)proof.get_int("height");
    if(cert.block.height!=h+1){ why="CERT_HEIGHT"; return false; }
    if(cert.block.hash!=cert.block.computeHash()){ why="CERT_HASH"; return false; }
    if(cert.block.app_hash!=root){ why="APP_HASH_MISMATCH"; return false; }
    const Json& mv=proof.obj.at("members").obj.at("value");
    if(!mv.has("members") || mv.obj.at("members").type!=Json::OBJ){ why="NO_COMMITTEE"; return false; }
    std::string chain=mv.get_str("chain");              // from the proven leaf — the vote signature format
    std::map<std::string,std::string> com;
    for(auto&[id,pk] : mv.obj.at("members").obj) com[id]=pk.str;
    if(com.empty()){ why="NO_COMMITTEE"; return false; }
    std::set<std::string> ok, tok;
    for(auto& v : cert.precommits){
        if(v.type!=PRECOMMIT || v.height!=h+1 || v.block!=cert.block.hash) continue;
        auto k=com.find(v.voter);
        if(k!=com.end() && sign::verifyMessage(v.msgFor(chain), v.sig, k->second)) ok.insert(v.voter);
        if(trusted){
            auto t=trusted->find(v.voter);
            if(t!=trusted->end() && sign::verifyMessage(v.msgFor(chain), v.sig, t->second)) tok.insert(v.voter);
        }
    }
    int n=(int)com.size();
    if((int)ok.size() < n*2/3+1){ why="NO_QUORUM"; return false; }
    if(trusted && !trusted->empty()){
        int tn=(int)trusted->size(), tq=tn*2/3+1;
        if((int)tok.size() < tn-tq+1){ why="UNTRUSTED_COMMITTEE"; return false; }
    }
    return true;
}

// ★ also checks that the proof is for the account asked about. verifyLightProof only checks "the proof is self-consistent and the committee signed it" —
//   so if a dishonest node was asked about alice and answered with **a valid proof for another account**, it passed, and the wallet showed that balance
//   as alice's, "verified". Anything that asks about a specific account, like the wallet, must use this.
inline bool verifyLightProofFor(const std::string& account, const Json& proof, const Cert& cert,
                                const std::map<std::string,std::string>* trusted, std::string& why){
    if(proof.type!=Json::OBJ || proof.get_str("account")!=account){ why="PROOF_FOR_ANOTHER_ACCOUNT"; return false; }
    return verifyLightProof(proof, cert, trusted, why);
}

// extracts the committee (member → public key) from a light proof — only if the proof checks out to the state root and more than 2/3 of that committee signed cert(H+1).
//   Used to build the wallet's --members (trust anchor): get it from several different nodes and trust it **only if they all agree** (gwwallet committee).
//   One node's word alone could be a committee that node made up — when several independent nodes prove the same committee, that becomes the anchor.
inline bool committeeFromProof(const Json& proof, const Cert& cert, std::map<std::string,std::string>& out, std::string& why){
    out.clear();
    if(!verifyLightProof(proof, cert, nullptr, why)) return false;
    const Json& mv=proof.obj.at("members").obj.at("value");
    for(auto&[id,pk] : mv.obj.at("members").obj) if(hex64(pk.str)) out[id]=pk.str;
    if(out.empty()){ why="NO_COMMITTEE"; return false; }
    return true;
}

using Signer = std::function<std::string(const std::string&)>;

struct Config {
    std::string id;                 // my member ID (state.hub_id if I'm the hub)
    Signer      sign;               // signs with my key — the private key never leaves this function
    int64_t propose_timeout_ms=1500;
    int64_t vote_timeout_ms=1000;
    int64_t round_step_ms=500;      // timeouts grow with each round (so everyone eventually meets)
    int64_t idle_block_ms=3000;     // an empty block at this interval even with nothing to do — for liveness checks and member cleanup
    int64_t rebroadcast_ms=1000;    // resend my votes and proposals in case of loss
    int64_t min_block_gap_ms=100;   // wait this long after a commit before proposing — time to gather late precommits
    int64_t status_ms=2000;         // announce my height — what lets lagging nodes catch up
    int64_t stall_ms=30000;         // if nothing commits for this long, accept the hub's emergency reconfiguration
    size_t  max_cmds=500, max_mempool=20000;
    size_t  max_per_signer=64;          // pending commands per signer · how far ahead a nonce may run
    int64_t mempool_ttl_ms=600000;      // commands that sit unexecutable this long become DROPPED_EXPIRED
    int64_t sync_certs_per_s=100;       // catch-up response limit (certificates per second, bursts up to twice)
    int     max_round_ahead=1000;       // votes more than this many rounds ahead of the current one are not accepted
    int     keep_rounds=40;             // proposals, votes and blocks from rounds older than this are dropped (resends look back 30 rounds)
    int64_t censor_after_ms=5000;       // don't prevote for a new proposal that leaves out an executable command held this long (0 = off)
    std::function<void(Block&)> byz_block;   // tests only — the proposer changes the block right before hashing (imitating a lying proposer). Leave empty in production
    // safe start — after starting, don't vote or propose until "I'm not behind" is confirmed.
    //   A node that lost its store or was restored from an old backup restarts at heights it already voted on. Voting there
    //   clashes with its own vote left in an old block's last_commit, becomes double-vote evidence, and the key is permanently banned.
    //   Released when: I commit by gathering votes at my own height (= I'm at the front of the network), or no signed traces (certificates, votes)
    //   of "a network ahead" were seen during this time. 0 turns it off (for tests: GW_WEB_SAFE_START_MS=0).
    int64_t safe_start_ms = envMs("GW_WEB_SAFE_START_MS", 5000);
    static int64_t envMs(const char* name, int64_t def){
        const char* v=std::getenv(name); return v ? std::atoll(v) : def;
    }
};

class Node {
public:
    Node(Config cfg, State genesis, Database* db=nullptr) : cfg_(std::move(cfg)), db_(db) {
        st_=genesis;
        prev_members_=st_.members;
        load();
        rebuildLateCache();                     // data for verifying late precommits — from recently saved certificates
    }

    // ── input ──
    // client command — put in the mempool and spread. Returns the refusal reason (empty = accepted).
    std::string submit(const Command& c){
        std::string why=admit(c, true);
        // revive — marks a request the user submitted directly. Only this original message carries it as it spreads (resends don't),
        //   and even nodes that dropped it on expiry take it again → it reaches the proposer. Resends don't revive each other.
        //   at — if the same command is resubmitted, the message is byte-identical to the earlier one and transport dedup swallows it
        //   (measured in the JS simulator: resubmission after expiry never reached the hub). Including the time makes a different message each time.
        if(why.empty()){ Json m=Json::object(); m["t"]="tx"; m["cmd"]=c.toJson(); m["revive"]=true; m["at"]=(int64_t)now_; out_.push_back(m); }
        return why;
    }

    // returns: may this message be **relayed** to neighbors — only **valid** ones seen here for the first time.
    //   Before, the transport layer relayed every newly seen message unconditionally. /web/msg is unauthenticated, so
    //   one batch of garbage with bad signatures spread across the whole network (measured in simulation: 500 forged votes → 2,569 deliveries,
    //   564 after the fix — they stop at the receiving node). status, sync_req and cert go only to neighbors (not relayed).
    bool onMessage(const Json& m, int64_t now){
        now_=now;
        uint64_t n0=news_;
        std::string t=m.get_str("t");
        if(t=="tx")            { if(m.has("cmd")) admit(Command::fromJson(m.obj.at("cmd")), m.has("revive")); }
        else if(t=="proposal") {
            // a re-proposal comes with the prevotes that justify that block (POL) — put those in first
            if(m.has("pol") && m.obj.at("pol").type==Json::ARR)
                for(auto& v : m.obj.at("pol").arr) onVote(Vote::fromJson(v));
            if(m.has("p")) onProposal(Proposal::fromJson(m.obj.at("p")));
        }
        else if(t=="vote")     { if(m.has("v")) onVote(Vote::fromJson(m.obj.at("v"))); }
        else if(t=="cert")     { if(m.has("c")) onCert(Cert::fromJson(m.obj.at("c"))); }
        else if(t=="status")   { onStatus((uint64_t)m.get_int("height")); }
        else if(t=="sync_req") { onSyncReq((uint64_t)m.get_int("from"), m.get_str("by")+":"+std::to_string((long long)m.get_int("at"))); }
        else if(t=="reconfig") { onReconfig(m); }
        process();
        return news_>n0 && (t=="tx" || t=="proposal" || t=="vote" || t=="reconfig");
    }

    void tick(int64_t now){
        now_=now;
        // on restart, start from the saved round (load() also restored the lock and signing record)
        if(!started_){
            started_=true; last_commit_ms_=now;
            guard_ = cfg_.safe_start_ms>0; last_ahead_ms_=now;
            startRound(round_);
            replayWal();
        }
        // safe start released — no traces of a network ahead for a while. Run this round again from the start
        //   (while blocked only the steps went by, so no timeout is left. Slots already signed are protected by the WAL).
        if(guard_ && now_-last_ahead_ms_>=cfg_.safe_start_ms){ guard_=false; startRound(round_); }
        tryPropose();
        if(deadline_>0 && now_>=deadline_){
            int t=timer_; deadline_=0; timer_=0;
            if(t==1 && step_==0){ vote(PREVOTE,""); step_=1; }
            else if(t==2 && step_==1){ vote(PRECOMMIT,""); step_=2; }
            else if(t==3){ startRound(round_+1); }
        }
        if(now_-last_rebroadcast_>=cfg_.rebroadcast_ms){ last_rebroadcast_=now_; rebroadcast(); }
        if(now_-last_status_>=cfg_.status_ms){
            last_status_=now_;
            // add from and at to make a different message each time — so transport dedup doesn't swallow it from the second time on
            Json s=Json::object(); s["t"]="status"; s["height"]=(int64_t)st_.height;
            s["from"]=cfg_.id; s["at"]=(int64_t)now_; out_.push_back(s);
        }
        process();
    }

    std::vector<Json> takeOutbox(){ std::vector<Json> o; o.swap(out_); return o; }

    // ── queries ──
    const State& state() const { return st_; }
    uint64_t height() const { return st_.height; }
    int round() const { return round_; }
    const std::string& id() const { return cfg_.id; }
    bool hasCert(uint64_t h) const { return certs_.count(h) || (db_ && db_->get("mesh_blocks", key(h)).type!=Json::NUL); }
    Cert cert(uint64_t h) const {
        auto it=certs_.find(h); if(it!=certs_.end()) return it->second;
        if(db_) return Cert::fromJson(db_->get("mesh_blocks", key(h)));
        return Cert{};
    }
    // command result — ok/error if committed, found=false if not yet
    bool receipt(const std::string& cmd_id, Outcome& out) const {
        auto it=receipts_.find(cmd_id);
        if(it!=receipts_.end()){ out=it->second; return true; }
        // results from before the restart — from the store
        if(db_){
            auto j=db_->get("mesh_receipts", cmd_id);
            if(j.type==Json::OBJ){ out.ok=j.has("ok") && j.obj.at("ok").bval; out.error=j.get_str("error"); return true; }
        }
        return false;
    }
    size_t mempoolSize() const { return mempool_.size(); }
    size_t futureCerts() const { return future_.size(); }
    // number of round records held at this height (proposals, blocks, prevote sets, precommit sets) — to check they don't pile up
    size_t roundRecords() const { return props_.size()+blocks_.size()+pv_.size()+pc_.size(); }
    std::vector<std::string> equivocators() const { return std::vector<std::string>(equivocators_.begin(), equivocators_.end()); }

    // the proposer for this height and round — every node with the same state gets the same answer
    std::string proposer(uint64_t h, int r) const {
        std::vector<std::string> others;
        for(auto&[id,k] : st_.members) if(id!=st_.hub_id) others.push_back(id);
        bool hub_member = st_.isMember(st_.hub_id);
        if(!hub_member){
            if(others.empty()) return "";
            return others[(size_t)((h + (uint64_t)r) % others.size())];
        }
        if(others.empty()) return st_.hub_id;
        bool hub_first = st_.last_proposer==st_.hub_id || h % st_.params.hub_probe_every == 0;
        if(hub_first){
            if(r==0) return st_.hub_id;
            return others[(size_t)((h + (uint64_t)r - 1) % others.size())];
        }
        // while the hub is absent: edges first, and after a full cycle the hub gets a chance too
        size_t n=others.size()+1;
        size_t i=(size_t)((h + (uint64_t)r) % n);
        return i<others.size() ? others[i] : st_.hub_id;
    }

    // build a hub emergency reconfiguration message (used on the hub side)
    static Json makeReconfig(uint64_t height, const std::string& state_hash,
                             const std::map<std::string,std::string>& members, const Signer& hubSign){
        Json m=Json::object(); m["t"]="reconfig"; m["height"]=(int64_t)height; m["state_hash"]=state_hash;
        Json ms=Json::object(); for(auto&[k,v] : members) ms[k]=v; m["members"]=ms;
        m["sig"]=hubSign(reconfigMsg(height,state_hash,ms));
        return m;
    }

private:
    Config cfg_;
    Database* db_=nullptr;
    State st_;
    std::map<std::string,std::string> prev_members_;   // set of members who voted on the previous block (last_commit check)
    std::vector<Vote> last_commit_;                     // precommits for the previous block — carried in the next block

    // round state (current height H = st_.height+1)
    bool started_=false;
    int  round_=0, step_=0;                              // step: 0 propose 1 prevote 2 precommit
    std::map<int,Proposal> props_;
    std::map<std::string,Block> blocks_;
    std::map<int,std::map<std::string,Vote>> pv_, pc_;
    std::string locked_; int locked_round_=-1;
    std::string valid_;  int valid_round_=-1;
    bool pv_timer_=false, pc_timer_=false, lock_done_=false, pending_propose_=false;
    int64_t deadline_=0; int timer_=0;
    int64_t now_=0, last_commit_ms_=0, last_rebroadcast_=0, last_status_=0, last_sync_req_=0;
    mutable uint64_t root_rebuilt_at_=0;       // safety valve for validBlock's root recomputation — once per height
    bool    guard_=false;                      // in safe start (no voting or proposing)
    int64_t last_ahead_ms_=0;                  // when signed traces of a network ahead were last seen
    int64_t last_diverged_log_=-30000;
public:
    bool safeStartGuard() const { return guard_; }
    // memory-only queries that don't touch the store — the transport layer uses these to do store reads outside the consensus lock (meshnet.h receipt, cert)
    bool receiptMem(const std::string& id, Outcome& out) const { auto it=receipts_.find(id); if(it==receipts_.end()) return false; out=it->second; return true; }
    bool certMem(uint64_t h, Cert& out) const { auto it=certs_.find(h); if(it==certs_.end()) return false; out=it->second; return true; }
    Database* store() const { return db_; }
    static std::string certKey(uint64_t h){ return key(h); }
    // what the emergency reconfiguration message signs — the transport layer uses it to pre-check the hub signature outside the lock (meshnet.h prefilter)
    static std::string reconfigSignedMsg(uint64_t h, const std::string& sh, const Json& members){ return reconfigMsg(h, sh, members); }
private:
    std::map<std::string,std::string> signed_;          // "h|r|type" → block signed (no double signing)
    std::map<std::string,Command> mempool_;
    std::vector<std::string> mempool_order_;
    std::map<std::string,int64_t> mempool_at_;           // arrival time (local) — to clean up those stuck unexecutable for long
    std::map<std::string,int> per_signer_;               // pending count per signer
    uint64_t mempool_seq_=0;
    size_t   rb_cursor_=0;                               // how far mempool resending has gone
    std::vector<Proposal> replay_props_;                 // proposals I voted on or made at this height, read by load
    std::set<int> saved_props_;                          // rounds already saved (mesh_walprops)
    std::map<uint64_t,Cert> certs_, future_;
    std::map<uint64_t,int>  future_score_;               // score of future_ (number of valid signatures from the current committee)
    double  sync_tokens_=200; int64_t sync_refill_at_=0;  // catch-up response limit (number of certificates)
    // proposals and votes that arrived one or two heights early — put back in when that height is reached.
    //   Dropping them means the transport layer never hands over the same messages again, so they're lost forever
    //   (measured in random-failure simulation — everyone stalled waiting for each other's votes).
    std::map<uint64_t,std::vector<Proposal>> fprops_;
    std::map<uint64_t,std::vector<Vote>>     fvotes_;
    std::map<uint64_t,Json> reconfigs_;
    std::map<std::string,Outcome> receipts_;
    std::set<std::string> equivocators_;
    std::map<std::string,uint64_t> alive_;           // member → last height at which I saw a valid vote from that member (aliveByMe)
    std::map<std::string,int> omit_;                 // member → consecutive blocks whose last_commit left out a vote I was holding (omitsKnown)
    double  drop_tokens_=200; int64_t drop_refill_at_=0;     // dropToken
    // late precommits (lateOk) — the last LATE_WINDOW heights
    static constexpr uint64_t LATE_WINDOW=8;
    std::vector<Vote> late_;                         // late_commit candidates for the next proposal
    std::set<std::pair<uint64_t,std::string>> credited_;   // (height, voter) — precommits already credited to the signing record (recent window)
    std::map<uint64_t,std::string> hash_at_;               // block hashes at recent heights
    std::vector<Json> out_;
    uint64_t news_=0;                                    // number of newly accepted valid messages — for the relay decision

    // ★ store writes **must** succeed. Database's default policy (LOG) only records failures and returns false
    //   (the hub switches to STRICT but edges keep the default). Ignoring that return value would send out "votes that weren't saved",
    //   and after a restart a different vote could be cast in the same slot — a double vote, permanent ban. Failures become exceptions regardless of store policy.
    //   WebRuntime catches the exception and stops this instance (meshnet.h faultLocked).
    void put_(const char* t, const std::string& k, const Json& v){
        if(!db_->put(t, k, v)) throw std::runtime_error(std::string("mesh: storage write failed: ")+t+"/"+k);
    }
    // ★ distinguishes "absent" from "couldn't read". The store's get just returns null for any failure (couldn't open the file,
    //   corrupt contents, DB query failed). Taking a failure to read the signing record (WAL) as "haven't voted at this height yet" could
    //   cast a vote different from one already cast — a double vote, permanent ban. Failing to read a state row makes that account silently vanish.
    //   If it exists but can't be read, consensus doesn't start (exception). The operator repairs the store, or has that node rejoin with a new key.
    Json get_(const char* t, const std::string& k){
        Json j=db_->get(t, k);
        if(j.type==Json::NUL && db_->exists(t, k))
            throw std::runtime_error(std::string("mesh: stored record exists but cannot be read: ")+t+"/"+k);
        return j;
    }
    static std::string key(uint64_t h){ char b[32]; snprintf(b,sizeof(b),"%012llu",(unsigned long long)h); return b; }
    uint64_t H() const { return st_.height+1; }
    static int quorumOf(size_t n){ return (int)(n*2/3+1); }
    static std::string reconfigMsg(uint64_t h, const std::string& sh, const Json& members){
        return "GWR1|"+std::to_string((unsigned long long)h)+"|"+sh+"|"+members.dump();
    }

    // ── persistence ──
    //   After a restart, voting **differently from what was already signed** breaks safety.
    //   So the signing record and lock are saved before votes go out.
    void saveWal(){
        if(!db_) return;
        Json w=Json::object();
        w["height"]=(int64_t)H(); w["round"]=(int64_t)round_;
        w["locked"]=locked_; w["locked_round"]=(int64_t)locked_round_;
        w["valid"]=valid_;   w["valid_round"]=(int64_t)valid_round_;
        Json s=Json::object(); for(auto&[k,v] : signed_) s[k]=v; w["signed"]=s;
        put_("mesh","wal", w);
    }
    // ── WAL replay ──
    //   Keeping only the signing record (signed_) means after a restart we know "what we voted for" but lose **that block**.
    //   Then we can't cast a different vote in that slot (no double votes), can't commit that block (we don't have it),
    //   and the lock stops us voting for a different block in the next round → stuck forever.
    //   If other members fill the quorum it moves on, but in **a committee of just the hub** (the default state before 3 edges join),
    //   dying or failing a store write between voting and saving the commit meant it could never commit again (reproduced in the JS simulator).
    //   So **the whole proposal** voted on or made (including the block) is saved before the votes, and after a restart it is restored
    //   and the votes in the signing record are cast **identically** again. They're the same votes, so not double votes.
    void saveWalProp(const Proposal& p){
        if(!db_ || !saved_props_.insert(p.round).second) return;
        put_("mesh_walprops", std::to_string(p.round), p.toJson());
    }
    void replayWal(){
        for(auto& p : replay_props_) onProposal(p);              // put back in, re-verifying proposer, signature and block
        replay_props_.clear();
        if(!st_.isMember(cfg_.id)) return;
        std::string pre=std::to_string((unsigned long long)H())+"|";
        std::vector<std::pair<std::string,std::string>> recs(signed_.begin(), signed_.end());
        for(auto& rec : recs){
            const std::string& k=rec.first;
            if(k.compare(0, pre.size(), pre)!=0) continue;
            size_t a=k.find('|'), b=k.rfind('|');
            if(a==std::string::npos || b==a) continue;
            int r=std::atoi(k.substr(a+1, b-a-1).c_str()), type=std::atoi(k.substr(b+1).c_str());
            if(type!=PREVOTE && type!=PRECOMMIT) continue;       // 0 = proposal record
            Vote v; v.type=type; v.height=H(); v.round=r; v.block=rec.second; v.voter=cfg_.id;
            v.sig=cfg_.sign(v.msgFor(st_.chain_id));
            if(v.sig.empty()) continue;
            Json m=Json::object(); m["t"]="vote"; m["v"]=v.toJson(); m["rb"]=(int64_t)now_; out_.push_back(m);
            onVote(v);
        }
        // how far we got in this round
        std::string base=pre+std::to_string(round_)+"|";
        if(signed_.count(base+"2")) step_=2; else if(signed_.count(base+"1")) step_=1;
    }
    // ── saving state (incremental) ──
    //   Before, the **whole** state was rewritten as one blob every block. That's proportional to account count, and even an idle network makes
    //   an empty block every 3 seconds, so with 10k accounts that's about 1MB every 3 seconds — about 29GB a day rewriting the same content.
    //   Now accounts and references are kept separately (mesh_acct, mesh_ref) and **only changed ones** are written. The rest (committee, parameters, height) is small.
    //   So that several writes can be interrupted midway: first record "everything that changes at this height" in **a single write** (state_batch),
    //   then apply them one by one and write state_meta last. On restart, if batch's height is higher than meta's,
    //   apply again from the start — it rewrites the same values, so the result is the same however many times it's done.
    //   (JS simulator section 28: saving cut off at the 0th–4th write and restarted — all matched. 48KB → 0.9KB per empty block.)
    Json stateMeta() const {
        Json m=st_.metaJson();
        Json pm=Json::object(); for(auto&[k,v] : prev_members_) pm[k]=v; m["prev_members"]=pm;
        m["last_commit"]=votesJson(last_commit_);
        return m;
    }
    void saveState(){
        if(!db_) return;
        bool all=false; std::set<std::string> keys;
        st_.takeChanges(all, keys);
        Json batch=Json::object(); batch["height"]=(int64_t)st_.height; batch["meta"]=stateMeta();
        Json acct=Json::object(), refs=Json::array();
        if(all){
            // first save (genesis, or when moving from the old single-blob format) — write everything
            std::set<std::string> names;
            for(auto&[a,m] : st_.bal) names.insert(a);
            for(auto&[a,v] : st_.keys) names.insert(a);
            for(auto&[a,v] : st_.nonces) names.insert(a);
            for(auto&[a,v] : st_.recovery) names.insert(a);
            for(auto&[a,v] : st_.pending_rec) names.insert(a);
            for(auto& a : names) acct[a]=st_.leafValue("a:"+a);
            for(auto& r : st_.refs) refs.push(r);
            batch["full"]=true;
        } else {
            for(auto& k : keys){
                if(k.rfind("a:",0)==0) acct[k.substr(2)]=st_.leafValue(k);            // null if gone
                else if(k.rfind("r:",0)==0 && st_.refs.count(k.substr(2))) refs.push(k.substr(2));
            }
        }
        batch["acct"]=acct; batch["refs"]=refs;
        put_("mesh","state_batch", batch);              // a single write — if it gets this far, this height can be recovered
        applyBatch(batch);
    }
    // same result however many times it's called (must be re-appliable after a restart)
    void applyBatch(const Json& b){
        if(b.has("full") && b.obj.at("full").bval){
            // rewriting everything — clear the old rows first
            for(auto& k : db_->keys("mesh_acct")) db_->del("mesh_acct", k);
            for(auto& k : db_->keys("mesh_ref"))  db_->del("mesh_ref", k);
            db_->del("mesh","state");                       // the old single-blob format — no longer read
        }
        if(b.has("acct") && b.obj.at("acct").type==Json::OBJ)
            for(auto&[a,v] : b.obj.at("acct").obj){
                std::string key=crypto::sha256("a:"+a);         // account names aren't used directly as store keys
                if(v.type==Json::NUL) db_->del("mesh_acct", key);
                else { Json row=Json::object(); row["k"]=a; row["v"]=v; put_("mesh_acct", key, row); }
            }
        if(b.has("refs") && b.obj.at("refs").type==Json::ARR)
            for(auto& r : b.obj.at("refs").arr){
                Json row=Json::object(); row["r"]=r.str;
                put_("mesh_ref", crypto::sha256("r:"+r.str), row);
            }
        put_("mesh","state_meta", b.obj.at("meta"));
    }
    void load(){
        if(!db_) return;
        // if saving was cut off midway (batch ahead of meta), finish applying it
        auto meta=get_("mesh","state_meta");
        auto batch=get_("mesh","state_batch");
        if(batch.type==Json::OBJ && batch.has("meta")
           && (meta.type!=Json::OBJ || batch.get_int("height")>meta.get_int("height"))){
            applyBatch(batch);
            meta=batch.obj.at("meta");
        }
        if(meta.type==Json::OBJ){
            State s; s.loadMeta(meta);
            for(auto& k : db_->keys("mesh_acct")){
                auto row=get_("mesh_acct", k);
                if(row.type==Json::OBJ && row.has("v")) s.setAccountLeaf(row.get_str("k"), row.obj.at("v"));
            }
            for(auto& k : db_->keys("mesh_ref")){
                auto row=get_("mesh_ref", k);
                if(row.type==Json::OBJ) s.refs.insert(row.get_str("r"));
            }
            st_=s; st_.markClean();
            prev_members_.clear();
            if(meta.has("prev_members")) for(auto&[k,v] : meta.obj.at("prev_members").obj) prev_members_[k]=v.str;
            if(meta.has("last_commit")) last_commit_=votesFrom(meta.obj.at("last_commit"));
        } else {
            // old format (whole state in one blob) — read it, and the next save writes everything in the new format (all=true is left as is)
            auto j=get_("mesh","state");
            if(j.type==Json::OBJ && j.has("state")){
                st_=State::fromJson(j.obj.at("state"));
                prev_members_.clear();
                if(j.has("prev_members")) for(auto&[k,v] : j.obj.at("prev_members").obj) prev_members_[k]=v.str;
                if(j.has("last_commit")) last_commit_=votesFrom(j.obj.at("last_commit"));
            }
        }
        auto w=get_("mesh","wal");
        if(w.type==Json::OBJ && (uint64_t)w.get_int("height")==H()){
            round_=(int)w.get_int("round");
            locked_=w.get_str("locked"); locked_round_=(int)w.get_int("locked_round",-1);
            valid_=w.get_str("valid");   valid_round_=(int)w.get_int("valid_round",-1);
            if(w.has("signed")) for(auto&[k,v] : w.obj.at("signed").obj) signed_[k]=v.str;
            // proposals I voted on or made at this height — restored on the first tick (replayWal)
            for(auto& k : db_->keys("mesh_walprops")){
                Proposal p=Proposal::fromJson(get_("mesh_walprops", k));
                if(p.height==H()){ replay_props_.push_back(p); saved_props_.insert(p.round); }
                else db_->del("mesh_walprops", k);
            }
        } else {
            for(auto& k : db_->keys("mesh_walprops")) db_->del("mesh_walprops", k);
        }
        // the saved mempool — in the order received
        std::vector<std::pair<int64_t,Command>> saved;
        for(auto& k : db_->keys("mesh_mempool")){
            auto j=db_->get("mesh_mempool",k);
            if(j.type!=Json::OBJ) continue;
            int64_t s=j.get_int("seq");
            if(s>(int64_t)mempool_seq_) mempool_seq_=(uint64_t)s;
            saved.push_back({s, Command::fromJson(j)});
        }
        std::sort(saved.begin(), saved.end(), [](const std::pair<int64_t,Command>& a, const std::pair<int64_t,Command>& b){ return a.first<b.first; });
        for(auto& [s,c] : saved){
            std::string id=c.id(), why;
            if(dead(c, why)){ db_->del("mesh_mempool", id); continue; }
            addToMempool(id, c, 0);                     // 0 = time unknown — set to now at the first commit
        }
    }

    // ── mempool ──
    //   is this a command that can never succeed. Signature or format errors, references already used, nonces already past.
    //   Insufficient balance or a "next after next" nonce can be resolved once earlier commands commit, so those are kept.
    bool dead(const Command& c, std::string& why) const {
        Outcome o=st_.check(c, H());
        if(o.ok) return false;
        why=o.error;
        if(c.type=="evidence") return true;             // once evidence becomes invalid (already expelled etc.) it never becomes valid again
        if(o.error=="BAD_NONCE"){
            auto nn=st_.nonces.find(c.signer);
            uint64_t cur = nn==st_.nonces.end()?0:nn->second;
            return (uint64_t)c.body.get_int("nonce",0)<=cur;
        }
        return o.error=="DUPLICATE_REF" || o.error=="UNKNOWN_COMMAND" || o.error=="BANNED" || o.error.rfind("BAD_",0)==0;
    }
    //   from_client — submitted by the user directly (submit, or a revive tx carrying that original) or a resend
    std::string admit(const Command& c, bool from_client){
        if(c.type.empty()) return "EMPTY";
        if(c.type=="evict_member") return "EVICT_IS_INTERNAL";      // only proposers add these
        if(cmdBytes(c)>MAX_CMD_BYTES) return "BAD_TOO_LARGE";         // too big to fit in a block (meshledger.h MAX_CMD_BYTES)
        std::string id=c.id();
        Outcome already;
        if(mempool_.count(id)) return "";                              // already there — accept quietly
        // ★ cheap rejections before store lookups. receipt() below **reads the store** if it's not in memory (inside the consensus lock).
        //   Before, that lookup came first, so sending thousands of arbitrary commands over unauthenticated /web/msg caused a store read for each
        //   (a round trip with PostgreSQL) inside the lock. Those with bad signatures or formats can't have results, so drop them first.
        {
            Outcome pre=st_.check(c, H());
            if(!pre.ok && invalidForever(pre.error)) return pre.error;
        }
        // the per-signer limit also comes before the store (memory only)
        if(c.signer!=st_.hub_id && !c.signer.empty()){
            auto ps=per_signer_.find(c.signer);
            if(ps!=per_signer_.end() && ps->second>=(int)cfg_.max_per_signer) return "TOO_MANY_PENDING";
            if(c.body.has("nonce")){
                auto nn=st_.nonces.find(c.signer);
                uint64_t cur = nn==st_.nonces.end()?0:nn->second;
                if((uint64_t)c.body.get_int("nonce",0) > cur+cfg_.max_per_signer) return "NONCE_TOO_FAR";
            }
        }
        // already has a result — but one dropped on expiry is accepted again if **the user directly** resubmits it (resend after topping up the balance).
        //   Neighbors' resends don't revive it: expiry times differ slightly between nodes, so allowing that would let
        //   B's resend revive what A dropped, then A's revive B's, ping-ponging forever.
        if(receipt(id, already) && !(from_client && already.error=="DROPPED_EXPIRED")) return "";
        if(mempool_.size()>=cfg_.max_mempool) return "MEMPOOL_FULL";
        // so one signer can't fill the whole mempool — one registered user could block everyone's requests with MEMPOOL_FULL
        //   using 20,000 commands with far-future nonces. The hub (real-world deposits/withdrawals, joins) is exempt.
        if(c.signer!=st_.hub_id){
            auto ps=per_signer_.find(c.signer);
            if(ps!=per_signer_.end() && ps->second>=(int)cfg_.max_per_signer) return "TOO_MANY_PENDING";
            if(c.body.has("nonce")){
                auto nn=st_.nonces.find(c.signer);
                uint64_t cur = nn==st_.nonces.end()?0:nn->second;
                if((uint64_t)c.body.get_int("nonce",0) > cur+cfg_.max_per_signer) return "NONCE_TOO_FAR";
            }
        }
        std::string why;
        if(dead(c, why)){
            // things like lost double spends are kept as results so they can be looked up (signature errors aren't kept)
            // writes only within a per-second limit — so a user with a key can't drive endless store writes by sending commands signed with past nonces
            if((why=="BAD_NONCE" || why=="DUPLICATE_REF") && dropToken()){ Outcome d; d.error="DROPPED_"+why; setReceipt(id, d); }
            return why;
        }
        addToMempool(id, c, now_);
        news_++;
        // ★ the mempool is saved too. If the node that received a request died right after, the request vanished,
        //   and for a user with consecutive nonces every later request waited forever too
        //   (found in random-failure simulation). To keep "hold it and never lose it", it goes on disk.
        if(db_){ Json j=c.toJson(); j["seq"]=(int64_t)(++mempool_seq_); put_("mesh_mempool", id, j); }
        return "";
    }
    // format or signature errors that can never succeed — no need even to look up result records (admit)
    static bool invalidForever(const std::string& e){
        static const std::set<std::string> s={"BAD_USER_SIGNATURE","BAD_HUB_SIGNATURE","BAD_SIGNATURE","BAD_RECOVERY_SIGNATURE","BAD_CHAIN","UNKNOWN_COMMAND",
            "BAD_ACCOUNTS","BAD_ARGS","BAD_AMOUNT","BAD_ASSET","EVIDENCE_MUST_BE_UNSIGNED","EVICT_MUST_BE_UNSIGNED",
            "DIFFERENT_VOTERS","DIFFERENT_SLOTS","SAME_VOTE"};
        return s.count(e)>0;
    }
    // per-second limit on result records for lost double spends (100 tokens/s, accumulating up to 200)
    bool dropToken(){
        if(drop_refill_at_==0) drop_refill_at_=now_;
        drop_tokens_=std::min<double>(200, drop_tokens_+(double)(now_-drop_refill_at_)*100.0/1000.0);
        drop_refill_at_=now_;
        if(drop_tokens_<1) return false;
        drop_tokens_-=1; return true;
    }
    // results are kept in the store too — so "what happened to my transfer" can be answered even after a restart
    void setReceipt(const std::string& id, const Outcome& o){
        receipts_[id]=o;
        if(receipts_.size()>200000) receipts_.clear();          // memory is only a cache; the store is the source of truth
        if(db_){ Json j=Json::object(); j["ok"]=o.ok; j["error"]=o.error; put_("mesh_receipts", id, j); }
    }
    void dropFromMempool(const std::string& id){
        auto it=mempool_.find(id);
        if(it!=mempool_.end()){
            auto s=per_signer_.find(it->second.signer);
            if(s!=per_signer_.end() && --s->second<=0) per_signer_.erase(s);
            mempool_.erase(it);
        }
        mempool_at_.erase(id);
        if(db_) db_->del("mesh_mempool", id);
    }
    void addToMempool(const std::string& id, const Command& c, int64_t at){
        mempool_[id]=c; mempool_order_.push_back(id); mempool_at_[id]=at; per_signer_[c.signer]++;
    }

    // ── verification ──
    bool voteSigOk(const Vote& v, const std::map<std::string,std::string>& members) const {
        auto k=members.find(v.voter);
        return k!=members.end() && verifyCached(v.msgFor(st_.chain_id), v.sig, k->second);   // the same vote is seen many times via resends, POL and certificates
    }
    bool validBlock(const Block& b) const {
        if(b.height!=H() || b.prev!=st_.last_hash) return false;
        if(b.hash!=b.computeHash() || b.cmds.size()>cfg_.max_cmds) return false;
        // evidence that the proposer and I are in the same state — if different, don't vote for this block.
        //   Thanks to this, a committed block's app_hash is a state root signed by more than 2/3 (the basis for light proofs).
        if(b.app_hash!=st_.root()){
            // maybe my incremental cache is wrong — rebuild from scratch once per height.
            //   A safety valve so a cache defect doesn't become "a node that never votes again". Why only once:
            //   it stops an attack that keeps sending a wrong app_hash to force O(N) recomputation over and over (only the signed proposer can send proposals).
            if(root_rebuilt_at_==H()) return false;
            root_rebuilt_at_=H();
            std::string before=st_.root();
            st_.invalidateRoot();
            std::string after=st_.root();
            if(after!=before) std::fprintf(stderr,"[mesh] fixed a state root cache mismatch (height %llu)\n",(unsigned long long)H());
            if(b.app_hash!=after) return false;
        }
        std::set<std::string> ids; size_t bytes=0;
        for(auto& c : b.cmds){
            // size — one command and the block total. So a betraying proposer can't put out a block too big to receive (not something to vote on)
            size_t cb=cmdBytes(c);
            if(cb>MAX_CMD_BYTES) return false;
            bytes+=cb; if(bytes>MAX_BLOCK_BYTES) return false;
            if(!ids.insert(c.id()).second) return false;
            if(c.type=="evict_member" || c.type=="evidence"){ if(!c.signer.empty()) return false; }
            else if(c.signer.empty() || c.sig.empty()) return false;
        }
        if(!cmdSigsOk(b)) return false;
        if(!b.late_commit.empty() && !lateOk(b.late_commit)) return false;
        if(st_.height==0) return b.last_commit.empty();
        // last_commit has one vote per member — so the block can't be bloated by inserting the same vote tens of thousands of times
        if(b.last_commit.size()>prev_members_.size()) return false;
        std::set<std::string> voters;
        for(auto& v : b.last_commit){
            if(v.type!=PRECOMMIT || v.height!=st_.height || v.block!=st_.last_hash) return false;
            if(!voteSigOk(v, prev_members_)) return false;
            if(!voters.insert(v.voter).second) return false;
        }
        return (int)voters.size() >= quorumOf(prev_members_.size());
    }

    // ★ are the signatures of every command in the block valid.
    //   An honest proposer only includes commands that execute (tryPropose). Before, signatures were only checked for being "non-empty" — so
    //   a lying proposer (the hub, or an edge whose turn it was) could include someone else's command as **a copy with only the signature changed**.
    //   Command IDs don't include the signature, so once that block committed, the ID got a "BAD_USER_SIGNATURE" result,
    //   the real one was removed from every node's mempool, and resubmitting it was refused as "already has a result" — the hub's deposit commands too.
    //   (Measured in the JS simulator section 31 control.) Signature checks are cached (already seen when entering the mempool).
    //   Keys can change within this block (register_key, rotate_key) — follow the key set by earlier commands.
    bool cmdSigsOk(const Block& b) const {
        std::map<std::string,std::string> nk;            // keys registered or changed within this block
        std::map<std::string,std::string> nr;            // recovery keys set within this block
        for(auto& c : b.cmds){
            if(c.type=="evict_member" || c.type=="evidence") continue;
            std::string pl=c.payload(); bool ok=false;
            if(c.type=="recover_key"){                     // signed with the recovery key
                std::string a=c.body.get_str("account"), pk=c.body.get_str("pubkey"), rp;
                auto o=nr.find(c.signer);
                if(o!=nr.end()) rp=o->second; else { auto r=st_.recovery.find(c.signer); if(r!=st_.recovery.end()) rp=r->second.first; }
                if(rp.empty() || !verifyCached(pl, c.sig, rp)) return false;
                auto pd=st_.pending_rec.find(a); auto r=st_.recovery.find(a);
                if(pd!=st_.pending_rec.end() && r!=st_.recovery.end() && pd->second.first==pk && H()>=pd->second.second+r->second.second) nk[a]=pk;
                continue;
            }
            if(c.signer==st_.hub_id && hex64(st_.hub_key) && verifyCached(pl, c.sig, st_.hub_key)) ok=true;
            if(!ok){
                auto n=nk.find(c.signer);
                if(n!=nk.end()) ok=verifyCached(pl, c.sig, n->second);
                else { auto k=st_.keys.find(c.signer); ok = k!=st_.keys.end() && verifyCached(pl, c.sig, k->second); }
            }
            if(!ok) return false;
            std::string acct=c.body.get_str("account"), pub=c.body.get_str("pubkey");
            if(c.type=="rotate_key") nk[acct]=pub;
            if(c.type=="set_recovery") nr[acct]=pub;
            if(c.type=="register_key" && !st_.keys.count(acct) && !nk.count(acct)) nk[acct]=pub;
        }
        return true;
    }

    // ── proposals ──
    void onProposal(const Proposal& p){
        if(p.height>H() && p.height<=H()+2){
            // keep and relay only those with valid signatures (members can change, so the proposer rule is checked again at that height)
            auto pk=st_.members.find(p.proposer);
            if(pk==st_.members.end() || !sign::verifyMessage(p.msgFor(st_.chain_id), p.sig, pk->second)) return;
            auto& a=fprops_[p.height]; if(a.size()<64){ a.push_back(p); news_++; last_ahead_ms_=now_; }
            return;
        }
        if(p.height!=H() || p.round<0) return;
        auto had=props_.find(p.round);
        if(had!=props_.end()){
            // there's already a different proposal in the same slot — if it's a different block signed by the same proposer, it's a double proposal (signed evidence).
            //   Neighbors resend the proposals they receive, so nodes that each got different blocks soon see each other's.
            const Proposal& o=had->second;
            if(o.proposer==p.proposer && o.block.hash!=p.block.hash && hex64(p.block.hash) && !equivocators_.count(p.proposer)){
                auto pk=st_.members.find(p.proposer);
                if(pk!=st_.members.end() && verifyCached(p.msgFor(st_.chain_id), p.sig, pk->second)){
                    equivocators_.insert(p.proposer);
                    const Proposal& a = o.sig<p.sig ? o : p;
                    const Proposal& b = o.sig<p.sig ? p : o;
                    Command e; e.type="evidence"; e.body=Json::object(); e.body["kind"]="proposal";
                    e.body["a"]=a.evidenceJson(); e.body["b"]=b.evidenceJson();
                    if(admit(e, true).empty()){ Json m=Json::object(); m["t"]="tx"; m["cmd"]=e.toJson(); m["revive"]=true; out_.push_back(m); }
                }
            }
            return;
        }
        if(p.proposer!=proposer(p.height, p.round)) return;
        auto k=st_.members.find(p.proposer);
        if(k==st_.members.end() || !sign::verifyMessage(p.msgFor(st_.chain_id), p.sig, k->second)) return;
        if(!hex64(p.block.hash)) return;                 // hashes are 64 hex — strings of arbitrary length aren't accepted
        props_[p.round]=p;
        news_++;
        if(validBlock(p.block)) blocks_[p.block.hash]=p.block;
    }
    void tryPropose(){
        if(!pending_propose_ || proposer(H(),round_)!=cfg_.id) return;
        if(guard_) return;                                // in safe start — don't propose
        Block b; int pol=-1;
        if(valid_round_>=0 && blocks_.count(valid_)){ b=blocks_[valid_]; pol=valid_round_; }
        else {
            // a new block — with nothing to do, wait until idle_block_ms (only in round 0)
            if(now_-last_commit_ms_<cfg_.min_block_gap_ms) return;
            if(round_==0 && mempool_.empty() && now_-last_commit_ms_<cfg_.idle_block_ms && !evictDue()) return;
            b.height=H(); b.prev=st_.last_hash; b.proposer=cfg_.id; b.ts=now_;
            b.last_commit=last_commit_; b.app_hash=st_.root();
            {   // late precommits — only those that pass re-checking with the current committee's keys
                std::vector<Vote> lt; for(auto& v : late_) if(lateCandidate(v) && voteSigOk(v, prev_members_)) lt.push_back(v);
                if(!lt.empty() && lateOk(lt)) b.late_commit=lt;
            }
            State scratch=st_;                    // apply in order as a trial and include only valid ones
            size_t bytes=0;                       // block size cap (MAX_BLOCK_BYTES) — anything over goes to the next block
            for(auto& id : mempool_order_){
                if(b.cmds.size()>=cfg_.max_cmds) break;
                auto it=mempool_.find(id); if(it==mempool_.end()) continue;
                size_t cb=cmdBytes(it->second);
                if(bytes+cb>MAX_BLOCK_BYTES) continue;
                if(scratch.apply(it->second, H()).ok){ b.cmds.push_back(it->second); bytes+=cb; }
            }
            // remove one member that hasn't signed for a long time (one per block — shrink slowly)
            for(auto&[m,k] : st_.members){
                if(m==cfg_.id || b.cmds.size()>=cfg_.max_cmds || aliveByMe(m)) continue;     // members I've seen alive aren't removed
                Command e; e.type="evict_member"; e.body=Json::object(); e.body["id"]=m;
                if(scratch.apply(e, H()).ok){ b.cmds.push_back(e); break; }
            }
            if(cfg_.byz_block) cfg_.byz_block(b);         // tests only
            b.hash=b.computeHash();
        }
        pending_propose_=false;
        // only one block is proposed per slot (height, round) — protected by the WAL just like votes.
        //   Proposing, dying and restarting in the same round would make a new block (different ts, commands),
        //   which is a signed double proposal and grounds for a ban as evidence. If this slot was already proposed, don't propose again.
        std::string pkey=std::to_string((unsigned long long)H())+"|"+std::to_string(round_)+"|0";
        auto done=signed_.find(pkey);
        if(done!=signed_.end() && done->second!=b.hash) return;
        Proposal p; p.height=H(); p.round=round_; p.pol_round=pol; p.block=b; p.proposer=cfg_.id;
        p.sig=cfg_.sign(p.msgFor(st_.chain_id));
        if(p.sig.empty()) return;                        // the signer refused (outside the fence) — don't propose
        signed_[pkey]=b.hash;
        saveWalProp(p);                                  // keep the block too — so it can be restored after a restart
        saveWal();                                       // record before sending out
        Json m=Json::object(); m["t"]="proposal"; m["p"]=p.toJson();
        m["pol"]=polVotes(pol, b.hash);
        out_.push_back(m);
        onProposal(p);
    }
    // evidence that this block got more than 2/3 prevotes in the pol round (including others' votes — votes prove themselves by signature)
    //   Without it: a locked node insists on that block only, and nodes that didn't get the evidence reject its re-proposal,
    //   so rounds go around forever (measured in random-failure simulation — when the original voter restarted and lost its votes).
    Json polVotes(int pol, const std::string& hash) const {
        Json a=Json::array();
        if(pol<0) return a;
        auto it=pv_.find(pol);
        if(it==pv_.end()) return a;
        for(auto&[k,v] : it->second) if(v.block==hash) a.push(v.toJson());
        return a;
    }
    // ── censorship resistance ──
    //   Normally only the hub makes blocks. Then if the hub quietly left out one user's transfers — proposing on time,
    //   voting, breaking no rules at all — that user could never transact. Unlike double votes and double proposals,
    //   "not including" leaves no signed evidence.
    //   So each node checks for itself: if a user command I've held for more than censor_after_ms is left out
    //   (though the block has room) and would still be executable after applying this block, I don't prevote for that proposal (nil).
    //   If more than 1/3 of nodes have that command, the proposal can't get a quorum, and the next round's edge proposer includes it.
    //   The hub isn't expelled — edges take over only what was censored, and the hub keeps leading.
    //   Honest proposers aren't caught: they built from the same state, so if they had that command they'd have included it.
    //   (They may not have received it yet, hence the censor_after_ms margin — propagation takes about a second.)
    //   "Executable after the block" is judged without copying state: excluded if another command from the same signer is in the block (same nonce
    //   race), and amounts hub commands take from that account (hub_transfer, withdraw) are subtracted from the balance in advance.
    //   Deposits and issuance don't hurt executability, so they're no excuse (censorship can't be masked by depositing 1 unit every block).
    bool censors(const Block& b) const {
        if(cfg_.censor_after_ms<=0 || b.cmds.size()>=cfg_.max_cmds) return false;
        std::set<std::string> in, signers; std::map<std::string,int64_t> debit; size_t blockBytes=0;
        for(auto& c : b.cmds){
            in.insert(c.id()); blockBytes+=cmdBytes(c);
            if(c.type=="set_params") return false;                       // if fees change it can't be judged
            if(!c.signer.empty() && c.signer!=st_.hub_id) signers.insert(c.signer);
            int64_t amt=c.body.get_int("amount",0);
            if(c.type=="hub_transfer" && c.body.get_str("asset")!="GOLD") debit[c.body.get_str("from")]+=amt+st_.feeOf(amt);
            if(c.type=="withdraw")     debit[c.body.get_str("account")]+=amt;
        }
        size_t seen=0;
        for(auto& id : mempool_order_){                                  // oldest first
            if(++seen>256) break;
            auto it=mempool_.find(id); if(it==mempool_.end()) continue;
            const Command& c=it->second;
            if(c.signer.empty() || c.signer==st_.hub_id || in.count(id) || signers.count(c.signer)) continue;
            auto at=mempool_at_.find(id);
            if(at==mempool_at_.end() || at->second<=0 || now_-at->second<cfg_.censor_after_ms) continue;
            if(!st_.check(c, H()).ok) continue;
            if(blockBytes+cmdBytes(c)>MAX_BLOCK_BYTES) continue;         // left out for lack of room — not censorship
            if(c.type=="transfer" && c.body.get_str("asset")!="GOLD"){          // for GOLD transfers the check above looks at the balance too
                int64_t amt=c.body.get_int("amount",0);
                auto d=debit.find(c.signer);
                if(st_.balance(c.signer,"USD")-(d==debit.end()?0:d->second) < amt+st_.feeOf(amt)) continue;
            }
            return true;
        }
        return false;
    }
    // ★ have I recently seen a vote signed by that member myself.
    //   The ledger's last_active is updated only through blocks' last_commit, and last_commit is **chosen by the proposer** (it just needs to exceed the quorum).
    //   So a lying hub could keep leaving out one honest member's votes so the ledger shows "not signing",
    //   and expel it after evict_after blocks — and by repeating, shrink the committee at will (JS simulator section 34 control).
    //   Honest nodes that saw that member's votes themselves don't prevote for a new proposal containing such an eviction. Votes spread to everyone, so
    //   if more than 1/3 of nodes saw the live member, the eviction can't get a quorum, and the next round's edge proposer includes those votes.
    //   A member that really disappeared has no votes for anyone to see, so it's expelled as usual.
    bool aliveByMe(const std::string& m) const {
        auto a=alive_.find(m);
        return a!=alive_.end() && a->second+st_.params.evict_after>=H();
    }
    // ★ has the owner of a previous-height precommit I hold been left out of last_commit **again this time**, after the previous block too.
    //   The signing record (State::work — the basis for the operator share) comes from the last_commit the proposer chooses. If a lying hub kept leaving out
    //   one edge's votes, that edge would vote every time and still get a share of 0 (JS simulator section 36 control: e3 0 / e1 89).
    //   Once is forgiven — even an honest proposer may miss a vote that arrived late. Two blocks in a row and I don't prevote.
    //   Then the next round's edge proposer includes that vote and the streak breaks (that edge is recorded in at least half of the blocks).

    bool omitsKnown(const Block& b) const {
        if(omit_.empty()) return false;
        std::set<std::string> in; for(auto& v : b.last_commit) in.insert(v.voter);
        for(auto& v : last_commit_){
            auto o=omit_.find(v.voter);
            if(!in.count(v.voter) && o!=omit_.end() && o->second>=1) return true;
        }
        return false;
    }
    // ── late precommits (late_commit) ──
    //   precommits for blocks in the last LATE_WINDOW heights that haven't made it into the signing record yet (not in any last_commit or earlier late_commit).
    //   v92 looked only at the block before last — votes from edges ~700ms or more one way were more than two blocks late and never got recorded
    //   (JS simulator section 39 control: 700ms e3 1 / e1 194 → 190 / 194). Every judgment uses the same data from the chain:
    //   credited_ and hash_at_ are updated at every commit (noteBlockLate) and rebuilt from saved certificates on restart (rebuildLateCache).
    void noteBlockLate(const Block& b){
        uint64_t h=b.height;
        hash_at_[h]=b.hash;
        if(h>=1) for(auto& v : b.last_commit) credited_.insert({h-1, v.voter});
        for(auto& v : b.late_commit) credited_.insert({v.height, v.voter});
        uint64_t lo = h>LATE_WINDOW+1 ? h-LATE_WINDOW-1 : 0;
        while(!credited_.empty() && credited_.begin()->first<lo) credited_.erase(credited_.begin());
        while(!hash_at_.empty() && hash_at_.begin()->first<lo) hash_at_.erase(hash_at_.begin());
    }
    void rebuildLateCache(){
        credited_.clear(); hash_at_.clear();
        uint64_t from = st_.height>LATE_WINDOW ? st_.height-LATE_WINDOW : 1;
        for(uint64_t k=from; k>=1 && k<=st_.height; k++){ Cert c=cert(k); if(!c.block.hash.empty()) noteBlockLate(c.block); }
    }
    // range, block, and whether recorded (signature checked separately)
    bool lateCandidate(const Vote& v) const {
        if(v.type!=PRECOMMIT || v.height<1 || v.height+1>st_.height || v.height+LATE_WINDOW<st_.height) return false;
        auto hh=hash_at_.find(v.height);
        if(hh==hash_at_.end() || hh->second!=v.block) return false;
        return !credited_.count({v.height, v.voter});
    }
    bool lateOk(const std::vector<Vote>& arr) const {
        if(st_.height<2 || arr.size()>prev_members_.size()*LATE_WINDOW) return false;
        std::set<std::pair<uint64_t,std::string>> seen;
        for(auto& v : arr)
            if(!lateCandidate(v) || !seen.insert({v.height, v.voter}).second || !voteSigOk(v, prev_members_)) return false;
        return true;
    }
    bool wrongEvict(const Block& b) const {
        for(auto& c : b.cmds) if(c.type=="evict_member" && aliveByMe(c.body.get_str("id"))) return true;
        return false;
    }
    bool evictDue() const {
        for(auto&[m,k] : st_.members){
            if(m==cfg_.id || aliveByMe(m)) continue;
            Command e; e.type="evict_member"; e.body=Json::object(); e.body["id"]=m;
            if(st_.check(e, H()).ok) return true;
        }
        return false;
    }

    // ── voting ──
    void vote(int type, const std::string& block){
        if(!st_.isMember(cfg_.id)) return;              // if not a member, only observe
        if(guard_) return;                              // in safe start — may be behind, don't vote
        std::string k=std::to_string((unsigned long long)H())+"|"+std::to_string(round_)+"|"+std::to_string(type);
        auto s=signed_.find(k);
        if(s!=signed_.end() && s->second!=block) return; // never cast a different vote in the same slot
        Vote v; v.type=type; v.height=H(); v.round=round_; v.block=block; v.voter=cfg_.id;
        // make the signature first — if the signer refuses (outside the fence), neither record nor send.
        //   The signature hasn't gone out yet, so making it first is safe. It's recorded in the WAL before going out.
        v.sig=cfg_.sign(v.msgFor(st_.chain_id));
        if(v.sig.empty()) return;
        if(!block.empty()){                              // save the block (proposal) being voted on before the vote
            auto p=props_.find(round_);
            if(p!=props_.end() && p->second.block.hash==block) saveWalProp(p->second);
        }
        signed_[k]=block;
        saveWal();                                       // record before sending out — protected even after a restart
        Json m=Json::object(); m["t"]="vote"; m["v"]=v.toJson(); out_.push_back(m);
        onVote(v);
    }
    void onVote(const Vote& v){
        // a vote's block is nil ("") or a 64-hex hash. Even a member-signed vote can't carry a string of arbitrary length
        //   to be kept and resent.
        if(!v.block.empty() && !hex64(v.block)) return;
        if(v.voter.size()>64) return;
        // ★ liveness — even a late vote for a past height is signed evidence that the member is alive. Votes from a distant edge (hundreds of ms one way)
        //   always arrive after the network has passed that height. Before, such votes were dropped without even recording liveness, so an honest distant edge
        //   that voted every time was expelled as "not signing" — and when the hub died, that edge was exactly the quorum
        //   (JS simulator section 38 control: after it was expelled and the hub died, the remaining two stalled). The value recorded is the vote's height — resending an old vote
        //   doesn't make it newer. Committee members' signatures only (voteSigOk, cached).
        if((v.type==PREVOTE || v.type==PRECOMMIT) && v.height<=H()+2 && v.height+st_.params.evict_after>=H()){
            auto a=alive_.find(v.voter);
            if((a==alive_.end() || a->second<v.height) && voteSigOk(v, st_.members)) alive_[v.voter]=v.height;
        }
        // precommits that arrived late for the previous block — added to the next block's last_commit.
        //   Without this only the 2/3 that arrived first at commit time are recorded, and a node that is alive but slightly slow
        //   is left out every time and eventually expelled as 'not signing'.
        if(v.height==st_.height && st_.height>0 && v.type==PRECOMMIT && v.block==st_.last_hash){
            for(auto& x : last_commit_) if(x.voter==v.voter) return;
            if(voteSigOk(v, prev_members_)){ last_commit_.push_back(v); news_++; alive_[v.voter]=st_.height; }
            return;
        }
        // very late precommits for past heights (last LATE_WINDOW) — if not yet recorded, into the next block's late_commit
        if(v.type==PRECOMMIT && v.height>=1 && v.height+1<=st_.height && v.height+LATE_WINDOW>=st_.height){
            if(!lateCandidate(v)) return;
            for(auto& x : late_) if(x.voter==v.voter && x.height==v.height) return;
            if(voteSigOk(v, prev_members_)){ late_.push_back(v); news_++; }
            return;
        }
        if(v.height!=H()){
            if(v.height>H()){
                if(v.height<=H()+2){
                    auto& a=fvotes_[v.height];
                    if(a.size()<2000 && voteSigOk(v, st_.members)){ a.push_back(v); news_++; last_ahead_ms_=now_; }
                }
                requestSync();
            }
            return;
        }
        if(v.round<0 || (v.type!=PREVOTE && v.type!=PRECOMMIT)) return;
        // rounds too far ahead aren't accepted — one member could fill memory by signing votes for millions of rounds.
        //   Honest nodes never drift this many rounds apart (timeouts grow every round).
        if(v.round>round_+cfg_.max_round_ahead) return;
        if(!voteSigOk(v, st_.members)) return;
        alive_[v.voter]=H();                             // members only (voteSigOk) — size is bounded by committee size
        auto& book = v.type==PREVOTE ? pv_[v.round] : pc_[v.round];
        auto it=book.find(v.voter);
        if(it!=book.end()){
            if(it->second.block!=v.block && equivocators_.insert(v.voter).second){
                // signed evidence — put it on the ledger to remove that member and ban its key. The order is normalized so whichever node
                //   makes it, it's the same command (same ID) → even if several nodes find it at once, it merges into one.
                const Vote& a = it->second.sig<v.sig ? it->second : v;
                const Vote& b = it->second.sig<v.sig ? v : it->second;
                Command e; e.type="evidence"; e.body=Json::object();
                e.body["a"]=a.toJson(); e.body["b"]=b.toJson();
                if(admit(e, true).empty()){ Json m=Json::object(); m["t"]="tx"; m["cmd"]=e.toJson(); m["revive"]=true; out_.push_back(m); }
            }
            return;
        }
        book[v.voter]=v;
        news_++;
    }
    int count(const std::map<int,std::map<std::string,Vote>>& book, int r, const std::string& blk) const {
        auto it=book.find(r); if(it==book.end()) return 0;
        int n=0; for(auto&[k,v] : it->second) if(v.block==blk) n++; return n;
    }
    int countAny(const std::map<int,std::map<std::string,Vote>>& book, int r) const {
        auto it=book.find(r); return it==book.end()?0:(int)it->second.size();
    }

    // ── rounds ──
    int64_t proposeTimeout(int r) const {
        int64_t t=cfg_.propose_timeout_ms + (int64_t)r*cfg_.round_step_ms;
        if(r==0 && mempool_.empty()) t+=cfg_.idle_block_ms;   // when idle, wait for an empty block
        return t;
    }
    // when a height stalls for long (waiting for a quorum), rounds keep increasing. Each round piles up proposals, blocks (up to 400KB)
    //   and votes, and they weren't cleared until the height changed — memory grew in proportion to the stall time.
    //   Rounds older than keep_rounds are dropped. The rounds of the lock and valid value (their prevotes as evidence) and their blocks are kept.
    void pruneRounds(){
        int cut=round_-cfg_.keep_rounds;
        if(cut<=0) return;
        // also keep the prevotes of the round a remaining proposal relies on (pol_round) — needed to vote on that re-proposal
        std::set<int> pol;
        for(auto&[r,p] : props_) if(r>=cut && p.pol_round>=0) pol.insert(p.pol_round);
        auto old=[&](int r){ return r<cut && r!=valid_round_ && r!=locked_round_ && !pol.count(r); };
        for(auto it=props_.begin(); it!=props_.end();) it = old(it->first) ? props_.erase(it) : std::next(it);
        for(auto it=pv_.begin();    it!=pv_.end();)    it = old(it->first) ? pv_.erase(it)    : std::next(it);
        for(auto it=pc_.begin();    it!=pc_.end();)    it = old(it->first) ? pc_.erase(it)    : std::next(it);
        // trim the restart replay records too — saved proposals (mesh_walprops) and the signing record.
        //   Within one height rounds only move forward. There's no voting again in past rounds, so dropping those records is safe.
        for(auto it=saved_props_.begin(); it!=saved_props_.end();){
            if(old(*it)){ if(db_) db_->del("mesh_walprops", std::to_string(*it)); it=saved_props_.erase(it); }
            else ++it;
        }
        std::string pre=std::to_string((unsigned long long)H())+"|";
        for(auto it=signed_.begin(); it!=signed_.end();){
            const std::string& k=it->first;
            size_t a=k.find('|'), b=k.rfind('|');
            bool drop = k.compare(0, pre.size(), pre)==0 && a!=std::string::npos && b!=a
                        && old(std::atoi(k.substr(a+1, b-a-1).c_str()));
            it = drop ? signed_.erase(it) : std::next(it);
        }
        std::set<std::string> live; live.insert(valid_); live.insert(locked_);
        for(auto&[r,p] : props_) live.insert(p.block.hash);
        for(auto it=blocks_.begin(); it!=blocks_.end();) it = live.count(it->first) ? std::next(it) : blocks_.erase(it);
    }
    void startRound(int r){
        round_=r; step_=0;
        pruneRounds();
        pv_timer_=pc_timer_=lock_done_=false;
        timer_=1; deadline_=now_+proposeTimeout(r);
        pending_propose_ = proposer(H(),r)==cfg_.id;
        saveWal();
    }

    void process(){
        for(int guard=0; guard<16; guard++){
            if(!processOnce()) break;
        }
    }
    // applies one rule at a time, and returns true if the state changed
    bool processOnce(){
        int q=st_.quorum();
        // 1) commit — a block that got more than 2/3 precommits in any round
        for(auto&[r,book] : pc_){
            std::map<std::string,int> tally;
            for(auto&[k,v] : book) if(!v.block.empty()) tally[v.block]++;
            for(auto&[h,n] : tally){
                if(n<q) continue;
                auto b=blocks_.find(h);
                if(b==blocks_.end()){ requestSync(); continue; }   // didn't receive the block — fetch it
                std::vector<Vote> votes;
                for(auto&[k,v] : book) if(v.block==h) votes.push_back(v);
                Block blk=b->second;
                guard_=false;                // committed by gathering votes at my own height — at the front of the network (safe start released)
                commit(blk, votes);          // commit clears pc_, so exit right away
                return true;
            }
        }
        // 2) f+1 or more at a higher round — we've fallen behind, so follow
        {
            std::map<int,std::set<std::string>> seen;
            for(auto&[r,book] : pv_) if(r>round_) for(auto&[k,v] : book) seen[r].insert(k);
            for(auto&[r,book] : pc_) if(r>round_) for(auto&[k,v] : book) seen[r].insert(k);
            for(auto&[r,s] : seen) if((int)s.size()>=st_.fPlusOne()){ startRound(r); return true; }
        }
        // 3) prevote on the proposal
        if(step_==0){
            auto p=props_.find(round_);
            if(p!=props_.end()){
                const std::string& v=p->second.block.hash;
                bool ok=blocks_.count(v)>0;
                if(p->second.pol_round<0){
                    // censorship check only on new proposals. Re-proposals of a block that already got 2/3 prevotes (pol_round>=0)
                    //   are followed as is — the lock rule's liveness isn't touched. A nil vote is always safe.
                    vote(PREVOTE, ok && (locked_round_<0 || locked_==v) && !censors(p->second.block) && !wrongEvict(p->second.block) && !omitsKnown(p->second.block) ? v : "");
                    step_=1; return true;
                }
                if(p->second.pol_round<round_ && count(pv_, p->second.pol_round, v)>=q){
                    vote(PREVOTE, ok && (locked_round_<=p->second.pol_round || locked_==v) ? v : "");
                    step_=1; return true;
                }
            }
        }
        // 4) more than 2/3 prevotes gathered but no agreement in sight — set a timeout
        if(step_==1 && !pv_timer_ && countAny(pv_,round_)>=q){
            pv_timer_=true; timer_=2; deadline_=now_+cfg_.vote_timeout_ms+(int64_t)round_*cfg_.round_step_ms;
            return true;
        }
        // 5) more than 2/3 prevotes for one block — lock and precommit
        {
            auto p=props_.find(round_);
            if(!lock_done_ && step_>=1 && p!=props_.end()){
                const std::string& v=p->second.block.hash;
                if(blocks_.count(v) && count(pv_,round_,v)>=q){
                    lock_done_=true;
                    if(step_==1){ locked_=v; locked_round_=round_; vote(PRECOMMIT, v); step_=2; }
                    valid_=v; valid_round_=round_;
                    saveWal();
                    return true;
                }
            }
        }
        // 6) more than 2/3 nil prevotes — give up this round
        if(step_==1 && count(pv_,round_,"")>=q){ vote(PRECOMMIT,""); step_=2; return true; }
        // 7) more than 2/3 precommits gathered but no commit — timeout to the next round
        if(!pc_timer_ && countAny(pc_,round_)>=q){
            pc_timer_=true; timer_=3; deadline_=now_+cfg_.vote_timeout_ms+(int64_t)round_*cfg_.round_step_ms;
            return true;
        }
        return false;
    }

    // ── commit ──
    //   taken by value — the block the caller passes is inside blocks_, and blocks_ is cleared here.
    void commit(Block b, std::vector<Vote> votes){
        // who was left out — previous-height precommits I held (last_commit_) that aren't in this block's last_commit (omitsKnown)
        {
            std::set<std::string> in; for(auto& v : b.last_commit) in.insert(v.voter);
            for(auto& v : last_commit_){ if(in.count(v.voter)) omit_.erase(v.voter); else omit_[v.voter]++; }
            for(auto it=omit_.begin(); it!=omit_.end();) it = st_.isMember(it->first) ? std::next(it) : omit_.erase(it);
        }
        // order of application: activity record → commands → height. Every node does it in the same order.
        prev_members_=st_.members;
        uint64_t nh=H();
        for(auto& v : b.last_commit)
            if(st_.isMember(v.voter) && st_.last_active[v.voter]<nh-1) st_.last_active[v.voter]=nh-1;
        if(st_.isMember(b.proposer)) st_.last_active[b.proposer]=nh;
        for(auto& v : b.last_commit) if(st_.isMember(v.voter)) st_.work[v.voter]++;     // basis for the operator share — precommit signatures
        for(auto& v : b.late_commit) if(st_.isMember(v.voter)){
            st_.work[v.voter]++;                                                         // late-arriving precommits too
            if(st_.last_active[v.voter]<v.height) st_.last_active[v.voter]=v.height;    // the activity record too (eviction decisions) — that vote's height
        }
        {   // late votes not yet included (within the window) + previous-height precommits this block left out → late_commit candidates for the next block
            std::set<std::string> in; for(auto& v : b.last_commit) in.insert(v.voter);
            std::set<std::pair<uint64_t,std::string>> used; for(auto& v : b.late_commit) used.insert({v.height, v.voter});
            std::vector<Vote> keep;
            for(auto& v : late_) if(!used.count({v.height, v.voter}) && v.height+LATE_WINDOW>=nh) keep.push_back(v);
            for(auto& v : last_commit_) if(!in.count(v.voter)) keep.push_back(v);
            late_.swap(keep);
        }
        noteBlockLate(b);
        // a failure because of a bad signature isn't that ID's result (IDs don't include the signature — the real one may exist separately).
        //   validBlock blocks such blocks, but here too no result is recorded and the real one in the mempool isn't removed.
        std::set<std::string> forged;                                  // IDs to neither record a result for nor remove from the mempool
        std::vector<std::pair<const Command*,Outcome>> results;
        for(auto& c : b.cmds){
            Outcome o=st_.apply(c, nh);
            if(!o.ok && (o.error=="BAD_USER_SIGNATURE" || o.error=="BAD_HUB_SIGNATURE" || o.error=="BAD_RECOVERY_SIGNATURE")){ forged.insert(c.id()); continue; }
            results.push_back({&c, o});
        }
        st_.height=nh; st_.last_hash=b.hash; st_.last_proposer=b.proposer;
        // ★ commands that failed within the block but **can still succeed** aren't recorded as results and stay in the mempool.
        //   An honest proposer only includes what executes (tryPropose). A lying proposer could put a correctly signed command
        //   where it will fail — put the same user's nonce 2 before nonce 1 and nonce 2 is BAD_NONCE.
        //   Before, that failure stayed as the ID's final result and was removed from every mempool, so resubmitting it was refused
        //   (same body = same ID. Measured in the JS simulator section 32 control). Judged against the state after applying the whole block.
        std::vector<Command> retry;
        for(auto& r : results){
            const Command& c=*r.first; std::string why;
            if(!r.second.ok && c.type!="evict_member" && !dead(c, why)){ forged.insert(c.id()); retry.push_back(c); continue; }
            setReceipt(c.id(), r.second);
        }

        Cert cert; cert.block=b; cert.precommits=votes;
        certs_[nh]=cert;
        if(certs_.size()>64) certs_.erase(certs_.begin());    // older ones are read from the store
        if(db_) put_("mesh_blocks", key(nh), cert.toJson());
        last_commit_=votes;
        for(auto& c : b.cmds){ std::string id=c.id(); if(!forged.count(id)) dropFromMempool(id); }
        // mempool re-check — commands that can no longer succeed are removed along with a result.
        //   (The losing side of a double spend: the same nonce was already used.) Otherwise they'd stay in the mempool forever
        //   and the user would never get a result. Judged against the same committed state, so every node reaches the same conclusion.
        //   Also, those that sat unexecutable (insufficient balance, earlier nonce not arrived) for more than mempool_ttl_ms are removed
        //   — so they don't occupy space forever and force signature re-checks every block. This can differ between nodes, but
        //   it touches only the mempool, not state. If it commits later on another node, the result is overwritten by the committed result.
        {
            std::vector<std::string> gone;
            for(auto& [id,c] : mempool_){
                std::string why;
                if(dead(c, why)){ Outcome d; d.error="DROPPED_"+why; setReceipt(id, d); gone.push_back(id); continue; }
                auto at=mempool_at_.find(id);
                if(at==mempool_at_.end() || at->second<=0){ mempool_at_[id]=now_; continue; }   // first check after a restart
                if(now_-at->second>cfg_.mempool_ttl_ms && !st_.check(c, H()).ok){
                    Outcome d; d.error="DROPPED_EXPIRED"; setReceipt(id, d); gone.push_back(id);
                }
            }
            for(auto& id : gone) dropFromMempool(id);
        }
        std::vector<std::string> keep;
        for(auto& id : mempool_order_) if(mempool_.count(id)) keep.push_back(id);
        mempool_order_.swap(keep);
        for(auto& c : retry) if(!mempool_.count(c.id())) admit(c, false);       // if this node hadn't received it, add it now
        // (broadcasting the certificate to the whole network on every commit was removed — vote sets differ per node so it couldn't even be deduplicated:
        //  n² sends. Lagging nodes get them from neighbors via status → sync_req.)

        // prepare the next height
        props_.clear(); blocks_.clear(); pv_.clear(); pc_.clear();
        locked_.clear(); locked_round_=-1; valid_.clear(); valid_round_=-1;
        for(auto it=signed_.begin(); it!=signed_.end();){
            uint64_t sh=std::strtoull(it->first.c_str(),nullptr,10);
            if(sh<=nh) it=signed_.erase(it); else ++it;
        }
        last_commit_ms_=now_;
        saveState();
        // clear the proposal records **after** saving state (if it dies in between, load discards records whose height doesn't match)
        if(db_) for(auto& k : db_->keys("mesh_walprops")) db_->del("mesh_walprops", k);
        saved_props_.clear();
        startRound(0);
        // put back proposals and votes for this height that arrived early and were held
        for(auto it=fprops_.begin(); it!=fprops_.end();) it = it->first<H() ? fprops_.erase(it) : std::next(it);
        for(auto it=fvotes_.begin(); it!=fvotes_.end();) it = it->first<H() ? fvotes_.erase(it) : std::next(it);
        for(auto it=future_.begin(); it!=future_.end();){
            if(it->first<H()){ future_score_.erase(it->first); it=future_.erase(it); } else ++it;
        }
        {
            std::vector<Proposal> fp; std::vector<Vote> fv;
            auto a=fprops_.find(H()); if(a!=fprops_.end()){ fp.swap(a->second); fprops_.erase(a); }
            auto b2=fvotes_.find(H()); if(b2!=fvotes_.end()){ fv.swap(b2->second); fvotes_.erase(b2); }
            for(auto& p : fp) onProposal(p);
            for(auto& v : fv) onVote(v);
        }
        // if the next certificate was received in advance, apply it too
        { Cert c; if(takeFuture(H(), c)) onCert(c); }
    }

    // ── catch-up ──
    //   Certificates arrive over unauthenticated /web/msg. So
    //     · count signatures first (cheap and cached) — so garbage can't trigger validBlock's state-root comparison and recomputation safety valve
    //     · things that can't be verified yet (heights ahead, or without a quorum of the current committee) are **scored** and kept only within limits.
    //       score = number of valid signatures from the current committee. Forged signatures score 0, so they can't push out real ones.
    //       (Before, up to 256 were kept unverified — hundreds of MB from 1MB garbage, real certificates overwritten,
    //        and used as "evidence" for emergency reconfiguration.)
    int certScore(const Cert& c) const {
        if(c.block.cmds.size()>cfg_.max_cmds || c.precommits.size()>st_.members.size()*4+16) return -1;
        if(c.block.hash!=c.block.computeHash()) return -1;
        std::set<std::string> v;
        for(auto& x : c.precommits)
            if(x.type==PRECOMMIT && x.height==c.block.height && x.block==c.block.hash && !v.count(x.voter) && voteSigOk(x, st_.members))
                v.insert(x.voter);
        return (int)v.size();
    }
    void bufferCert(const Cert& c, int score){
        uint64_t h=c.block.height;
        if(score<1 || h>H()+64) return;
        auto s=future_score_.find(h);
        if(s!=future_score_.end() && s->second>=score) return;          // an equal or better one is already there
        future_[h]=c; future_score_[h]=score;
        last_ahead_ms_=now_;                            // a later certificate signed by the current committee — I'm behind
        while(future_.size()>64){ auto last=std::prev(future_.end()); future_score_.erase(last->first); future_.erase(last); }
    }
    bool takeFuture(uint64_t h, Cert& out){
        auto f=future_.find(h); if(f==future_.end()) return false;
        out=f->second; future_.erase(f); future_score_.erase(h); return true;
    }
    void onCert(const Cert& c){
        uint64_t h=c.block.height;
        if(h<=st_.height) return;
        if(h>H()){ bufferCert(c, certScore(c)); requestSync(); return; }
        if(c.block.cmds.size()>cfg_.max_cmds || c.precommits.size()>st_.members.size()*4+16) return;
        std::set<std::string> voters; std::vector<Vote> good;
        for(auto& v : c.precommits){
            if(v.type!=PRECOMMIT || v.height!=h || v.block!=c.block.hash) continue;
            if(voters.count(v.voter) || !voteSigOk(v, st_.members)) continue;
            voters.insert(v.voter); good.push_back(v);
        }
        if((int)voters.size()<st_.quorum()){
            // no quorum of the current committee — it may have been signed by a new committee after emergency reconfiguration. Kept as evidence.
            if(c.block.hash==c.block.computeHash()) bufferCert(c, (int)voters.size());
            return;
        }
        // receiving and applying what others already committed = I was behind (safe start stays on)
        last_ahead_ms_=now_;
        if(!validBlock(c.block)){
            // signed by a quorum of my committee yet it doesn't fit my state — my ledger differs from the network's
            //   (a hub that lost its store and started from a different genesis, etc.). Safe start isn't released, so it doesn't vote.
            if(guard_ && now_-last_diverged_log_>=30000){
                last_diverged_log_=now_;
                std::fprintf(stderr,"[mesh] the network's commit certificate (height %llu) doesn't match my state — waiting without voting. "
                                    "The store holds a different ledger from the network (recovery needed).\n",(unsigned long long)h);
            }
            return;
        }
        commit(c.block, good);
    }
    void onStatus(uint64_t their){
        if(their>st_.height) requestSync();
    }
    void requestSync(){
        if(now_-last_sync_req_<500) return;
        last_sync_req_=now_;
        Json m=Json::object(); m["t"]="sync_req"; m["from"]=(int64_t)H();
        m["by"]=cfg_.id; m["at"]=(int64_t)now_;          // so repeated requests aren't dropped as duplicates
        out_.push_back(m);
    }
    //   sync_req arrives unauthenticated, and one small request turns into 20 certificates (store reads + sends to every neighbor).
    //   Sending it repeatedly with only `at` changed is an amplification attack → answer only within cfg_.sync_certs_per_s tokens per second.
    //   An honest lagging node asks again every 500ms and gets 20 at a time, so it catches up fine within this limit.
    //   re — which request this answers. Answers go to every neighbor, so another node far behind also receives one and drops it (outside its
    //   holding range). But the transport layer remembers those bytes as "already seen", so when that node later reaches that height and
    //   asks again, the identical answer gets swallowed → catch-up stalls for a dedup window (2 minutes) at a time (measured in JS simulator random failures).
    //   So the answer's bytes differ for every request.
    void onSyncReq(uint64_t from, const std::string& re){
        if(from==0 || from>st_.height) return;
        if(sync_refill_at_==0) sync_refill_at_=now_;
        sync_tokens_ = std::min<double>(cfg_.sync_certs_per_s*2,
                         sync_tokens_ + (double)(now_-sync_refill_at_)*cfg_.sync_certs_per_s/1000.0);
        sync_refill_at_=now_;
        for(uint64_t h=from; h<=st_.height && h<from+20; h++){
            if(sync_tokens_<1) break;
            auto rc=reconfigs_.find(h-1);
            if(rc!=reconfigs_.end()) out_.push_back(rc->second);
            if(!hasCert(h)) break;
            Json m=Json::object(); m["t"]="cert"; m["c"]=cert(h).toJson(); m["re"]=re; out_.push_back(m);
            sync_tokens_-=1;
        }
    }

    // ── emergency reconfiguration (hub-signed) ──
    //   If more than 2/3 vanish at once and commits stop, consensus alone can't recover by itself
    //   (if it could resolve that case by itself, a network split would let both sides proceed separately and fork).
    //   So the last resort is a signature from the center (the hub): the hub resets the membership of nodes stuck
    //   at the same height in the same state. Accepted only after stall_ms of being stuck.
    //   If the hub abuses this (reconfiguring while things run fine), the signed message itself is the evidence.
    void onReconfig(const Json& m){
        // order matters — this message also arrives over unauthenticated /web/msg. Cheap checks → hub signature → state root.
        //   (Before, the whole state was serialized and hashed before checking the signature — a flood of fake reconfigs could hold the consensus lock)
        uint64_t h=(uint64_t)m.get_int("height");
        if(h!=st_.height) return;
        if(!m.has("members") || m.obj.at("members").type!=Json::OBJ) return;
        const Json& ms=m.obj.at("members");
        if(ms.obj.empty()) return;
        if(!hex64(st_.hub_key) || !sign::verifyMessage(reconfigMsg(h, m.get_str("state_hash"), ms), m.get_str("sig"), st_.hub_key)) return;
        if(m.get_str("state_hash")!=st_.root()) return;         // only nodes stuck in the same state (incremental root — cheap)
        bool stalled = now_-last_commit_ms_>=cfg_.stall_ms;
        // evidence — we already received the next-height certificate **actually signed** by a quorum of the new committee.
        //   (Before, merely having something held at that height counted as evidence — even unverified garbage)
        bool evidenced=false;
        {
            auto fc=future_.find(H());
            if(fc!=future_.end()){
                std::map<std::string,std::string> nm;
                for(auto&[k,v] : ms.obj) if(hex64(v.str) && !st_.isBanned(k, v.str)) nm[k]=v.str;
                std::set<std::string> vs;
                for(auto& x : fc->second.precommits)
                    if(x.type==PRECOMMIT && x.height==H() && x.block==fc->second.block.hash && voteSigOk(x, nm)) vs.insert(x.voter);
                evidenced = !nm.empty() && (int)vs.size()>=quorumOf(nm.size());
            }
        }
        if(!stalled && !evidenced) return;
        std::map<std::string,std::string> nm;
        for(auto&[k,v] : ms.obj) if(hex64(v.str) && !st_.isBanned(k, v.str)) nm[k]=v.str;   // banned keys and identities can't be revived even by reconfiguration
        if(nm.empty()) return;                                  // no reconfiguration if no members would remain
        st_.members=nm;
        for(auto&[k,v] : st_.members) st_.last_active[k]=st_.height;
        reconfigs_[h]=m;
        news_++;
        props_.clear(); blocks_.clear(); pv_.clear(); pc_.clear();
        saveState();
        out_.push_back(m);                                      // pass it on to other stuck nodes too
        // ★ go to the next round instead of back to round 0.
        //   We already voted nil in earlier rounds at this height, so going back to round 0
        //   the no-double-signing rule would block new votes and stall forever (measured in simulation).
        //   Within one height rounds only move forward.
        startRound(round_+1);
        { Cert c; if(takeFuture(H(), c)) onCert(c); }
    }

    // ── resending ──
    //   rb (time) is added to make a different message each time. The transport layer passes the same message only once,
    //   so if the first was lost or the receiver dropped it because it wasn't at that height yet, an identical resend would be blocked forever.
    void rebroadcast(){
        // the current round's proposal — whoever's it is. Spread one hop at a time per neighbor
        //   (relaying covers only "valid ones seen for the first time", so if lost on one hop a neighbor's resend fills in).
        auto p=props_.find(round_);
        if(p!=props_.end()){
            Json m=Json::object(); m["t"]="proposal"; m["p"]=p->second.toJson();
            m["pol"]=polVotes(p->second.pol_round, p->second.block.hash);
            m["rb"]=(int64_t)now_; out_.push_back(m);
        }
        // votes — mine: all recent rounds at this height; others': the current and previous round.
        //   A node that missed an earlier round's prevotes can't justify a lock formed in that round.
        for(auto* book : {&pv_, &pc_}){
            for(auto& [r, votes] : *book){
                if(r<round_-30) continue;
                for(auto& [voter, v] : votes){
                    if(voter!=cfg_.id && r<round_-1) continue;
                    Json m=Json::object(); m["t"]="vote"; m["v"]=v.toJson(); m["rb"]=(int64_t)now_;
                    out_.push_back(m);
                }
            }
        }
        // evidence (POL) for the valid value I hold — spreads others' votes again too
        if(valid_round_>=0){
            auto it=pv_.find(valid_round_);
            if(it!=pv_.end())
                for(auto&[k,v] : it->second) if(v.block==valid_){
                    Json m=Json::object(); m["t"]="vote"; m["v"]=v.toJson(); m["rb"]=(int64_t)now_; out_.push_back(m);
                }
        }
        // spread the mempool again too — the proposer may not have received it yet.
        //   50 at a time, **continuing** where it left off. Before, it always sent the first 50 — if unexecutable commands
        //   sat in those slots, later commands whose first propagation was lost were never spread again.
        size_t total=mempool_order_.size();
        for(size_t i=0; i<total && i<50; i++){
            auto it=mempool_.find(mempool_order_[(rb_cursor_+i)%total]); if(it==mempool_.end()) continue;
            Json m=Json::object(); m["t"]="tx"; m["cmd"]=it->second.toJson(); m["rb"]=(int64_t)now_; out_.push_back(m);
        }
        rb_cursor_ = total>50 ? (rb_cursor_+50)%total : 0;
    }
};

} // namespace mesh
