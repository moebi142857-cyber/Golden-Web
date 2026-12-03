#pragma once
// ═══════════════════════════════════════════════════
// meshledger.h — web ledger: a deterministic state machine every node runs identically
//
//   In web mode the ledger lives not in one place (the hub) but on **every node**.
//   Once consensus (meshbft.h) fixes the order of commands, each node feeds the same commands into this state machine
//   in the same order and gets **byte-for-byte the same state**. So
//     · even if the hub disappears, the ledger is replicated on every live node
//     · whichever node computes it, the result (success, insufficient balance, etc.) is the same
//
//   Determinism rules (break them and nodes' states diverge)
//     · integers only (no floating point). Never read the clock or random numbers
//     · iterate only with std::map (sorted order)
//     · a command's validity is decided only from its signature and the current state
//
//   Who signs what — "central yet decentralized"
//     transfer / burn_gold / the user's own key (neither edges nor the hub can forge it)
//     rotate_key             key changes are owner-only too. The hub only registers a key the first time and can't change it
//     deposit / withdraw /   hub key — bank deposits/withdrawals, account registration and node joins
//     register_key /         touch the real world, so the center (the hub) is responsible
//     hub_transfer /         (hub_transfer = transfer for a custodial account with no key — refused for accounts with a key.
//                             withdraw also needs the owner's approval signature if the account has a key)
//     mint_gold / add_member(s) /
//     set_params
//     evict_member           no signature — every node checks the condition (a member who hasn't signed for a long time)
//                            against the same state
//     evidence               no signature — proof that a member signed two different votes for the same slot (height, round, type).
//                            That member is removed and its key is never readmitted (banned)
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <set>
#include <vector>
#include <sstream>
#include <algorithm>
#include <mutex>
#include <deque>
#include <unordered_set>
#include "crypto.h"
#include "json.h"
#include "signing.h"

namespace mesh {

// ★ amount cap — 2^53−1 (minor). Two reasons:
//   (1) overflow: amounts are int64 but had no cap. A transfer near 9.2×10^18 overflowed "amount+fee" to a negative number,
//       passed the balance check (balance < negative), and then **subtracted a negative** from the sender's balance, creating money.
//       Any registered user could do it with just their own signature.
//   (2) precision: state is stored and hashed as JSON (double). Integers above 2^53 change value when saved and read back,
//       so a restarted node's state root diverges.
//   Totals are bounded too, not just individual amounts (cumulative deposits, cumulative issuance) — then no balance can leave this range.
//   About 90 trillion in USD, about 90 million in GOLD (8 decimals).
inline constexpr int64_t MAX_AMOUNT = 9007199254740991LL;

inline const std::string& ZERO(){ static const std::string z(64,'0'); return z; }
inline bool hex64(const std::string& s){ return s.size()==64 && crypto::is_hex(s); }

// signature check cache — remembers only **true** results (same key, signature and message always give the same answer → no effect on determinism).
//   Mempool commands are re-checked at every commit (dead re-check) and every proposal (scratch apply). With 20k of them that's
//   tens of thousands of Ed25519 verifications per block — caching cuts it to one SHA-256 each.
//   key = sha256(public key 64 | signature 128 | message). The first two are fixed length, so boundaries are unambiguous.
inline bool verifyCached(const std::string& msg, const std::string& sig, const std::string& pub){
    if(!hex64(pub) || sig.size()!=128) return sign::verifyMessage(msg, sig, pub);
    static std::mutex mu;
    static std::unordered_set<std::string> ok;
    static std::deque<std::string> order;
    std::string k=crypto::sha256(pub+sig+msg);
    { std::lock_guard<std::mutex> lk(mu); if(ok.count(k)) return true; }
    if(!sign::verifyMessage(msg, sig, pub)) return false;
    std::lock_guard<std::mutex> lk(mu);
    if(ok.insert(k).second){
        order.push_back(k);
        if(order.size()>200000){ ok.erase(order.front()); order.pop_front(); }
    }
    return true;
}

// user and member identifiers. System accounts starting with '@' can't be named directly in commands.
inline bool validId(const std::string& s){
    if(s.empty() || s.size()>64 || s[0]=='.' || s[0]=='@') return false;
    for(char c : s){
        bool ok=(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.';
        if(!ok) return false;
    }
    return true;
}

// vote signing message — **the same as** meshbft.h's Vote::msg (kept here so the state machine can verify double-vote evidence)
// ★ chain identifier (chain) — everything signed carries "which ledger it belongs to".
//   Before, no vote, proposal or command had a value pointing to the ledger. If the same key was also used on another GoldenWeb ledger (a test network, or
//   this ledger after the hub recreated the genesis):
//     · a transfer signed on that ledger could be resubmitted here (if account, key and nonce matched)
//     · a vote cast on that ledger points to a **different block** at the same height and round → here it becomes double-vote evidence and that member is
//       permanently banned. Recreating the genesis would hit every member.
//   An empty chain means the old format (tests, old genesis).
inline std::string voteMsg(const std::string& chain, int type, uint64_t height, int round, const std::string& block, const std::string& voter){
    std::ostringstream o;
    if(chain.empty()) o<<"GWV1|"; else o<<"GWV2|"<<chain<<'|';
    o<<type<<'|'<<height<<'|'<<round<<'|'<<block<<'|'<<voter; return o.str();
}
inline std::string voteMsg(int type, uint64_t height, int round, const std::string& block, const std::string& voter){
    return voteMsg(std::string(), type, height, round, block, voter);
}

// proposal signing message — the same as meshbft.h's Proposal::msg (for verifying double-proposal evidence)
inline std::string proposalMsg(const std::string& chain, uint64_t height, int round, int pol_round, const std::string& block_hash, const std::string& proposer){
    std::ostringstream o;
    if(chain.empty()) o<<"GWP1|"; else o<<"GWP2|"<<chain<<'|';
    o<<height<<'|'<<round<<'|'<<pol_round<<'|'<<block_hash<<'|'<<proposer; return o.str();
}
inline std::string proposalMsg(uint64_t height, int round, int pol_round, const std::string& block_hash, const std::string& proposer){
    return proposalMsg(std::string(), height, round, pol_round, block_hash, proposer);
}

// withdrawal approval message — the owner signs withdrawals from an account with a key (gwwallet withdraw-auth)
inline std::string withdrawAuthMsg(const std::string& account, int64_t amount_minor, const std::string& ref, const std::string& chain=std::string()){
    std::ostringstream o;
    if(chain.empty()) o<<"GWWD1|"; else o<<"GWWD2|"<<chain<<'|';
    o<<account<<'|'<<amount_minor<<'|'<<ref; return o.str();
}

namespace Sys {
    inline const char* FEE    = "@fee_revenue";
    inline const char* BANK   = "@bank";            // boundary with the real bank (negative = total deposited)
    inline const char* GOLD_ISSUANCE = "@gold_issuance";
    inline const char* GOLD_BURNED   = "@gold_burned";
}

// ═══════════════════════════════════════
//  commands
// ═══════════════════════════════════════
struct Command {
    std::string type;       // transfer, hub_transfer, deposit, withdraw, register_key,
                            // mint_gold, burn_gold, add_member, add_members, evict_member, set_params
    Json        body;
    std::string signer;     // account ID or hub ID. Empty for evict_member
    std::string sig;

    // Json::dump sorts keys (std::map) and prints integers deterministically → usable as the canonical form
    std::string payload() const { return "GWC1|"+type+"|"+signer+"|"+body.dump(); }
    std::string id() const { return crypto::sha256(payload()); }
    void signWith(const std::string& secret_hex){ sig=sign::signMessage(payload(), secret_hex); }

    Json toJson() const {
        Json j=Json::object();
        j["type"]=type; j["body"]=body; j["signer"]=signer; j["sig"]=sig;
        return j;
    }
    static Command fromJson(const Json& j){
        Command c;
        if(j.type!=Json::OBJ) return c;
        c.type=j.get_str("type"); c.signer=j.get_str("signer"); c.sig=j.get_str("sig");
        c.body = j.has("body") ? j.obj.at("body") : Json::object();
        return c;
    }
};

// ★ size caps — one command, one block.
//   Any extra fields can be added to a command's signed body, and the ledger ignores unknown fields. So a "valid transfer" carrying
//   900KB of useless fields was possible. If a proposer put it in a block, the proposal message exceeded the HTTP body limit (1MB),
//   neighbors couldn't receive it, and the round failed. The transfer was still valid, so the next proposer included it too — one registered user
//   could stop the whole network forever with one command. Even 500 normal-size commands could push a block over the limit.
//   Every node judges with the same numbers (part of block validity). Set below the transport limits (256KB batches, 1MB bodies).
inline constexpr size_t MAX_CMD_BYTES   = 8*1024;       // one command (canonical form + signature)
inline constexpr size_t MAX_BLOCK_BYTES = 400*1024;     // total of a block's commands
inline size_t cmdBytes(const Command& c){ return c.payload().size()+c.sig.size(); }

struct Params {
    int64_t  fee_bps=150;           // transfer fee 1.5%
    int64_t  min_fee=1;             // minimum fee (minor)
    int64_t  trade_burn_bps=100;    // fraction burned each time GOLD comes in (1%)
    uint64_t evict_after=20;        // a member with no commit signature for this many heights is removed
    uint64_t hub_probe_every=10;    // even while the hub is absent, give the hub the first chance to propose at this interval
    // target supply — keeps the amount of GOLD near the target (same rule as the hub's central mode). 0 = off.
    //   effective burn rate = trade_burn_bps × circulation / target (burns more when over, less when under, capped at max_trade_burn_bps)
    //   when circulation reaches the target, issuance is refused. When burning reduces circulation, issuance is possible again.
    int64_t  gold_target=0;         // GOLD minor
    int64_t  max_trade_burn_bps=2000;
    // can GOLD move between users. The default is **no** — option A (internal credit, asset.h): central mode blocks GOLD transfers too.
    //   If the circulation policy changes, turn it on with a hub-signed set_params (same rule on every node). When on, every transfer pays the trade burn.
    int64_t  gold_transfer=0;
    // operator share — fraction of transfer fees accumulated since the last payout that goes to edge operators (the rest stays in @fee_revenue as the hub's share)
    int64_t  operator_share_bps=5000;

    Json toJson() const {
        Json j=Json::object();
        j["fee_bps"]=(int64_t)fee_bps; j["min_fee"]=(int64_t)min_fee;
        j["trade_burn_bps"]=(int64_t)trade_burn_bps;
        j["gold_target"]=(int64_t)gold_target; j["max_trade_burn_bps"]=(int64_t)max_trade_burn_bps;
        j["evict_after"]=(int64_t)evict_after; j["hub_probe_every"]=(int64_t)hub_probe_every;
        j["gold_transfer"]=(int64_t)gold_transfer; j["operator_share_bps"]=(int64_t)operator_share_bps;
        return j;
    }
    static Params fromJson(const Json& j){
        Params p;
        if(j.type!=Json::OBJ) return p;
        p.fee_bps=j.get_int("fee_bps",150); p.min_fee=j.get_int("min_fee",1);
        p.trade_burn_bps=j.get_int("trade_burn_bps",100);
        p.gold_target=j.get_int("gold_target",0); p.max_trade_burn_bps=j.get_int("max_trade_burn_bps",2000);
        p.evict_after=(uint64_t)j.get_int("evict_after",20);
        p.hub_probe_every=(uint64_t)j.get_int("hub_probe_every",10);
        if(p.hub_probe_every==0) p.hub_probe_every=1;
        p.gold_transfer=j.get_int("gold_transfer",0)==1 ? 1 : 0;
        p.operator_share_bps=j.get_int("operator_share_bps",5000);
        return p;
    }
};

// recovery key wait (blocks) — setting a new key with the recovery key requires waiting this long, during which the owner can block it with the current key
inline constexpr uint64_t RECOVERY_MIN_DELAY=1000, RECOVERY_MAX_DELAY=10000000;

struct Outcome { bool ok=false; std::string error; };

// ═══════════════════════════════════════
//  state
// ═══════════════════════════════════════
class State {
public:
    std::map<std::string, std::map<std::string,int64_t>> bal;   // account → asset → minor
    std::map<std::string, std::string> keys;                     // account → user signing public key
    std::map<std::string, uint64_t>    nonces;                   // account → last nonce used
    // recovery key (optional, v99) — a recovery key and waiting block count the owner set personally. The hub isn't involved.
    std::map<std::string, std::pair<std::string,uint64_t>> recovery;      // account → (recovery public key, wait)
    std::map<std::string, std::pair<std::string,uint64_t>> pending_rec;   // account → (new key, start height)
    std::map<std::string, std::string> members;                  // consensus member → public key
    std::map<std::string, uint64_t>    last_active;              // member → last height at which it signed a commit
    std::map<std::string, uint64_t>    work;                     // member → commit-vote signatures since the last payout (basis for the operator share)
    std::map<std::string, std::string> payout;                   // member → account that receives the operator share (set by the hub at join)
    std::string chain_id;                                        // this ledger's identifier (set in the genesis) — goes into signatures
    std::string hub_id="hub", hub_key;                           // central authority (kept even when not a member)
    std::set<std::string> refs;                                  // deposit/withdrawal/issuance references (prevents duplicates)
    // expelled for double votes or double proposals — both the public key (64 hex) and the member identity ("id:<member>").
    //   Banning only the key would let that edge make a new consensus key and rejoin right away (the join API authenticates edges by API key).
    //   An identity ban is lifted only by the hub operator with a pardon command. The hub itself can't be pardoned.
    std::set<std::string> banned;
    bool isBanned(const std::string& id, const std::string& pubkey) const { return banned.count(pubkey)>0 || banned.count("id:"+id)>0; }
    Params   params;
    uint64_t height=0;
    std::string last_hash=ZERO();
    std::string last_proposer;                                   // proposer of the previous block — used by the hub-first rule
    int64_t  gold_minted=0, gold_burned=0;
    int64_t  fee_accrued=0;                                      // transfer fees accumulated since the last payout (USD minor)

    int64_t balance(const std::string& a, const std::string& asset) const {
        auto i=bal.find(a); if(i==bal.end()) return 0;
        auto k=i->second.find(asset); return k==i->second.end()?0:k->second;
    }
    bool isMember(const std::string& id) const { return members.count(id)>0; }
    // Byzantine quorum: more than 2/3 of n. With n≥3f+1 it tolerates f traitors or failures
    int quorum() const { int n=(int)members.size(); return n*2/3+1; }
    // if at least this many are at a higher round, at least one honest node is there
    int fPlusOne() const { int n=(int)members.size(); return n-quorum()+1; }

    int64_t feeOf(int64_t amount) const {
        int64_t f=(int64_t)((__int128)amount*params.fee_bps/10000);
        return f<params.min_fee ? params.min_fee : f;
    }
    // circulation = issued − burned (equals the total GOLD accounts actually hold)
    int64_t circulating() const { return gold_minted-gold_burned; }
    // effective trade burn rate — the default if the target is off, proportional to circulation if on (same formula as the hub's central mode)
    int64_t effBurnBps() const {
        int64_t base=params.trade_burn_bps;
        if(base<=0) return 0;
        int64_t cap = params.max_trade_burn_bps>0 ? params.max_trade_burn_bps : 10000;
        if(cap>10000) cap=10000;
        if(params.gold_target<=0) return base<cap ? base : cap;
        int64_t c=circulating(); if(c<0) c=0;
        __int128 e=(__int128)base*c/params.gold_target;
        if(e>(__int128)cap) e=cap;
        return (int64_t)e;
    }
    int64_t burnOf(int64_t amount) const {
        return (int64_t)((__int128)amount*effBurnBps()/10000);
    }
    // the most that can be issued now under the target supply (before burn). -1 if the target is off (no limit).
    //   Part burns on receipt, so up to where the net increase doesn't exceed the room = room / (1 − burn rate)
    int64_t mintRoom() const {
        if(params.gold_target<=0) return -1;
        int64_t room=params.gold_target-circulating();
        if(room<=0) return 0;
        int64_t bb=effBurnBps();
        __int128 gross = bb<10000 ? (__int128)room*10000/(10000-bb) : (__int128)room;
        // rounding down can overshoot by 1 unit — reduce until the net increase doesn't exceed the room
        while(gross>0 && gross-(gross*bb/10000) > (__int128)room) gross--;
        return (int64_t)gross;
    }

    // ── canonical form · hash ──
    Json toJson() const {
        Json j=Json::object();
        Json b=Json::object();
        for(auto&[a,m] : bal){ Json x=Json::object(); for(auto&[s,v] : m) x[s]=(int64_t)v; b[a]=x; }
        j["bal"]=b;
        Json k=Json::object(); for(auto&[a,v] : keys) k[a]=v; j["keys"]=k;
        Json n=Json::object(); for(auto&[a,v] : nonces) n[a]=(int64_t)v; j["nonces"]=n;
        Json rc=Json::object(); for(auto&[a,v] : recovery){ Json x=Json::object(); x["pub"]=v.first; x["delay"]=(int64_t)v.second; rc[a]=x; } j["recovery"]=rc;
        Json pr=Json::object(); for(auto&[a,v] : pending_rec){ Json x=Json::object(); x["pub"]=v.first; x["at"]=(int64_t)v.second; pr[a]=x; } j["pending_rec"]=pr;
        Json m=Json::object(); for(auto&[a,v] : members) m[a]=v; j["members"]=m;
        Json la=Json::object(); for(auto&[a,v] : last_active) la[a]=(int64_t)v; j["last_active"]=la;
        putWork(j);
        Json r=Json::array(); for(auto& x : refs) r.push(x); j["refs"]=r;
        Json bn=Json::array(); for(auto& x : banned) bn.push(x); j["banned"]=bn;
        j["chain_id"]=chain_id; j["hub_id"]=hub_id; j["hub_key"]=hub_key; j["params"]=params.toJson();
        j["height"]=(int64_t)height; j["last_hash"]=last_hash; j["last_proposer"]=last_proposer;
        j["gold_minted"]=(int64_t)gold_minted; j["gold_burned"]=(int64_t)gold_burned; j["fee_accrued"]=(int64_t)fee_accrued;
        return j;
    }
    void putWork(Json& j) const {
        Json w=Json::object(); for(auto&[a,v] : work) w[a]=(int64_t)v; j["work"]=w;
        Json p=Json::object(); for(auto&[a,v] : payout) p[a]=v; j["payout"]=p;
    }
    void getWork(const Json& j){
        work.clear(); payout.clear();
        if(j.has("work") && j.obj.at("work").type==Json::OBJ) for(auto&[a,v] : j.obj.at("work").obj) work[a]=(uint64_t)v.num;
        if(j.has("payout") && j.obj.at("payout").type==Json::OBJ) for(auto&[a,v] : j.obj.at("payout").obj) payout[a]=v.str;
    }
    static State fromJson(const Json& j){
        State s;
        if(j.type!=Json::OBJ) return s;
        if(j.has("bal")) for(auto&[a,m] : j.obj.at("bal").obj) for(auto&[k,v] : m.obj) s.bal[a][k]=(int64_t)v.num;
        if(j.has("keys")) for(auto&[a,v] : j.obj.at("keys").obj) s.keys[a]=v.str;
        if(j.has("nonces")) for(auto&[a,v] : j.obj.at("nonces").obj) s.nonces[a]=(uint64_t)v.num;
        if(j.has("recovery") && j.obj.at("recovery").type==Json::OBJ)
            for(auto&[a,v] : j.obj.at("recovery").obj) s.recovery[a]={v.get_str("pub"),(uint64_t)v.get_int("delay")};
        if(j.has("pending_rec") && j.obj.at("pending_rec").type==Json::OBJ)
            for(auto&[a,v] : j.obj.at("pending_rec").obj) s.pending_rec[a]={v.get_str("pub"),(uint64_t)v.get_int("at")};
        if(j.has("members")) for(auto&[a,v] : j.obj.at("members").obj) s.members[a]=v.str;
        if(j.has("last_active")) for(auto&[a,v] : j.obj.at("last_active").obj) s.last_active[a]=(uint64_t)v.num;
        if(j.has("refs")) for(auto& x : j.obj.at("refs").arr) s.refs.insert(x.str);
        if(j.has("banned")) for(auto& x : j.obj.at("banned").arr) s.banned.insert(x.str);
        s.chain_id=j.get_str("chain_id");
        s.hub_id=j.get_str("hub_id","hub"); s.hub_key=j.get_str("hub_key");
        if(j.has("params")) s.params=Params::fromJson(j.obj.at("params"));
        s.height=(uint64_t)j.get_int("height"); s.last_hash=j.get_str("last_hash",ZERO());
        s.last_proposer=j.get_str("last_proposer");
        s.gold_minted=j.get_int("gold_minted"); s.gold_burned=j.get_int("gold_burned");
        s.fee_accrued=j.get_int("fee_accrued"); s.getWork(j);
        return s;
    }
    std::string hash() const { return crypto::sha256("GWS1|"+toJson().dump()); }

    // ── state root (incremental Merkle) ──
    //   hash() serializes the whole state — O(N) per block as accounts grow. So blocks carry
    //   this root (app_hash). Leaves are split into 256 buckets, and only buckets containing changed leaves
    //   are recomputed → cost per block is (accounts changed × bucket size).
    //     leaf keys   "a:<account>"  {bal, key, nonce}      — everything about one account
    //             "r:<ref>"  deposit/withdrawal/issuance references (the duplicate-prevention set)
    //             "members"  {members, last_active}  — consensus committee (light verification counts the quorum here)
    //             "g"        hub, parameters, height, issuance/burn totals
    //     leaf hash  sha256("GWL|"+key+"|"+value.dump())
    //     bucket hash  sha256("GWB|"+ sorted "key:leafhash;" entries)     bucket number = first byte of sha256(key)
    //     root     sha256("GWR2|"+ 256 bucket hashes)
    //   proof = leaf value + that bucket's (key, leaf hash) list + 256 bucket hashes. About 16KB + bucket size, regardless of account count.
    //   "members" and "g" are small and recomputed every time (fields the consensus layer changes directly, so no marking can be missed).
    //   Accounts and references are marked by apply(). If bal/keys/nonces/refs are changed anywhere else, call invalidateRoot().
    //   hash() (full serialization) remains for test reference values and rare paths. Paths that external requests reach use only root().
    static int bucketOf(const std::string& k){
        std::string h=crypto::sha256(k);
        return std::stoi(h.substr(0,2), nullptr, 16);
    }
    static std::string leafHash(const std::string& k, const Json& v){ return crypto::sha256("GWL|"+k+"|"+v.dump()); }
    static std::string bucketHash(const std::map<std::string,std::string>& b){
        std::string s="GWB|"; for(auto&[k,h] : b){ s+=k; s+=':'; s+=h; s+=';'; }
        return crypto::sha256(s);
    }
    static std::string rootOf(const std::vector<std::string>& bh){
        std::string s="GWR2|"; for(auto& h : bh) s+=h; return crypto::sha256(s);
    }
    // leaf value — NUL if absent (leaf deleted)
    Json leafValue(const std::string& k) const {
        if(k.rfind("a:",0)==0){
            std::string a=k.substr(2); Json j=Json::object(); bool any=false;
            auto b=bal.find(a);
            if(b!=bal.end()){ any=true; Json x=Json::object(); for(auto&[s,v] : b->second) x[s]=(int64_t)v; j["bal"]=x; }
            auto kk=keys.find(a);   if(kk!=keys.end()){ any=true; j["key"]=kk->second; }
            auto n=nonces.find(a);  if(n!=nonces.end()){ any=true; j["nonce"]=(int64_t)n->second; }
            auto r=recovery.find(a);   if(r!=recovery.end()){ any=true; Json x=Json::object(); x["pub"]=r->second.first; x["delay"]=(int64_t)r->second.second; j["rec"]=x; }
            auto pr=pending_rec.find(a); if(pr!=pending_rec.end()){ any=true; Json x=Json::object(); x["pub"]=pr->second.first; x["at"]=(int64_t)pr->second.second; j["prec"]=x; }
            return any ? j : Json();
        }
        if(k.rfind("r:",0)==0) return refs.count(k.substr(2)) ? Json(true) : Json();
        if(k=="members"){
            Json j=Json::object();
            Json m=Json::object(); for(auto&[a,v] : members) m[a]=v; j["members"]=m;
            Json la=Json::object(); for(auto&[a,v] : last_active) la[a]=(int64_t)v; j["last_active"]=la;
            Json bn=Json::array(); for(auto& x : banned) bn.push(x); j["banned"]=bn;
            j["chain"]=chain_id;                         // light verification learns the vote signature format from here (a leaf carried in proofs)
            putWork(j);                                  // the basis for the operator share goes in the committee leaf too — edge operators can check it with a light proof
            return j;
        }
        if(k=="g"){
            Json j=Json::object();
            j["chain_id"]=chain_id; j["hub_id"]=hub_id; j["hub_key"]=hub_key; j["params"]=params.toJson();
            j["height"]=(int64_t)height; j["last_hash"]=last_hash; j["last_proposer"]=last_proposer;
            j["gold_minted"]=(int64_t)gold_minted; j["gold_burned"]=(int64_t)gold_burned; j["fee_accrued"]=(int64_t)fee_accrued;
            return j;
        }
        return Json();
    }
    void touch(const std::string& k) const { chg_.keys.insert(k); if(rc_.built) rc_.dirty.insert(k); }
    void touchAcct(const std::string& a) const { touch("a:"+a); }
    void invalidateRoot() const { rc_=RootCache(); }

    // ── for storage: leaves changed since the last save ──
    //   To avoid rewriting the whole state every block (proportional to account count), write only changed accounts and references (meshbft.h saveState).
    //   all — everything must be written (a newly created state, genesis). Call markClean() on state read from the store.
    void takeChanges(bool& all, std::set<std::string>& changed) const {     // (named so it doesn't clash with the member keys)
        all=chg_.all; changed.clear(); changed.swap(chg_.keys); chg_.all=false;
    }
    void markClean() const { chg_.all=false; chg_.keys.clear(); }
    // everything except accounts and references (small — proportional to committee size)
    Json metaJson() const {
        Json j=Json::object();
        Json m=Json::object(); for(auto&[a,v] : members) m[a]=v; j["members"]=m;
        Json la=Json::object(); for(auto&[a,v] : last_active) la[a]=(int64_t)v; j["last_active"]=la;
        Json bn=Json::array(); for(auto& x : banned) bn.push(x); j["banned"]=bn;
        j["chain_id"]=chain_id; j["hub_id"]=hub_id; j["hub_key"]=hub_key; j["params"]=params.toJson();
        j["height"]=(int64_t)height; j["last_hash"]=last_hash; j["last_proposer"]=last_proposer;
        j["gold_minted"]=(int64_t)gold_minted; j["gold_burned"]=(int64_t)gold_burned; j["fee_accrued"]=(int64_t)fee_accrued;
        putWork(j);
        return j;
    }
    void loadMeta(const Json& j){
        members.clear(); last_active.clear(); banned.clear();
        if(j.has("members")) for(auto&[a,v] : j.obj.at("members").obj) members[a]=v.str;
        if(j.has("last_active")) for(auto&[a,v] : j.obj.at("last_active").obj) last_active[a]=(uint64_t)v.num;
        if(j.has("banned")) for(auto& x : j.obj.at("banned").arr) banned.insert(x.str);
        chain_id=j.get_str("chain_id");
        hub_id=j.get_str("hub_id","hub"); hub_key=j.get_str("hub_key");
        if(j.has("params")) params=Params::fromJson(j.obj.at("params"));
        height=(uint64_t)j.get_int("height"); last_hash=j.get_str("last_hash",ZERO());
        last_proposer=j.get_str("last_proposer");
        gold_minted=j.get_int("gold_minted"); gold_burned=j.get_int("gold_burned");
        fee_accrued=j.get_int("fee_accrued"); getWork(j);
    }

    // ── operator fee payout plan ──
    //   share = transfer fees accumulated since the last payout (fee_accrued) × operator_share_bps. Recipients = members with a payout account and a
    //   signing record (work), in proportion to signature count (rounded down — leftover remainder stays in @fee_revenue). The hub **can't pick the amounts**: the payout command only sets the timing.
    //   The hub itself has no payout account and gets no share (the hub's share is the remainder — @fee_revenue).
    int64_t payoutPlan(std::map<std::string,int64_t>& pay) const {
        pay.clear();
        int64_t pool=(int64_t)((__int128)fee_accrued*params.operator_share_bps/10000);
        if(pool<=0 || balance(Sys::FEE,"USD")<pool) return 0;
        __int128 W=0;
        for(auto&[m,w] : work){ auto p=payout.find(m); if(w>0 && p!=payout.end() && validId(p->second)) W+=w; }
        if(W==0) return 0;
        int64_t total=0;
        for(auto&[m,w] : work){
            auto p=payout.find(m); if(w==0 || p==payout.end() || !validId(p->second)) continue;
            int64_t x=(int64_t)((__int128)pool*w/W);
            if(x>0){ pay[m]=x; total+=x; }
        }
        return total;
    }
    // restores one account leaf — the reverse of leafValue("a:<account>")
    void setAccountLeaf(const std::string& a, const Json& v){
        if(v.type!=Json::OBJ) return;
        if(v.has("bal")){ auto& m=bal[a]; for(auto&[k,x] : v.obj.at("bal").obj) m[k]=(int64_t)x.num; }
        if(v.has("key")) keys[a]=v.get_str("key");
        if(v.has("nonce")) nonces[a]=(uint64_t)v.get_int("nonce");
        if(v.has("rec") && v.obj.at("rec").type==Json::OBJ){ const Json& x=v.obj.at("rec"); recovery[a]={x.get_str("pub"),(uint64_t)x.get_int("delay")}; }
        if(v.has("prec") && v.obj.at("prec").type==Json::OBJ){ const Json& x=v.obj.at("prec"); pending_rec[a]={x.get_str("pub"),(uint64_t)x.get_int("at")}; }
    }

    std::string root() const {
        auto& c=rc_;
        if(!c.built){
            c.leaves.assign(256, std::map<std::string,std::string>()); c.bh.assign(256, std::string());
            std::set<std::string> ks={"members","g"};
            for(auto&[a,m] : bal) ks.insert("a:"+a);
            for(auto&[a,v] : keys) ks.insert("a:"+a);
            for(auto&[a,v] : nonces) ks.insert("a:"+a);
            for(auto&[a,v] : recovery) ks.insert("a:"+a);
            for(auto&[a,v] : pending_rec) ks.insert("a:"+a);
            for(auto& r : refs) ks.insert("r:"+r);
            for(auto& k : ks){ Json v=leafValue(k); if(v.type!=Json::NUL) c.leaves[bucketOf(k)][k]=leafHash(k,v); }
            for(int i=0;i<256;i++) c.bh[i]=bucketHash(c.leaves[i]);
            c.built=true; c.dirty.clear();
            return rootOf(c.bh);
        }
        c.dirty.insert("members"); c.dirty.insert("g");
        std::set<int> changed;
        for(auto& k : c.dirty){
            int b=bucketOf(k); Json v=leafValue(k);
            if(v.type==Json::NUL) c.leaves[b].erase(k); else c.leaves[b][k]=leafHash(k,v);
            changed.insert(b);
        }
        c.dirty.clear();
        for(int b : changed) c.bh[b]=bucketHash(c.leaves[b]);
        return rootOf(c.bh);
    }

    // light proof — the account leaf and committee leaf, each one's bucket, and all bucket hashes. The root equals the app_hash of block height+1.
    Json proveAccount(const std::string& acct) const {
        std::string r=root();
        Json p=Json::object();
        p["account"]=acct; p["height"]=(int64_t)height; p["root"]=r;
        auto leafJ=[&](const std::string& k){
            Json j=Json::object(); j["key"]=k; j["value"]=leafValue(k);
            int b=bucketOf(k); j["bucket"]=(int64_t)b;
            Json e=Json::object(); for(auto&[kk,h] : rc_.leaves[b]) e[kk]=h; j["entries"]=e;
            return j;
        };
        p["acct"]=leafJ("a:"+acct);
        p["members"]=leafJ("members");
        Json bh=Json::array(); for(auto& h : rc_.bh) bh.push(h); p["buckets"]=bh;
        return p;
    }

    // recovery key state — shown by balance lookups and the wallet. The owner can block it only **when they notice** (v100).
    //   {recovery:{pub,delay}, pending:{pub, started_at, due_at, blocks_left}} — empty object if none
    Json recoveryJson(const std::string& a, uint64_t now_height) const {
        Json j=Json::object();
        auto r=recovery.find(a);
        if(r!=recovery.end()){ Json x=Json::object(); x["pub"]=r->second.first; x["delay"]=(int64_t)r->second.second; j["recovery"]=x; }
        auto pd=pending_rec.find(a);
        if(pd!=pending_rec.end()){
            uint64_t delay = r!=recovery.end() ? r->second.second : 0, due=pd->second.second+delay;
            Json x=Json::object(); x["pub"]=pd->second.first; x["started_at"]=(int64_t)pd->second.second; x["due_at"]=(int64_t)due;
            x["blocks_left"]=(int64_t)(due>now_height ? due-now_height : 0);
            j["pending"]=x;
        }
        return j;
    }

    // total per asset — must always be 0 (double-entry invariant)
    std::map<std::string,int64_t> sums() const {
        std::map<std::string,int64_t> s;
        for(auto&[a,m] : bal) for(auto&[k,v] : m) s[k]+=v;
        return s;
    }

    // ── command checks ──
    //   height is the height of the block this command goes into (for evict decisions)
    Outcome check(const Command& c, uint64_t at_height) const {
        auto fail=[](const std::string& e){ Outcome o; o.error=e; return o; };
        auto okv=[](){ Outcome o; o.ok=true; return o; };
        const Json& b=c.body;
        auto hubSigned=[&]()->bool{
            return c.signer==hub_id && hex64(hub_key) && verifyCached(c.payload(), c.sig, hub_key);
        };
        auto userSigned=[&](const std::string& acct)->bool{
            auto k=keys.find(acct);
            return c.signer==acct && k!=keys.end() && verifyCached(c.payload(), c.sig, k->second);
        };
        auto nonceOk=[&](const std::string& acct)->bool{
            auto n=nonces.find(acct);
            uint64_t cur = n==nonces.end()?0:n->second;
            return (uint64_t)b.get_int("nonce",-1)==cur+1;
        };
        auto freshRef=[&]()->bool{ std::string r=b.get_str("ref"); return !r.empty() && r.size()<=128 && !refs.count(r); };
        int64_t amount=b.get_int("amount",0);
        // common to all commands — amounts over the cap never enter any calculation (see the MAX_AMOUNT comment)
        if(amount>MAX_AMOUNT) return fail("BAD_AMOUNT");
        // the signed body's chain must be this ledger's — so commands signed on another ledger can't be reused here.
        //   For unsigned commands (evict_member, evidence), the vote and proposal signatures inside are bound to the chain.
        if(!chain_id.empty() && c.type!="evict_member" && c.type!="evidence" && b.get_str("chain")!=chain_id) return fail("BAD_CHAIN");

        if(c.type=="transfer" || c.type=="hub_transfer"){
            std::string from=b.get_str("from"), to=b.get_str("to");
            if(!validId(from)||!validId(to)||from==to) return fail("BAD_ACCOUNTS");
            if(amount<=0) return fail("BAD_AMOUNT");
            // ★ asset — USD if absent, GOLD if "GOLD". Before, this field wasn't looked at: web mode had no way at all
            //   to move GOLD, and a transfer signed with {asset:"GOLD"} quietly moved **USD** (JS simulator section 33 control).
            //   Refused if not a string or an unknown asset.
            std::string asset = b.has("asset") ? b.get_str("asset","?") : std::string("USD");
            if(asset!="USD" && asset!="GOLD") return fail("BAD_ASSET");
            if(asset=="GOLD" && params.gold_transfer!=1) return fail("BAD_GOLD_TRANSFER_DISABLED");   // option A — no transfers by default
            if(c.type=="transfer"){
                if(!userSigned(from)) return fail("BAD_USER_SIGNATURE");
                if(!nonceOk(from))    return fail("BAD_NONCE");
            } else {
                if(!hubSigned())      return fail("BAD_HUB_SIGNATURE");
                // ★ the only things a hub signature alone can move are **custodial accounts with no key**.
                //   Before, this check didn't exist, so even money in accounts with their own keys could be moved with just a hub signature
                //   (if the hub key was stolen or an admin decided to, every account could be emptied — user keys protected nothing).
                if(keys.count(from))  return fail("BAD_KEYED_ACCOUNT");
                if(!freshRef())       return fail("DUPLICATE_REF");
            }
            if(asset=="GOLD"){
                // GOLD burns a little each time it moves instead of paying a USD fee (apply) — the sender only needs amount
                if(balance(from,"GOLD") < amount) return fail("INSUFFICIENT_GOLD");
                return okv();
            }
            if(balance(from,"USD") < amount+feeOf(amount)) return fail("INSUFFICIENT_FUNDS");
            return okv();
        }
        if(c.type=="deposit" || c.type=="withdraw" || c.type=="mint_gold"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            std::string acct=b.get_str("account");
            if(!validId(acct) || amount<=0) return fail("BAD_ARGS");
            // a withdrawal (sending out to the bank) takes money out of an account — if the account has a key, **the owner's withdrawal approval signature** is required.
            //   A ref is used only once, so the approval is too.
            if(c.type=="withdraw"){
                auto k=keys.find(acct);
                if(k!=keys.end() && !verifyCached(withdrawAuthMsg(acct, amount, b.get_str("ref"), chain_id), b.get_str("user_sig"), k->second))
                    return fail("BAD_USER_AUTH");
            }
            if(!freshRef()) return fail("DUPLICATE_REF");
            // total caps — cumulative deposits (= −@bank) and cumulative issuance can't exceed MAX_AMOUNT. Transfers don't create money, so
            //   bounding just these two keeps every balance in range.
            if(c.type=="deposit" && -balance(Sys::BANK,"USD") > MAX_AMOUNT-amount) return fail("BAD_AMOUNT_OVERFLOW");
            if(c.type=="mint_gold" && gold_minted > MAX_AMOUNT-amount) return fail("BAD_AMOUNT_OVERFLOW");
            if(c.type=="withdraw" && balance(acct,"USD")<amount) return fail("INSUFFICIENT_FUNDS");
            // target supply — no more minting once circulation reaches the target. If someone burns and circulation drops it becomes possible again, so
            //   this refusal isn't permanent (not BAD_ — it can wait in the mempool).
            if(c.type=="mint_gold"){
                int64_t room=mintRoom();
                if(room==0) return fail("SUPPLY_AT_TARGET");
                if(room>0 && amount>room) return fail("EXCEEDS_TARGET_SUPPLY");
            }
            return okv();
        }
        if(c.type=="burn_gold"){
            std::string a=b.get_str("account");
            if(!validId(a) || amount<=0) return fail("BAD_ARGS");
            if(!userSigned(a)) return fail("BAD_USER_SIGNATURE");
            if(!nonceOk(a))    return fail("BAD_NONCE");
            if(balance(a,"GOLD")<amount) return fail("INSUFFICIENT_GOLD");
            return okv();
        }
        if(c.type=="register_key"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            if(!validId(b.get_str("account")) || !hex64(b.get_str("pubkey"))) return fail("BAD_ARGS");
            // ★ the hub can register a key only **the first time**; it can't change it. Before, it could overwrite,
            //   so the hub could swap in its own key and sign as that user. Only the owner changes it (rotate_key).
            auto k=keys.find(b.get_str("account"));
            if(k!=keys.end() && k->second!=b.get_str("pubkey")) return fail("BAD_KEY_EXISTS");
            return okv();
        }
        // pardon — lets a banned member identity join again (the **key** that member used stays banned: it has to come with a new key).
        //   Just as joining is the center's (hub's) responsibility, undoing it is an explicit decision of the hub operator. It is never lifted automatically.
        //   The hub can't pardon itself — if it could, a ban would mean nothing to the hub.
        if(c.type=="pardon"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            std::string id=b.get_str("id");
            if(!validId(id) || id==hub_id) return fail("BAD_ARGS");
            if(!banned.count("id:"+id)) return fail("BAD_NOT_BANNED");
            if(!freshRef()) return fail("DUPLICATE_REF");
            return okv();
        }
        // remove member (v173) — when the operator cuts off an edge (DISABLED etc.), it's also removed from the committee. Before, the only ways to remove an active member
        //   were double-vote evidence and emergency reconfiguration (after commits stalled for 30 seconds), so a cut-off edge kept voting and earning its fee share.
        //   Just as joining (add_members) is the hub's responsibility, removal is a hub signature (multi-approval web_remove on the hub side). The hub itself can't be removed.
        //   Different from a ban — it can join again with the same key (if the hub approves the edge again).
        if(c.type=="remove_member"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            std::string id=b.get_str("id");
            if(!validId(id) || id==hub_id) return fail("BAD_ARGS");
            if(!isMember(id)) return fail("NOT_A_MEMBER");
            if(!freshRef()) return fail("DUPLICATE_REF");
            return okv();
        }
        // ── recovery key (optional) ──
        //   Not even the hub can recover a lost key (v69 — if the hub could overwrite user keys, user keys would protect nothing).
        //   Instead the owner can set up a recovery key **personally** in advance (kept offline, entrusted to someone they trust, etc.). To set a new key with the recovery key,
        //   submit recover_key twice: the first starts it, and submitting again with the same new key after the wait (at least RECOVERY_MIN_DELAY blocks) completes it.
        //   Meanwhile the owner can block it with cancel_recovery or rotate_key using the current key (in case the recovery key was stolen).
        if(c.type=="set_recovery"){
            std::string a=b.get_str("account"), pk=b.get_str("pubkey");
            if(!validId(a) || (!pk.empty() && !hex64(pk))) return fail("BAD_ARGS");
            if(!pk.empty()){
                int64_t d=b.get_int("delay",-1);
                if(d<(int64_t)RECOVERY_MIN_DELAY || d>(int64_t)RECOVERY_MAX_DELAY) return fail("BAD_ARGS");
                auto k=keys.find(a); if(k!=keys.end() && k->second==pk) return fail("BAD_ARGS");
            }
            if(!userSigned(a)) return fail("BAD_USER_SIGNATURE");
            if(!nonceOk(a))    return fail("BAD_NONCE");
            return okv();
        }
        if(c.type=="recover_key"){
            std::string a=b.get_str("account"), pk=b.get_str("pubkey");
            if(!validId(a) || !hex64(pk)) return fail("BAD_ARGS");
            auto r=recovery.find(a); if(r==recovery.end()) return fail("BAD_NO_RECOVERY");
            if(c.signer!=a || !verifyCached(c.payload(), c.sig, r->second.first)) return fail("BAD_RECOVERY_SIGNATURE");
            if(!nonceOk(a)) return fail("BAD_NONCE");
            auto pd=pending_rec.find(a);
            if(pd!=pending_rec.end() && pd->second.first==pk && at_height<pd->second.second+r->second.second) return fail("BAD_RECOVERY_NOT_DUE");
            return okv();
        }
        if(c.type=="cancel_recovery"){
            std::string a=b.get_str("account");
            if(!validId(a)) return fail("BAD_ARGS");
            if(!pending_rec.count(a)) return fail("BAD_NO_PENDING_RECOVERY");
            if(!userSigned(a)) return fail("BAD_USER_SIGNATURE");
            if(!nonceOk(a))    return fail("BAD_NONCE");
            return okv();
        }
        // key change — signed with the current key (the hub can't). The hub can't recover a lost key — only the optional recovery key above can.
        if(c.type=="rotate_key"){
            std::string a=b.get_str("account");
            if(!validId(a) || !hex64(b.get_str("pubkey"))) return fail("BAD_ARGS");
            if(!userSigned(a)) return fail("BAD_USER_SIGNATURE");
            if(!nonceOk(a))    return fail("BAD_NONCE");
            return okv();
        }
        // operator fee payout — the hub only sets the timing (amounts and recipients are computed by the ledger — payoutPlan)
        if(c.type=="fee_payout"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            if(!freshRef()) return fail("DUPLICATE_REF");
            std::map<std::string,int64_t> pay;
            if(payoutPlan(pay)<=0) return fail("BAD_NOTHING_TO_PAY");
            return okv();
        }
        if(c.type=="add_member"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            std::string id=b.get_str("id");
            if(!(validId(id) || id==hub_id) || !hex64(b.get_str("pubkey"))) return fail("BAD_ARGS");
            if(b.has("payout") && !validId(b.get_str("payout"))) return fail("BAD_ARGS");
            if(isBanned(id, b.get_str("pubkey"))) return fail("BANNED");
            // ★ every hub command must be usable only once (ref). Otherwise anyone could resubmit an old signed command:
            //   an add_member reviving an expelled member, a set_params reverting fees or the supply target to old values.
            //   A node's "already processed" record doesn't exist for a node that lost its store, so it must be blocked by ledger state.
            if(!freshRef()) return fail("DUPLICATE_REF");
            return okv();
        }
        // several members **in one state transition** — for growing the committee from 1 → 4 at once.
        //   Submitting add_member one after another lets blocks slip in between, passing through 2- or 3-member stretches (zero fault tolerance).
        if(c.type=="add_members"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            if(!b.has("members") || b.obj.at("members").type!=Json::OBJ || b.obj.at("members").obj.empty())
                return fail("BAD_ARGS");
            for(auto&[id,pk] : b.obj.at("members").obj)
                if(!(validId(id) || id==hub_id) || !hex64(pk.str)) return fail("BAD_ARGS");
            for(auto&[id,pk] : b.obj.at("members").obj) if(isBanned(id, pk.str)) return fail("BANNED");
            if(b.has("payouts")){
                if(b.obj.at("payouts").type!=Json::OBJ) return fail("BAD_ARGS");
                for(auto&[id,acct] : b.obj.at("payouts").obj)
                    if(!b.obj.at("members").has(id) || !validId(acct.str)) return fail("BAD_ARGS");
            }
            if(!freshRef()) return fail("DUPLICATE_REF");
            return okv();
        }
        // double-vote evidence — both votes signed with that member's **current key**, for different blocks in the same slot.
        //   An honest node never produces two such votes (it saves its signing record to block it even after restarting).
        //   It's judged by signatures alone, so whoever submits it (no signature), every node reaches the same conclusion.
        if(c.type=="evidence"){
            if(!c.signer.empty()) return fail("EVIDENCE_MUST_BE_UNSIGNED");
            if(!b.has("a") || !b.has("b")) return fail("BAD_ARGS");
            const Json& x=b.obj.at("a"); const Json& y=b.obj.at("b");
            // double proposal — proposing different blocks at the same height and round. Sending X to half and Y to the rest means
            //   neither side gets a quorum and the round is abandoned. If the hub did this, every block would pay a timeout.
            if(b.get_str("kind")=="proposal"){
                std::string who=x.get_str("proposer");
                if(who!=y.get_str("proposer")) return fail("DIFFERENT_VOTERS");
                auto k=members.find(who);
                if(k==members.end()) return fail("NOT_A_MEMBER");
                if(members.size()<=1) return fail("LAST_MEMBER");
                uint64_t h=(uint64_t)x.get_int("height"); int r=(int)x.get_int("round");
                if(h!=(uint64_t)y.get_int("height") || r!=(int)y.get_int("round")) return fail("DIFFERENT_SLOTS");
                if(h==0 || h>at_height || r<0) return fail("BAD_ARGS");
                std::string ha=x.get_str("hash"), hb=y.get_str("hash");
                if(!hex64(ha) || !hex64(hb)) return fail("BAD_ARGS");
                if(ha==hb) return fail("SAME_VOTE");
                if(!verifyCached(proposalMsg(chain_id,h,r,(int)x.get_int("pol_round",-1),ha,who), x.get_str("sig"), k->second)
                || !verifyCached(proposalMsg(chain_id,h,r,(int)y.get_int("pol_round",-1),hb,who), y.get_str("sig"), k->second)) return fail("BAD_SIGNATURE");
                return okv();
            }
            std::string voter=x.get_str("voter");
            if(voter!=y.get_str("voter")) return fail("DIFFERENT_VOTERS");
            auto k=members.find(voter);
            if(k==members.end()) return fail("NOT_A_MEMBER");
            if(members.size()<=1) return fail("LAST_MEMBER");
            int t=(int)x.get_int("type"); uint64_t h=(uint64_t)x.get_int("height"); int r=(int)x.get_int("round");
            if(t!=(int)y.get_int("type") || h!=(uint64_t)y.get_int("height") || r!=(int)y.get_int("round")) return fail("DIFFERENT_SLOTS");
            if((t!=1 && t!=2) || h==0 || h>at_height || r<0) return fail("BAD_ARGS");
            std::string ba=x.get_str("block"), bb=y.get_str("block");
            if(ba==bb) return fail("SAME_VOTE");
            if(!verifyCached(voteMsg(chain_id,t,h,r,ba,voter), x.get_str("sig"), k->second)
            || !verifyCached(voteMsg(chain_id,t,h,r,bb,voter), y.get_str("sig"), k->second)) return fail("BAD_SIGNATURE");
            return okv();
        }
        if(c.type=="set_params"){
            if(!hubSigned()) return fail("BAD_HUB_SIGNATURE");
            int64_t fb=b.get_int("fee_bps",params.fee_bps), tb=b.get_int("trade_burn_bps",params.trade_burn_bps);
            if(fb<0||fb>5000||tb<0||tb>2000) return fail("BAD_ARGS");
            if(b.has("evict_after") && b.get_int("evict_after")<3) return fail("BAD_ARGS");
            if(b.has("evict_after") && b.get_int("evict_after")>1000000000) return fail("BAD_ARGS");
            if(b.has("gold_target") && (b.get_int("gold_target",-1)<0 || b.get_int("gold_target",-1)>MAX_AMOUNT)) return fail("BAD_ARGS");
            if(b.has("max_trade_burn_bps")){ int64_t mb=b.get_int("max_trade_burn_bps"); if(mb<0||mb>5000) return fail("BAD_ARGS"); }
            if(b.has("gold_transfer")){ int64_t gt=b.get_int("gold_transfer",-1); if(gt!=0 && gt!=1) return fail("BAD_ARGS"); }
            if(b.has("operator_share_bps")){ int64_t os=b.get_int("operator_share_bps",-1); if(os<0 || os>10000) return fail("BAD_ARGS"); }
            if(!freshRef()) return fail("DUPLICATE_REF");
            return okv();
        }
        if(c.type=="evict_member"){
            // no signature — the condition is judged from state alone. Every node reaches the same conclusion.
            if(!c.signer.empty()) return fail("EVICT_MUST_BE_UNSIGNED");
            std::string id=b.get_str("id");
            if(!isMember(id)) return fail("NOT_A_MEMBER");
            if(members.size()<=1) return fail("LAST_MEMBER");
            auto la=last_active.find(id);
            uint64_t seen = la==last_active.end()?0:la->second;
            if(seen + params.evict_after >= at_height) return fail("STILL_ACTIVE");
            return okv();
        }
        return fail("UNKNOWN_COMMAND");
    }

    // ── apply ── changes state only when the checks pass
    Outcome apply(const Command& c, uint64_t at_height){
        Outcome o=check(c, at_height);
        if(!o.ok) return o;
        const Json& b=c.body;
        int64_t amount=b.get_int("amount",0);
        if(c.type=="transfer" || c.type=="hub_transfer"){
            std::string from=b.get_str("from"), to=b.get_str("to");
            if(b.get_str("asset")=="GOLD"){
                // trade burn — part burns before it reaches the recipient. The closer circulation is to the target, the more burns (effBurnBps)
                int64_t burn=burnOf(amount);
                bal[from]["GOLD"]-=amount; bal[to]["GOLD"]+=amount-burn;
                bal[Sys::GOLD_BURNED]["GOLD"]+=burn; gold_burned+=burn;
            } else {
                int64_t fee=feeOf(amount);
                bal[from]["USD"]-=amount+fee; bal[to]["USD"]+=amount; bal[Sys::FEE]["USD"]+=fee;
                fee_accrued+=fee;                       // the basis for the operator share (cleared by fee_payout)
            }
            if(c.type=="transfer") nonces[from]++; else refs.insert(b.get_str("ref"));
        } else if(c.type=="deposit"){
            bal[b.get_str("account")]["USD"]+=amount; bal[Sys::BANK]["USD"]-=amount;
            refs.insert(b.get_str("ref"));
        } else if(c.type=="withdraw"){
            bal[b.get_str("account")]["USD"]-=amount; bal[Sys::BANK]["USD"]+=amount;
            refs.insert(b.get_str("ref"));
        } else if(c.type=="mint_gold"){
            // part of the issuance burns on receipt — the trade burn that keeps the amount of GOLD in check
            int64_t burn=burnOf(amount);
            bal[b.get_str("account")]["GOLD"]+=amount-burn;
            bal[Sys::GOLD_BURNED]["GOLD"]+=burn;
            bal[Sys::GOLD_ISSUANCE]["GOLD"]-=amount;
            gold_minted+=amount; gold_burned+=burn;
            refs.insert(b.get_str("ref"));
        } else if(c.type=="burn_gold"){
            std::string a=b.get_str("account");
            bal[a]["GOLD"]-=amount; bal[Sys::GOLD_BURNED]["GOLD"]+=amount;
            gold_burned+=amount; nonces[a]++;
        } else if(c.type=="pardon"){
            banned.erase("id:"+b.get_str("id"));
        } else if(c.type=="remove_member"){
            members.erase(b.get_str("id"));             // accumulated fee share (work) is kept — work done is work done (betrayal is erased by evidence)
            last_active.erase(b.get_str("id"));
        } else if(c.type=="rotate_key"){
            keys[b.get_str("account")]=b.get_str("pubkey"); nonces[b.get_str("account")]++;
            pending_rec.erase(b.get_str("account"));   // if the owner changes the key, any recovery in progress ends
        } else if(c.type=="set_recovery"){
            std::string a=b.get_str("account"), pk=b.get_str("pubkey");
            if(pk.empty()) recovery.erase(a); else recovery[a]={pk,(uint64_t)b.get_int("delay")};
            pending_rec.erase(a); nonces[a]++;
        } else if(c.type=="recover_key"){
            std::string a=b.get_str("account"), pk=b.get_str("pubkey");
            auto r=recovery.find(a); auto pd=pending_rec.find(a);
            if(pd!=pending_rec.end() && pd->second.first==pk && at_height>=pd->second.second+r->second.second){
                keys[a]=pk; pending_rec.erase(pd);                    // the deadline has passed — new key
            } else pending_rec[a]={pk, at_height};                    // start (or restart with a different new key)
            nonces[a]++;
        } else if(c.type=="cancel_recovery"){
            std::string a=b.get_str("account");
            pending_rec.erase(a); nonces[a]++;
        } else if(c.type=="register_key"){
            keys[b.get_str("account")]=b.get_str("pubkey");
            bal[b.get_str("account")];                 // create the account (balance 0)
        } else if(c.type=="add_members"){
            for(auto&[id,pk] : b.obj.at("members").obj){ members[id]=pk.str; last_active[id]=at_height; }
            if(b.has("payouts")) for(auto&[id,acct] : b.obj.at("payouts").obj) payout[id]=acct.str;
        } else if(c.type=="add_member"){
            members[b.get_str("id")]=b.get_str("pubkey");
            last_active[b.get_str("id")]=at_height;    // so it isn't expelled right after joining
            if(b.has("payout")) payout[b.get_str("id")]=b.get_str("payout");
        } else if(c.type=="fee_payout"){
            std::map<std::string,int64_t> pay;
            int64_t total=payoutPlan(pay);
            for(auto&[m,x] : pay){ bal[payout.at(m)]["USD"]+=x; touchAcct(payout.at(m)); }
            bal[Sys::FEE]["USD"]-=total;
            fee_accrued=0; work.clear();               // new period
        } else if(c.type=="set_params"){
            params.fee_bps=b.get_int("fee_bps",params.fee_bps);
            params.trade_burn_bps=b.get_int("trade_burn_bps",params.trade_burn_bps);
            if(b.has("evict_after")) params.evict_after=(uint64_t)b.get_int("evict_after");
            if(b.has("gold_target")) params.gold_target=b.get_int("gold_target");
            if(b.has("max_trade_burn_bps")) params.max_trade_burn_bps=b.get_int("max_trade_burn_bps");
            if(b.has("gold_transfer")) params.gold_transfer=b.get_int("gold_transfer");
            if(b.has("operator_share_bps")) params.operator_share_bps=b.get_int("operator_share_bps");
        } else if(c.type=="evict_member"){
            members.erase(b.get_str("id"));
            last_active.erase(b.get_str("id"));
        } else if(c.type=="evidence"){
            std::string voter=b.obj.at("a").get_str(b.get_str("kind")=="proposal" ? "proposer" : "voter");
            banned.insert(members.at(voter));
            banned.insert("id:"+voter);                 // ban the identity too — so it can't come back with a new key
            members.erase(voter);
            last_active.erase(voter);
            work.erase(voter);                          // a member who betrayed loses its accumulated share
        }
        // record every hub command's ref (prevents reuse — including add_member, add_members, set_params)
        if(c.signer==hub_id && c.type!="register_key" && b.has("ref")) refs.insert(b.get_str("ref"));
        // state root — mark only the changed leaves (root() always re-checks "members" and "g")
        if(b.has("from")) touchAcct(b.get_str("from"));
        if(b.has("to"))   touchAcct(b.get_str("to"));
        if(b.has("account")) touchAcct(b.get_str("account"));
        if(b.has("ref"))  touch("r:"+b.get_str("ref"));
        touchAcct(Sys::FEE); touchAcct(Sys::BANK);
        touchAcct(Sys::GOLD_ISSUANCE); touchAcct(Sys::GOLD_BURNED);
        return o;
    }

private:
    // state root cache — **cleared on copy.** A copy rebuilds it from scratch when needed.
    //   This keeps the proposer's trial-apply copy (tryPropose's scratch) from copying all 256 buckets every block,
    //   and removes any chance of a copy's cache disagreeing with the original.
    struct RootCache {
        bool built=false;
        std::vector<std::map<std::string,std::string>> leaves;   // bucket → (leaf key → leaf hash)
        std::vector<std::string> bh;                              // 256 bucket hashes
        std::set<std::string> dirty;
        RootCache()=default;
        RootCache(const RootCache&){}
        RootCache& operator=(const RootCache&){ built=false; leaves.clear(); bh.clear(); dirty.clear(); return *this; }
    };
    mutable RootCache rc_;
    // change record for storage — copying resets it to "everything must be written" (a copy has never been in sync with the store)
    struct Changes {
        bool all=true;
        std::set<std::string> keys;
        Changes()=default;
        Changes(const Changes&){}
        Changes& operator=(const Changes&){ all=true; keys.clear(); return *this; }
    };
    mutable Changes chg_;
};

// ═══════════════════════════════════════
//  light proof verification (up to the root) — certificate checks are in meshbft.h's verifyLightProof
// ═══════════════════════════════════════
//   leaf value → is the leaf hash in that bucket's list (for an absent account it must not be) → bucket hash →
//   256 bucket hashes → root. On success the root goes to root_out.
inline bool verifyLeaf(const Json& leaf, const std::vector<std::string>& bh, std::string& why){
    std::string k=leaf.get_str("key");
    if(k.empty() || !leaf.has("value") || !leaf.has("entries") || leaf.obj.at("entries").type!=Json::OBJ){ why="BAD_LEAF"; return false; }
    int b=(int)leaf.get_int("bucket",-1);
    if(b!=State::bucketOf(k)){ why="WRONG_BUCKET"; return false; }
    std::map<std::string,std::string> ent;
    for(auto&[kk,h] : leaf.obj.at("entries").obj){
        if(State::bucketOf(kk)!=b || !hex64(h.str)){ why="BAD_ENTRY"; return false; }
        ent[kk]=h.str;
    }
    const Json& v=leaf.obj.at("value");
    auto it=ent.find(k);
    if(v.type==Json::NUL){ if(it!=ent.end()){ why="ABSENCE_CONTRADICTED"; return false; } }
    else if(it==ent.end() || it->second!=State::leafHash(k,v)){ why="LEAF_MISMATCH"; return false; }
    if(State::bucketHash(ent)!=bh[b]){ why="BUCKET_MISMATCH"; return false; }
    return true;
}
inline bool verifyStateProof(const Json& p, std::string& root_out, std::string& why){
    if(p.type!=Json::OBJ || !p.has("buckets") || p.obj.at("buckets").type!=Json::ARR
       || p.obj.at("buckets").arr.size()!=256 || !p.has("acct") || !p.has("members")){ why="BAD_PROOF"; return false; }
    std::vector<std::string> bh;
    for(auto& h : p.obj.at("buckets").arr){ if(!hex64(h.str)){ why="BAD_PROOF"; return false; } bh.push_back(h.str); }
    const Json& acct=p.obj.at("acct");
    if(acct.get_str("key")!="a:"+p.get_str("account")){ why="WRONG_ACCOUNT"; return false; }
    if(p.obj.at("members").get_str("key")!="members"){ why="BAD_PROOF"; return false; }
    if(!verifyLeaf(acct, bh, why) || !verifyLeaf(p.obj.at("members"), bh, why)) return false;
    root_out=State::rootOf(bh);
    if(p.get_str("root")!=root_out){ why="ROOT_MISMATCH"; return false; }
    return true;
}

} // namespace mesh
