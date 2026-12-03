#pragma once
// ═══════════════════════════════════════════════════
// weave.h — 2D ledger lattice (Weave Lattice)
//
//   "Centralized yet decentralized", put into code.
//   The two properties are placed on **different axes** so they don't conflict.
//
//        horizontal axis (space) — edge lanes. Each edge has its own signed chain.
//        ─────────────────────────────────────────────────▶
//     │   lane A:  a1 ─── a2 ─────── a3 ───── a4
//     │             ╲      ╲  ╳       ╲        ╲
//     │   lane B:  b1 ───── b2 ─── b3 ─ ╲ ───── b4
//     │               ╲       ╲      ╲  ╲        ╲
//     ▼   hub:    H1 ────── H2 ────── H3 ─────── H4      ← vertical axis (time)
//   vertical                                                only the hub writes
//
//   vertical axis = hub block chain (centralized)
//     · only the hub orders and commits. Instant finality and a clearly responsible party stay as they were.
//     · block = seal of journal range [from,to] + previous block hash + absorbed lane heads.
//     · hub Ed25519 signature. Same key as pinning.
//
//   horizontal axis = edge lanes (decentralized)
//     · each edge builds lane blocks **signed with its own key**.
//     · a lane block contains "the hub block (height, hash) I verified" and
//       "the neighbor lane heads I saw" → lanes are cross-linked.
//     · edges compare each other's view of the hub by gossip.
//
//   where the axes cross — a multi-parent DAG
//     · parents of a hub block = [previous hub block] + [absorbed lane heads]
//     · parents of a lane block = [previous lane block] + [witnessed hub block] + [neighbor lane heads]
//     The "DAG later" that the hub journal's parents array was holding out for is realized here.
//     (The per-entry chain stays linear — the hub gives a total order, so that's right.)
//
//   finality stages
//     SEALED — the hub signed it. Final by the hub's standard. (central)
//     WOVEN  — at least a quorum of **independent edge lanes** has witnessed that block (or a descendant)
//              by signature. Now if the hub rewrote that history, it would disagree with signed copies held by
//              different operators and become **fraud anyone can prove**. (distributed)
//
//   Why you don't need to trust the hub — double-signing proof (equivocation)
//     If the hub signs two different blocks at the same height (= rewriting history, a fork),
//     those two blocks are themselves the evidence. Anyone with the hub public key can verify it.
//     An edge stops relaying the moment it catches evidence (fail-safe) and spreads the evidence to neighbors.
//
//   What it doesn't do (on purpose)
//     · edges have no authority to commit. A majority of edges can't overturn a transaction.
//       → it's not a consensus algorithm. It's **a network of witnesses watching the hub's honesty**.
//     · edges don't replace the hub. If the hub stops, commits stop too (only holding and resending).
//
//   storage tables
//     weave_blocks       B000000000001 …        hub blocks (vertical axis)
//     weave_lanes        <edge_id>               lane state (public key, head)
//     weave_lane_blocks  <edge_id>~000000000001  lane blocks (horizontal axis)
//     weave_disputes     D…                      dispute records received by the hub
//     weave_dispute_seen <fingerprint>           dedup of identical evidence (v136)
//     weave_dispute_count (counter) <edge_id>    dispute records per edge — capped (v136)
//     meta/weave_head                             vertical-axis head
// ═══════════════════════════════════════════════════
#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <algorithm>
#include <sstream>
#include <cstdio>
#include "crypto.h"
#include "json.h"
#include "store.h"
#include "signing.h"

// This file is shared by the node (gwnode), the verification tool (gwverify) and the hub.
// Sealing blocks and accepting lanes is done by the hub server.

namespace weave {

inline const std::string& ZERO(){ static const std::string z(64,'0'); return z; }

// If '|' ':' ';' got mixed into the canonical form, different blocks could become the same string.
// Identifiers are narrowed to keep the canonical form injective. They also satisfy the store key rules (storekey).
inline bool validEdgeId(const std::string& s){
    if(s.empty() || s.size()>64 || s[0]=='.') return false;
    for(char c : s){
        bool ok=(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.';
        if(!ok) return false;
    }
    return true;
}
inline bool isHex64(const std::string& s){ return s.size()==64 && crypto::is_hex(s); }

// ── quorum · WOVEN height ──
//   The hub and gwverify count with **the same function**. If implemented separately and the two disagreed,
//   there'd be no telling which one was wrong.
inline int defaultQuorum(int witnesses){
    if(witnesses<=0) return 1;              // with no witnesses WOVEN is impossible (intended)
    return (2*witnesses+2)/3;               // ⌈2n/3⌉
}
// highest hub height witnessed by each witness → the highest height a quorum q agrees on
inline uint64_t wovenOver(std::vector<uint64_t> witnessed, int q){
    if(q<1) q=1;
    if((int)witnessed.size()<q) return 0;
    std::sort(witnessed.rbegin(), witnessed.rend());
    return witnessed[(size_t)q-1];
}

// signed times this far in the future are not accepted (including clock-skew allowance).
// Allowing future times would make it impossible to tell "a block made later pretending to be made in the past".
constexpr int64_t MAX_FUTURE_SKEW_MS = 10LL*60*1000;

inline std::string blockKey(uint64_t h){
    char b[32]; snprintf(b,sizeof(b),"B%012llu",(unsigned long long)h); return b;
}
inline std::string laneKey(const std::string& edge, uint64_t h){
    char b[32]; snprintf(b,sizeof(b),"~%012llu",(unsigned long long)h); return edge+b;
}

// ═══════════════════════════════════════
//  lane reference — the unit of horizontal cross-linking
// ═══════════════════════════════════════
struct LaneRef {
    std::string edge_id;
    uint64_t    height=0;
    std::string hash;

    Json toJson() const {
        Json j=Json::object();
        j["edge_id"]=edge_id; j["height"]=(int64_t)height; j["hash"]=hash;
        return j;
    }
    static LaneRef fromJson(const Json& j){
        LaneRef r;
        r.edge_id=j.get_str("edge_id"); r.height=(uint64_t)j.get_int("height"); r.hash=j.get_str("hash");
        return r;
    }
};
inline void sortRefs(std::vector<LaneRef>& v){
    std::sort(v.begin(),v.end(),[](const LaneRef&a,const LaneRef&b){ return a.edge_id<b.edge_id; });
}
inline Json refsJson(const std::vector<LaneRef>& v){
    Json a=Json::array(); for(auto& r : v) a.push(r.toJson()); return a;
}
inline std::vector<LaneRef> refsFrom(const Json& j, const char* key){
    std::vector<LaneRef> out;
    if(j.has(key) && j.obj.at(key).type==Json::ARR)
        for(auto& x : j.obj.at(key).arr) out.push_back(LaneRef::fromJson(x));
    return out;
}

// ═══════════════════════════════════════
//  Merkle tree — per-transaction inclusion proofs
//
//   A tree is built from the journal entry hashes a block seals, and its root goes in the block.
//   Then a user can confirm **without the whole ledger**, using only a path (log N hashes),
//   that "my transaction is in this hub-signed block".
//
//   · leaves and internal nodes use different prefixes (GWML / GWMN) — prevents second-preimage attacks
//     disguising an internal node as a leaf.
//   · an unpaired last node is **carried up as is, not duplicated.** Duplicating
//     lets different leaf lists have the same root (Bitcoin CVE-2012-2459).
// ═══════════════════════════════════════
namespace merkle {
inline std::string leaf(const std::string& h){ return crypto::sha256("GWML|"+h); }
inline std::string node(const std::string& l, const std::string& r){ return crypto::sha256("GWMN|"+l+r); }

inline std::string root(const std::vector<std::string>& hashes){
    if(hashes.empty()) return ZERO();
    std::vector<std::string> lv;
    for(auto& h : hashes) lv.push_back(leaf(h));
    while(lv.size()>1){
        std::vector<std::string> nx;
        for(size_t i=0;i<lv.size();i+=2)
            nx.push_back(i+1<lv.size() ? node(lv[i],lv[i+1]) : lv[i]);
        lv.swap(nx);
    }
    return lv[0];
}

struct Step { std::string hash; bool sibling_left=false; };

// path of leaf idx. Empty path if out of range.
inline std::vector<Step> path(const std::vector<std::string>& hashes, size_t idx){
    std::vector<Step> p;
    if(idx>=hashes.size()) return p;
    std::vector<std::string> lv;
    for(auto& h : hashes) lv.push_back(leaf(h));
    size_t pos=idx;
    while(lv.size()>1){
        size_t sib = pos^1;
        if(sib<lv.size()) p.push_back(Step{lv[sib], sib<pos});
        std::vector<std::string> nx;
        for(size_t i=0;i<lv.size();i+=2)
            nx.push_back(i+1<lv.size() ? node(lv[i],lv[i+1]) : lv[i]);
        lv.swap(nx);
        pos/=2;
    }
    return p;
}

inline bool verify(const std::string& entry_hash, const std::vector<Step>& p, const std::string& root_hash){
    if(!isHex64(entry_hash) || !isHex64(root_hash)) return false;
    std::string cur=leaf(entry_hash);
    for(auto& s : p){
        if(!isHex64(s.hash)) return false;
        cur = s.sibling_left ? node(s.hash,cur) : node(cur,s.hash);
    }
    return cur==root_hash;
}

inline Json pathJson(const std::vector<Step>& p){
    Json a=Json::array();
    for(auto& s : p){ Json x=Json::object(); x["hash"]=s.hash; x["left"]=s.sibling_left; a.push(x); }
    return a;
}
inline std::vector<Step> pathFrom(const Json& a){
    std::vector<Step> p;
    if(a.type!=Json::ARR) return p;
    for(auto& x : a.arr)
        p.push_back(Step{x.get_str("hash"), x.has("left") && x.obj.at("left").bval});
    return p;
}
} // namespace merkle

// ═══════════════════════════════════════
//  vertical axis — hub blocks
// ═══════════════════════════════════════
struct HubBlock {
    uint64_t    height=0;
    std::string prev;                     // previous hub block hash (ZERO at height 1)
    uint64_t    journal_from=0;           // journal range being sealed. from>to means a block with no entries
    uint64_t    journal_to=0;
    std::string journal_head;             // ledger head up to entry journal_to
    std::string journal_root;             // Merkle root of the [from,to] entry hashes (ZERO for an empty range)
    std::vector<LaneRef> lanes;           // lane heads this block absorbed (sorted by edge_id)
    int64_t     ts_ms=0;
    std::string hub_key, hash, sig;

    // GWB2 — the format number went up in v56 when journal_root was added.
    // When the format changes, old signatures don't verify under the new canonical form, so the number must change.
    std::string canonical() const {
        std::ostringstream o;
        o << "GWB2|" << height << '|' << prev << '|' << journal_from << '|' << journal_to
          << '|' << journal_head << '|' << journal_root << '|' << ts_ms << '|' << hub_key << '|';
        for(auto& r : lanes) o << r.edge_id << ':' << r.height << ':' << r.hash << ';';
        return o.str();
    }
    std::string computeHash() const { return crypto::sha256(canonical()); }
    // what gets signed. The domain prefix keeps it from mixing with SignedDoc and lane signatures.
    std::string signingMessage() const { return "GWB2-SIG|" + hash; }

    // DAG parents — 1 vertical + N horizontal
    std::vector<std::string> parents() const {
        std::vector<std::string> p{prev};
        for(auto& r : lanes) p.push_back(r.hash);
        return p;
    }

    // if expected_pub is non-empty, also checks that it was signed with that key.
    bool verify(const std::string& expected_pub) const {
        if(height==0 || !isHex64(hash) || !isHex64(hub_key)) return false;
        if(hash != computeHash()) return false;
        if(!expected_pub.empty() && !crypto::constant_time_equal(hub_key, expected_pub)) return false;
        return sign::verifyMessage(signingMessage(), sig, hub_key);
    }

    Json toJson() const {
        Json j=Json::object();
        j["height"]=(int64_t)height; j["prev"]=prev;
        j["journal_from"]=(int64_t)journal_from; j["journal_to"]=(int64_t)journal_to;
        j["journal_head"]=journal_head; j["journal_root"]=journal_root; j["lanes"]=refsJson(lanes);
        j["ts_ms"]=(int64_t)ts_ms; j["hub_key"]=hub_key; j["hash"]=hash; j["sig"]=sig;
        return j;
    }
    static HubBlock fromJson(const Json& j){
        HubBlock b;
        if(j.type!=Json::OBJ) return b;
        b.height=(uint64_t)j.get_int("height"); b.prev=j.get_str("prev");
        b.journal_from=(uint64_t)j.get_int("journal_from"); b.journal_to=(uint64_t)j.get_int("journal_to");
        b.journal_head=j.get_str("journal_head"); b.journal_root=j.get_str("journal_root");
        b.lanes=refsFrom(j,"lanes");
        b.ts_ms=j.get_int("ts_ms"); b.hub_key=j.get_str("hub_key");
        b.hash=j.get_str("hash"); b.sig=j.get_str("sig");
        return b;
    }
};

// ═══════════════════════════════════════
//  horizontal axis — edge lane blocks
// ═══════════════════════════════════════
struct LaneBlock {
    std::string edge_id;
    uint64_t    height=0;
    std::string prev;                     // previous lane block (ZERO at height 1)
    uint64_t    hub_height=0;             // witnessed hub block — the crossing with the vertical axis
    std::string hub_hash;                 // (ZERO if hub_height is 0)
    std::vector<LaneRef> peers;           // neighbor lane heads — horizontal cross-links
    int64_t     ts_ms=0;
    std::string lane_key, hash, sig;      // lane_key = the edge's Ed25519 public key

    std::string canonical() const {
        std::ostringstream o;
        o << "GWL1|" << edge_id << '|' << height << '|' << prev << '|' << hub_height
          << '|' << hub_hash << '|' << ts_ms << '|' << lane_key << '|';
        for(auto& r : peers) o << r.edge_id << ':' << r.height << ':' << r.hash << ';';
        return o.str();
    }
    std::string computeHash() const { return crypto::sha256(canonical()); }
    std::string signingMessage() const { return "GWL1-SIG|" + hash; }

    std::vector<std::string> parents() const {
        std::vector<std::string> p{prev, hub_hash};
        for(auto& r : peers) p.push_back(r.hash);
        return p;
    }

    bool verify(const std::string& expected_key) const {
        if(height==0 || !validEdgeId(edge_id) || !isHex64(hash) || !isHex64(lane_key)) return false;
        if(hash != computeHash()) return false;
        if(!expected_key.empty() && !crypto::constant_time_equal(lane_key, expected_key)) return false;
        return sign::verifyMessage(signingMessage(), sig, lane_key);
    }

    LaneRef ref() const { return LaneRef{edge_id, height, hash}; }

    Json toJson() const {
        Json j=Json::object();
        j["edge_id"]=edge_id; j["height"]=(int64_t)height; j["prev"]=prev;
        j["hub_height"]=(int64_t)hub_height; j["hub_hash"]=hub_hash;
        j["peers"]=refsJson(peers); j["ts_ms"]=(int64_t)ts_ms;
        j["lane_key"]=lane_key; j["hash"]=hash; j["sig"]=sig;
        return j;
    }
    static LaneBlock fromJson(const Json& j){
        LaneBlock b;
        if(j.type!=Json::OBJ) return b;
        b.edge_id=j.get_str("edge_id"); b.height=(uint64_t)j.get_int("height");
        b.prev=j.get_str("prev"); b.hub_height=(uint64_t)j.get_int("hub_height");
        b.hub_hash=j.get_str("hub_hash"); b.peers=refsFrom(j,"peers");
        b.ts_ms=j.get_int("ts_ms"); b.lane_key=j.get_str("lane_key");
        b.hash=j.get_str("hash"); b.sig=j.get_str("sig");
        return b;
    }
};

// ═══════════════════════════════════════
//  lane key rotation (v134)
//
//   ★ Before, a lane key was fixed forever once registered (LANE_KEY_LOCKED). The idea was that witnessing couldn't be repudiated,
//     but the price was that an edge whose key leaked or whose disk died **had no way to move to a new key** — independent witnesses disappeared one by one,
//     or a stolen key kept "witnessing" in that edge's name.
//   A rotation record is signed by **both** the old key and the new key:
//     · old key signature — the rightful owner handed it over (neither the hub nor neighbors can forge it)
//     · new key signature — it really holds the new key (so nobody can bind someone else's key to their lane)
//   Lane blocks up to at_height use the old key, those above use the new key. Past blocks still verify with the key of their height, so they can't be repudiated.
//   A higher block signed with the old key after rotation is ROTATED_KEY_REUSED — evidence the old key leaked and someone else is using it.
// ═══════════════════════════════════════
struct LaneRotation {
    std::string edge_id;
    uint64_t    at_height=0;              // old key up to this height (new key above it)
    std::string old_key, new_key;
    int64_t     ts_ms=0;
    std::string hash, sig_old, sig_new;

    std::string canonical() const {
        std::ostringstream o;
        o << "GWR1|" << edge_id << '|' << at_height << '|' << old_key << '|' << new_key << '|' << ts_ms;
        return o.str();
    }
    std::string computeHash() const { return crypto::sha256(canonical()); }
    std::string signingMessage() const { return "GWR1-SIG|" + hash; }

    // expected_old: this lane's current key (if empty, only checks the rotation's own consistency)
    bool verify(const std::string& expected_old="") const {
        if(!validEdgeId(edge_id) || !isHex64(old_key) || !isHex64(new_key) || old_key==new_key || !isHex64(hash)) return false;
        if(hash != computeHash()) return false;
        if(!expected_old.empty() && !crypto::constant_time_equal(old_key, expected_old)) return false;
        return sign::verifyMessage(signingMessage(), sig_old, old_key)
            && sign::verifyMessage(signingMessage(), sig_new, new_key);
    }
    Json toJson() const {
        Json j=Json::object();
        j["edge_id"]=edge_id; j["at_height"]=(int64_t)at_height;
        j["old_key"]=old_key; j["new_key"]=new_key; j["ts_ms"]=(int64_t)ts_ms;
        j["hash"]=hash; j["sig_old"]=sig_old; j["sig_new"]=sig_new;
        return j;
    }
    static LaneRotation fromJson(const Json& j){
        LaneRotation r;
        if(j.type!=Json::OBJ) return r;
        r.edge_id=j.get_str("edge_id"); r.at_height=(uint64_t)j.get_int("at_height");
        r.old_key=j.get_str("old_key"); r.new_key=j.get_str("new_key"); r.ts_ms=j.get_int("ts_ms");
        r.hash=j.get_str("hash"); r.sig_old=j.get_str("sig_old"); r.sig_new=j.get_str("sig_new");
        return r;
    }
    static LaneRotation make(const std::string& edge, uint64_t at, const sign::SignKeyPair& oldk, const sign::SignKeyPair& newk){
        LaneRotation r;
        r.edge_id=edge; r.at_height=at; r.old_key=oldk.public_hex; r.new_key=newk.public_hex; r.ts_ms=crypto::now_ms();
        r.hash=r.computeHash();
        r.sig_old=sign::signMessage(r.signingMessage(), oldk.secret_hex);
        r.sig_new=sign::signMessage(r.signingMessage(), newk.secret_hex);
        return r;
    }
};

// lane key era — that key from from_height (the first key from 1)
struct LaneKeyEpoch { uint64_t from_height=1; std::string key; };

// cap on rotations per lane (v135). Every time the hub receives a lane block it re-verifies every signature in the chain, and gossip and the registry
// carry the whole chain too — without a cap one edge could rotate endlessly and eat the hub's CPU and every neighbor's bandwidth.
// Rotation heights must rise **strictly** (the next rotation only after signing a block with the new key) — so nobody can run through a string of unused keys.
constexpr size_t MAX_LANE_ROTATIONS = 64;
// cap on dispute records the hub keeps per edge (v136, WeaveHub::recordDispute)
constexpr int64_t MAX_DISPUTES_PER_EDGE = 256;

// follows rotation records from the first key, verifying them, and builds the list of eras. On failure, an empty list + why.
//   If first_key is given, the chain must start from that key (the key the verifier trusts). If empty, it starts from the first rotation's old key (or current if none).
inline std::vector<LaneKeyEpoch> laneKeyEpochs(const std::string& edge, const std::vector<LaneRotation>& rots,
                                               const std::string& current_key, std::string* why=nullptr){
    std::vector<LaneKeyEpoch> eps;
    if(rots.size()>MAX_LANE_ROTATIONS){ if(why) *why="TOO_MANY_ROTATIONS (max "+std::to_string(MAX_LANE_ROTATIONS)+")"; return {}; }
    std::string cur = rots.empty() ? current_key : rots.front().old_key;
    eps.push_back({1, cur});
    uint64_t last_at=0; bool first=true;
    for(auto& r : rots){
        if(r.edge_id!=edge){ if(why) *why="ROTATION_EDGE_MISMATCH"; return {}; }
        if(!r.verify(cur)){ if(why) *why="ROTATION_SIGNATURE_OR_CHAIN_BROKEN at "+std::to_string(r.at_height); return {}; }
        if(!first && r.at_height <= last_at){ if(why) *why="ROTATION_HEIGHT_NOT_INCREASING — sign one lane block with the new key before rotating again"; return {}; }
        first=false;
        for(auto& e : eps) if(e.key==r.new_key){ if(why) *why="ROTATION_KEY_REUSED"; return {}; }
        eps.push_back({r.at_height+1, r.new_key});
        cur=r.new_key; last_at=r.at_height;
    }
    if(!current_key.empty() && cur!=current_key){ if(why) *why="ROTATION_CHAIN_DOES_NOT_REACH_CURRENT_KEY"; return {}; }
    return eps;
}
// the key that should have signed the lane block at height h
inline std::string laneKeyAt(const std::vector<LaneKeyEpoch>& eps, uint64_t h){
    std::string k;
    for(auto& e : eps) if(e.from_height<=h) k=e.key;
    return k;
}
inline std::vector<LaneRotation> rotationsFrom(const Json& j, const char* field="rotations"){
    std::vector<LaneRotation> v;
    if(j.type==Json::OBJ && j.has(field) && j.obj.at(field).type==Json::ARR)
        for(auto& x : j.obj.at(field).arr) v.push_back(LaneRotation::fromJson(x));
    return v;
}

// ── hub key rotation (v151) ──
//   The hub signing key is handed over with the same record as lane keys (old and new key co-sign). The chain name is the reserved word "_hub" (can't be registered as an edge ID).
//   Hub blocks up to at_height use the old key, those above the new key. The pin stays at the first key (the root) and verifiers follow the chain.
//   ★ If the old key has leaked, an attacker can create a rotation too — edges that already have the chain reject a forked chain with HUB_KEY_FORK,
//     so if you suspect a leak, rotate before the attacker does. A key that's already lost can't be rotated (the old key's signature is required).
constexpr const char* HUB_CHAIN_ID = "_hub";
// root: the first key the verifier trusts. If empty, the chain's first old key is used as is (identity isn't guaranteed).
inline std::vector<LaneKeyEpoch> hubKeyEpochs(const std::vector<LaneRotation>& rots, const std::string& root, std::string* why=nullptr){
    if(rots.empty()) return {LaneKeyEpoch{1,root}};
    auto eps=laneKeyEpochs(HUB_CHAIN_ID, rots, "", why);
    if(eps.empty()) return {};
    // the root may be anywhere in the chain — newly joining edges receive the latest key as their pin. The new key also signs the rotation record, so it vouches for the earlier keys.
    if(!root.empty()){
        bool found=false; for(auto& e : eps) if(e.key==root) found=true;
        if(!found){ if(why) *why="HUB_CHAIN_NOT_FROM_PIN — this chain doesn't contain the hub key I trust"; return {}; }
    }
    return eps;
}
// does incoming continue known unchanged (is the beginning the same)
inline bool chainExtends(const std::vector<LaneRotation>& known, const std::vector<LaneRotation>& incoming){
    if(incoming.size()<known.size()) return false;
    for(size_t i=0;i<known.size();i++) if(known[i].hash!=incoming[i].hash) return false;
    return true;
}

// ═══════════════════════════════════════
//  double-signing proof — why you don't need to trust the hub
//
//   An honest hub signs exactly one block per height,
//   and each block's prev is the hash of the single block below it. So
//     DOUBLE_SIGN   : same height, different hash, both hub-signed
//     PREV_CONFLICT : heights h and h+1 both hub-signed but (h+1).prev ≠ h.hash
//                     → means at least two blocks were signed at height h
//   Either way, the two blocks alone verify **with just the hub public key**.
// ═══════════════════════════════════════
struct Equivocation {
    std::string kind;          // DOUBLE_SIGN | PREV_CONFLICT
    HubBlock    a, b;
    int64_t     detected_ms=0;
    std::string detected_by;

    static bool classify(const HubBlock& x, const HubBlock& y, const std::string& pub,
                         std::string* kind){ return classify(x,y,pub,pub,kind); }
    // if the two blocks straddle a rotation, they were signed with different keys (v151)
    static bool classify(const HubBlock& x, const HubBlock& y, const std::string& px, const std::string& py,
                         std::string* kind){
        if(px.empty() || py.empty()) return false;                  // verify("") accepts any key
        if(!x.verify(px) || !y.verify(py)) return false;
        if(x.height==y.height && x.hash!=y.hash){ if(kind) *kind="DOUBLE_SIGN"; return true; }
        if(y.height==x.height+1 && y.prev!=x.hash){ if(kind) *kind="PREV_CONFLICT"; return true; }
        if(x.height==y.height+1 && x.prev!=y.hash){ if(kind) *kind="PREV_CONFLICT"; return true; }
        return false;
    }
    bool valid(const std::string& pub) const {
        std::string k;
        return classify(a,b,pub,&k) && k==kind;
    }
    bool validChain(const std::vector<LaneKeyEpoch>& eps) const {
        std::string k;
        return classify(a,b,laneKeyAt(eps,a.height),laneKeyAt(eps,b.height),&k) && k==kind;
    }
    Json toJson() const {
        Json j=Json::object();
        j["kind"]=kind; j["a"]=a.toJson(); j["b"]=b.toJson();
        j["detected_ms"]=(int64_t)detected_ms; j["detected_by"]=detected_by;
        return j;
    }
    static Equivocation fromJson(const Json& j){
        Equivocation e;
        e.kind=j.get_str("kind");
        if(j.has("a")) e.a=HubBlock::fromJson(j.obj.at("a"));
        if(j.has("b")) e.b=HubBlock::fromJson(j.obj.at("b"));
        e.detected_ms=j.get_int("detected_ms"); e.detected_by=j.get_str("detected_by");
        return e;
    }
};

// ═══════════════════════════════════════
//  inclusion proof — "my transaction is in a hub-signed block"
//
//   consists of: hub-signed block + entry hash + Merkle path.
//   All you need to verify it is the hub public key. No ledger, no cooperation from the hub.
//   Whether the entry **contents** match entry_hash (canonical-form recomputation) is up to the caller —
//   gwverify recomputes with the same canonical form as hub journal entries.
//
//   Combine this proof with WOVEN: independent edges have witnessed the block containing my transaction,
//   so to erase that transaction later the hub would have to leave double-signing evidence.
// ═══════════════════════════════════════
struct InclusionProof {
    std::string entry_id, entry_hash;
    uint64_t    seq=0;                 // ledger sequence number (JE number)
    std::vector<merkle::Step> path;
    HubBlock    block;

    bool verify(const std::string& hub_pub, std::string* why=nullptr) const {
        auto fail=[&](const char* w){ if(why) *why=w; return false; };
        if(!block.verify(hub_pub))                         return fail("BLOCK_SIGNATURE_INVALID");
        if(seq<block.journal_from || seq>block.journal_to) return fail("SEQ_OUTSIDE_BLOCK");
        if(!merkle::verify(entry_hash, path, block.journal_root)) return fail("MERKLE_PATH_INVALID");
        if(why) *why="INCLUDED";
        return true;
    }
    Json toJson() const {
        Json j=Json::object();
        j["entry_id"]=entry_id; j["entry_hash"]=entry_hash; j["seq"]=(int64_t)seq;
        j["path"]=merkle::pathJson(path); j["block"]=block.toJson();
        return j;
    }
    static InclusionProof fromJson(const Json& j){
        InclusionProof p;
        if(j.type!=Json::OBJ) return p;
        p.entry_id=j.get_str("entry_id"); p.entry_hash=j.get_str("entry_hash");
        p.seq=(uint64_t)j.get_int("seq");
        if(j.has("path"))  p.path=merkle::pathFrom(j.obj.at("path"));
        if(j.has("block")) p.block=HubBlock::fromJson(j.obj.at("block"));
        return p;
    }
};

// hash of an entry's JSON — **the same canonical form** the hub server uses to make entry hashes.
//   Here so verification tools and edges can check entry contents without the hub code.
//   If the two implementations disagree, a hub-server-side test catches it ("journal hash canonical form matches").
inline std::string journalEntryHash(const Json& e){
    std::ostringstream o;
    o << e.get_str("id") << '|' << e.get_str("type") << '|' << e.get_str("ref") << '|'
      << e.get_int("ts_ms") << '|' << e.get_str("memo") << '|';
    if(e.has("postings") && e.obj.at("postings").type==Json::ARR)
        for(auto& p : e.obj.at("postings").arr)
            o << p.get_str("account") << ':' << p.get_str("asset","USD") << ':' << p.get_int("amount_minor") << ';';
    o << '|';
    if(e.has("parents") && e.obj.at("parents").type==Json::ARR)
        for(auto& h : e.obj.at("parents").arr) o << h.str << ',';
    return crypto::sha256(o.str());
}

// do the entry contents that came with the proof match the proof's entry_hash (prevents swapping the contents)
inline bool entryMatchesProof(const Json& entry, const InclusionProof& p){
    return entry.type==Json::OBJ && entry.get_str("id")==p.entry_id
        && journalEntryHash(entry)==p.entry_hash;
}

inline std::string journalKey(uint64_t seq){
    char b[32]; snprintf(b,sizeof(b),"JE%012llu",(unsigned long long)seq); return b;   // same format as hub entry IDs
}

// ═══════════════════════════════════════════════════
//  edge side — writes its own lane and watches the hub and neighbors
//
//   Knows nothing about the network. It only observes (observe) and creates (make).
//   nodemain.cpp does the HTTP wiring, and this class is verified without sockets.
// ═══════════════════════════════════════════════════
class LaneKeeper {
public:
    enum class Obs { NEW, KNOWN, NO_HUB_KEY, WRONG_HUB, BAD_SIGNATURE, MALFORMED, EQUIVOCATION };
    static const char* obsStr(Obs o){
        switch(o){
            case Obs::NEW: return "NEW"; case Obs::KNOWN: return "KNOWN";
            case Obs::NO_HUB_KEY: return "NO_HUB_KEY"; case Obs::WRONG_HUB: return "WRONG_HUB";
            case Obs::BAD_SIGNATURE: return "BAD_SIGNATURE"; case Obs::MALFORMED: return "MALFORMED";
            default: return "EQUIVOCATION";
        }
    }
    enum class PeerObs { NEW, STALE, SELF, MALFORMED, BAD_SIGNATURE, KEY_CHANGED, LANE_EQUIVOCATION, HUB_DIVERGENCE };
    static const char* peerObsStr(PeerObs o){
        switch(o){
            case PeerObs::NEW: return "NEW"; case PeerObs::STALE: return "STALE";
            case PeerObs::SELF: return "SELF"; case PeerObs::MALFORMED: return "MALFORMED";
            case PeerObs::BAD_SIGNATURE: return "BAD_SIGNATURE"; case PeerObs::KEY_CHANGED: return "KEY_CHANGED";
            case PeerObs::LANE_EQUIVOCATION: return "LANE_EQUIVOCATION";
            default: return "HUB_DIVERGENCE";
        }
    }
    struct ObsResult { Obs kind=Obs::MALFORMED; Equivocation proof; };

private:
    Database*   db_=nullptr;
    std::string edge_id_;
    sign::SignKeyPair kp_;
    std::string hub_key_;
    mutable std::mutex mu_;

    // my lane
    uint64_t    height_=0;
    std::string head_;
    uint64_t    witnessed_=0;
    std::string last_peer_sig_;
    uint64_t    submitted_=0;

    // view of the hub — verified blocks only
    std::map<uint64_t,std::string> hub_;
    uint64_t    contiguous_=0;

    // neighbors
    std::map<std::string,LaneBlock>   peers_;
    std::map<std::string,std::string> peer_keys_;
    std::set<std::string>             confirmed_;     // neighbors whose keys were confirmed by the hub registry
    std::vector<std::string>          peer_alarms_;       // recent distinct alarms (at most MAX_PEER_ALARMS, oldest dropped first)
    uint64_t                          peer_alarms_total_=0;
    // ★ v136 — before, every alarm was just push_back'd. /mesh/gossip is unauthenticated, so anyone could send lane blocks with the wrong key,
    //   changing only the height, and alarm strings piled up forever (memory, and the /mesh/status response kept growing). Same alarm once; the list is capped.
    static constexpr size_t MAX_PEER_ALARMS = 64;
    void alarm(const std::string& a){                     // called with mu_ held
        peer_alarms_total_++;
        for(auto& x : peer_alarms_) if(x==a) return;
        peer_alarms_.push_back(a);
        if(peer_alarms_.size()>MAX_PEER_ALARMS) peer_alarms_.erase(peer_alarms_.begin());
    }
    static constexpr size_t MAX_PEERS = 256;
    // lane key rotation (v134) — my rotation records (including those to send to the hub) and neighbors' rotation chains
    std::vector<LaneRotation>                          my_rot_;
    size_t                                             rot_submitted_=0;
    std::map<std::string,std::vector<LaneRotation>>    peer_rot_;

    // hub key rotation chain (v151) — hub_key_ is the root (pin). EdgeNodeApp stores it in the spool at meta/hub_chain.
    std::vector<LaneRotation> hub_rot_;
    std::vector<LaneKeyEpoch> hub_eps_;
    std::vector<LaneKeyEpoch> hubEpsNoLock() const { return hub_eps_.empty() ? std::vector<LaneKeyEpoch>{LaneKeyEpoch{1,hub_key_}} : hub_eps_; }
    std::string hubKeyAtNoLock(uint64_t h) const { return laneKeyAt(hubEpsNoLock(), h); }

    // hub double-signing evidence — stop if there is any
    std::vector<Equivocation> proofs_;
    bool halted_=false;

    void persistState(){
        if(!db_) return;
        Json s=Json::object();
        s["edge_id"]=edge_id_; s["height"]=(int64_t)height_; s["head"]=head_;
        s["witnessed"]=(int64_t)witnessed_; s["submitted"]=(int64_t)submitted_;
        s["last_peer_sig"]=last_peer_sig_;
        s["rot_submitted"]=(int64_t)rot_submitted_;
        db_->put("lane","state", s);
    }
    HubBlock storedHub(uint64_t h) const {
        if(!db_) return HubBlock{};
        return HubBlock::fromJson(db_->get("hub_blocks", blockKey(h)));
    }
    void raise(Equivocation e){
        for(auto& p : proofs_){
            if(p.a.hash==e.a.hash && p.b.hash==e.b.hash) return;
            if(p.a.hash==e.b.hash && p.b.hash==e.a.hash) return;     // evidence with the same two blocks, just swapped (v137)
        }
        proofs_.push_back(e);
        halted_=true;
        if(db_){
            std::string id="E"+std::to_string(proofs_.size())+"_"+e.a.hash.substr(0,12);
            db_->put("alarms", id, e.toJson());
        }
    }
    void advanceContiguous(){
        while(hub_.count(contiguous_+1)) contiguous_++;
    }

public:
    // the lane key exists only in the edge's local spool. Not even the hub knows it — that's what makes the signature the edge's own.
    bool init(Database* db){
        std::lock_guard lk(mu_);
        db_=db;
        if(!sign::available()) return false;
        if(db_){
            auto k=db_->get("lane","key");
            if(k.type!=Json::NUL){
                kp_.public_hex=k.get_str("public_hex"); kp_.secret_hex=k.get_str("secret_hex");
            }
        }
        if(!kp_.valid()){
            try{ kp_=sign::generate(); }catch(...){ return false; }
            if(db_){
                Json k=Json::object();
                k["public_hex"]=kp_.public_hex; k["secret_hex"]=kp_.secret_hex;
                k["created"]=crypto::timestamp_str();
                db_->put("lane","key", k);
            }
        }
        if(db_){
            auto s=db_->get("lane","state");
            if(s.type!=Json::NUL){
                edge_id_=s.get_str("edge_id");
                height_=(uint64_t)s.get_int("height"); head_=s.get_str("head");
                witnessed_=(uint64_t)s.get_int("witnessed"); submitted_=(uint64_t)s.get_int("submitted");
                last_peer_sig_=s.get_str("last_peer_sig");
                rot_submitted_=(size_t)s.get_int("rot_submitted",0);
            }
            // my rotation records (in order)
            {
                auto ks=db_->keys("lane_rotations"); std::sort(ks.begin(), ks.end());
                for(auto& k : ks){ auto r=LaneRotation::fromJson(db_->get("lane_rotations",k)); if(isHex64(r.new_key)) my_rot_.push_back(r); }
            }
            // recovering from an interrupted rotation — put the new key in key_pending first, write the rotation record, switch keys, then delete pending
            {
                auto pend=db_->get("lane","key_pending");
                if(pend.type==Json::OBJ){
                    if(!my_rot_.empty() && my_rot_.back().new_key==pend.get_str("public_hex") && kp_.public_hex!=pend.get_str("public_hex")){
                        kp_.public_hex=pend.get_str("public_hex"); kp_.secret_hex=pend.get_str("secret_hex");
                        Json k=Json::object(); k["public_hex"]=kp_.public_hex; k["secret_hex"]=kp_.secret_hex;
                        k["created"]=crypto::timestamp_str(); db_->put("lane","key", k);
                    }
                    db_->del("lane","key_pending");
                }
            }
            if(rot_submitted_>my_rot_.size()) rot_submitted_=my_rot_.size();
            for(auto& k : db_->keys("hub_blocks")){
                auto b=HubBlock::fromJson(db_->get("hub_blocks",k));
                if(b.height>0) hub_[b.height]=b.hash;
            }
            advanceContiguous();
            for(auto& k : db_->keys("alarms")){
                auto e=Equivocation::fromJson(db_->get("alarms",k));
                proofs_.push_back(e);
            }
            halted_ = !proofs_.empty();
        }
        if(head_.empty()) head_=ZERO();
        return kp_.valid();
    }

    bool ready() const { std::lock_guard lk(mu_); return kp_.valid() && !edge_id_.empty(); }
    std::string publicKey() const { std::lock_guard lk(mu_); return kp_.public_hex; }
    std::string edgeId() const { std::lock_guard lk(mu_); return edge_id_; }
    void setEdgeId(const std::string& e){
        std::lock_guard lk(mu_);
        if(!validEdgeId(e)) return;
        if(!edge_id_.empty() && edge_id_!=e && height_>0) return;   // a lane is bound to one edge
        edge_id_=e; persistState();
    }
    // ★ v139 — binds the hub key to the spool. Before, it was only in memory, so an edge running without a pin trusted whatever key the hub
    //   presented each time it restarted. If a hub with a different key stood at that address, it accepted a new history unrelated to the saved hub view.
    //   If it differs from the key once set (or the key that verifies the saved hub blocks), it is refused with HUB_KEY_CHANGED.
    bool adoptHubKey(const std::string& k, std::string* why=nullptr){
        std::lock_guard lk(mu_);
        auto fail=[&](const std::string& w){ if(why) *why=w; return false; };
        if(!isHex64(k)) return fail("BAD_HUB_KEY");
        if(!hub_key_.empty()) return hub_key_==k ? true : fail("HUB_KEY_CHANGED — this spool was verified with "+hub_key_.substr(0,16)+"...");
        if(db_){
            auto s=db_->get("lane","hub_key");
            std::string saved = s.type==Json::OBJ ? s.get_str("public_hex") : "";
            if(!saved.empty() && saved!=k)
                return fail("HUB_KEY_CHANGED — this spool was verified with "+saved.substr(0,16)+"..., current key "+k.substr(0,16)+"...");
            if(saved.empty()){
                // pre-v139 spool — no saved key, but if there are verified hub blocks, they must verify with this key
                if(!hub_.empty() && !storedHub(hub_.rbegin()->first).verify(k))
                    return fail("HUB_KEY_CHANGED — the saved hub blocks don't verify with "+k.substr(0,16)+"...");
                Json j=Json::object(); j["public_hex"]=k; j["adopted"]=crypto::timestamp_str();
                if(!db_->put("lane","hub_key", j)) return fail("SPOOL_WRITE_FAILED — couldn't write the hub key to the spool");
            }
        }
        hub_key_=k;
        return true;
    }
    void setHubKey(const std::string& k){ adoptHubKey(k); }
    std::string hubKey() const { std::lock_guard lk(mu_); return hub_key_; }
    std::string hubKeyAt(uint64_t h) const { std::lock_guard lk(mu_); return hubKeyAtNoLock(h); }
    void noteAlarm(const std::string& a){ std::lock_guard lk(mu_); alarm(a); }
    std::string savedHubKey() const { std::lock_guard lk(mu_); return db_ ? db_->get("lane","hub_key").get_str("public_hex") : ""; }
    // accepts a hub key rotation chain. Only if it chains from the root (my pin) by signatures, continues the chain I know unchanged,
    // and doesn't overturn blocks I've already seen. A forked chain raises an alarm and is refused.
    bool setHubChain(const std::vector<LaneRotation>& rots, std::string* why=nullptr){
        std::lock_guard lk(mu_);
        auto fail=[&](const std::string& w){ if(why) *why=w; return false; };
        if(hub_key_.empty()) return fail("NO_HUB_KEY");
        if(rots.size()<hub_rot_.size()) return true;              // a stale response — keep the chain I know
        std::string w;
        auto eps=hubKeyEpochs(rots, hub_key_, &w);
        if(eps.empty()) return fail(w);
        if(!chainExtends(hub_rot_, rots)){ alarm("HUB_KEY_FORK — the hub key rotation chain forked from the one I know"); return fail("HUB_KEY_FORK"); }
        // must agree with blocks I already verified — the block just above the rotation height must be signed with the new key (comparing only heights would reject my own chain on restart)
        for(auto& rr : rots){
            if(rr.at_height+1>contiguous_) continue;
            auto b=storedHub(rr.at_height+1);
            if(b.height!=0 && b.hub_key!=rr.new_key)
                return fail("HUB_ROTATION_BEHIND_VIEW — height "+std::to_string(rr.at_height+1)+" was already verified with a different key");
        }
        hub_rot_=rots; hub_eps_=eps;
        return true;
    }
    bool halted() const { std::lock_guard lk(mu_); return halted_; }
    uint64_t contiguousHeight() const { std::lock_guard lk(mu_); return contiguous_; }
    uint64_t height() const { std::lock_guard lk(mu_); return height_; }

    HubBlock hubBlock(uint64_t h) const { return storedHub(h); }
    HubBlock hubHeadBlock() const {
        uint64_t c; { std::lock_guard lk(mu_); c=contiguous_; }
        return c ? storedHub(c) : HubBlock{};
    }

    // ── observing hub blocks ──
    //   checks the neighboring heights above and below and the links. Catches mismatches in whatever order blocks arrive.
    ObsResult observeHubBlock(const HubBlock& b, const std::string& source="hub"){
        ObsResult r;
        std::lock_guard lk(mu_);
        if(hub_key_.empty()){ r.kind=Obs::NO_HUB_KEY; return r; }
        if(b.height==0 || !isHex64(b.hash)){ r.kind=Obs::MALFORMED; return r; }
        const std::string expect=hubKeyAtNoLock(b.height);          // the key that should have signed that height (v151)
        if(!crypto::constant_time_equal(b.hub_key, expect)){ r.kind=Obs::WRONG_HUB; return r; }
        if(!b.verify(expect)){ r.kind=Obs::BAD_SIGNATURE; return r; }
        if(b.height==1 && b.prev!=ZERO()){ r.kind=Obs::MALFORMED; return r; }

        auto proof=[&](const HubBlock& x, const HubBlock& y){
            Equivocation e; e.a=x; e.b=y; e.detected_ms=crypto::now_ms();
            e.detected_by=edge_id_+"@"+source;
            Equivocation::classify(x,y,hubKeyAtNoLock(x.height),hubKeyAtNoLock(y.height),&e.kind);
            raise(e);
            r.kind=Obs::EQUIVOCATION; r.proof=e;
        };

        auto same=hub_.find(b.height);
        if(same!=hub_.end()){
            if(same->second==b.hash){ r.kind=Obs::KNOWN; return r; }
            proof(storedHub(b.height), b); return r;
        }
        auto below=hub_.find(b.height-1);
        if(b.height>1 && below!=hub_.end() && below->second!=b.prev){
            proof(storedHub(b.height-1), b); return r;
        }
        auto above=hub_.find(b.height+1);
        if(above!=hub_.end()){
            auto ab=storedHub(b.height+1);
            if(ab.prev!=b.hash){ proof(b, ab); return r; }
        }
        // the conflict check comes first, regardless of time (even a future-dated block is double-signing evidence).
        // But a future-dated block isn't accepted into my view or witnessed.
        if(b.ts_ms > crypto::now_ms()+MAX_FUTURE_SKEW_MS){ r.kind=Obs::MALFORMED; return r; }
        hub_[b.height]=b.hash;
        if(db_) db_->put("hub_blocks", blockKey(b.height), b.toJson());
        advanceContiguous();
        r.kind=Obs::NEW;
        return r;
    }

    // evidence sent by a neighbor — if it verifies with my pin (hub key), I stop too
    bool acceptProof(const Equivocation& e){
        std::lock_guard lk(mu_);
        if(hub_key_.empty() || !e.validChain(hubEpsNoLock())) return false;
        raise(e);
        return true;
    }
    std::vector<Equivocation> proofs() const { std::lock_guard lk(mu_); return proofs_; }

    // ── observing neighbor lanes ──
    // neighbor lane keys received from the hub registry. If they differ from a key seen first via gossip,
    // follow the registry and drop earlier heads that neighbor sent.
    // Only **confirmed neighbors** go into a lane block's cross-references — gossip is unauthenticated,
    // so anyone could make a self-signed lane and push it in.
    // ── lane key rotation (v134) ──
    //   hands my key over to a new key. The rotation record is co-signed by the old and new keys. Old key up to the current height, new key above.
    //   ★ the old secret key isn't kept — if you're rotating because the key leaked, keeping it around only adds risk (the public key is in the rotation record).
    bool rotateKey(LaneRotation& out, std::string* why=nullptr){
        std::lock_guard lk(mu_);
        auto fail=[&](const char* w){ if(why) *why=w; return false; };
        if(!kp_.valid() || !db_)  return fail("LANE_KEY_UNAVAILABLE");
        if(edge_id_.empty())      return fail("LANE_NOT_BOUND — this spool has never registered a lane with the hub (start normally once first)");
        if(halted_)               return fail("HALTED — no rotation while holding hub double-signing evidence");
        if(my_rot_.size()>=MAX_LANE_ROTATIONS) return fail("TOO_MANY_ROTATIONS");
        if(!my_rot_.empty() && my_rot_.back().at_height>=height_)
            return fail("ROTATION_TOO_SOON — no lane block signed with the current key yet (the hub and neighbors refuse a second rotation at the same height)");
        sign::SignKeyPair nk;
        try{ nk=sign::generate(); }catch(...){ return false; }
        LaneRotation r;
        try{ r=LaneRotation::make(edge_id_, height_, kp_, nk); }catch(...){ return false; }
        if(!r.verify(kp_.public_hex)) return false;
        Json pend=Json::object(); pend["public_hex"]=nk.public_hex; pend["secret_hex"]=nk.secret_hex;
        db_->put("lane","key_pending", pend);                                   // 1) new key (if interrupted, startup cleans up)
        char id[24]; snprintf(id,sizeof(id),"R%06zu", my_rot_.size()+1);
        db_->put("lane_rotations", id, r.toJson());                            // 2) rotation record
        Json k=Json::object(); k["public_hex"]=nk.public_hex; k["secret_hex"]=nk.secret_hex;
        k["created"]=crypto::timestamp_str(); k["rotated_from"]=kp_.public_hex;
        db_->put("lane","key", k);                                             // 3) switch keys
        db_->del("lane","key_pending");                                        // 4) clean up
        my_rot_.push_back(r); kp_=nk;
        persistState();
        out=r;
        return true;
    }
    std::vector<LaneRotation> rotations() const { std::lock_guard lk(mu_); return my_rot_; }
    Json rotationsJson() const {
        std::lock_guard lk(mu_);
        Json a=Json::array(); for(auto& r : my_rot_) a.push(r.toJson()); return a;
    }
    // rotations not yet announced to the hub (must be sent **before** lane blocks — so the hub can verify blocks signed with the new key)
    std::vector<LaneRotation> unsubmittedRotations() const {
        std::lock_guard lk(mu_);
        return std::vector<LaneRotation>(my_rot_.begin()+(long)std::min(rot_submitted_, my_rot_.size()), my_rot_.end());
    }
    void markRotationSubmitted(const std::string& hash){
        std::lock_guard lk(mu_);
        for(size_t i=rot_submitted_; i<my_rot_.size(); i++)
            if(my_rot_[i].hash==hash){ rot_submitted_=i+1; persistState(); return; }
    }

    // a neighbor's rotation — accepted only if signed by the key I currently know for that neighbor (same whether it arrives via gossip or the registry)
    bool observePeerRotation(const LaneRotation& r){
        std::lock_guard lk(mu_);
        if(r.edge_id==edge_id_ || !validEdgeId(r.edge_id)) return false;
        auto it=peer_rot_.find(r.edge_id);
        if(it!=peer_rot_.end()) for(auto& x : it->second) if(x.hash==r.hash) return true;     // already known
        std::string cur;
        if(it!=peer_rot_.end() && !it->second.empty()) cur=it->second.back().new_key;
        else { auto pk=peer_keys_.find(r.edge_id); if(pk!=peer_keys_.end()) cur=pk->second; }
        // rotations from neighbors whose key I don't know aren't accepted — verify("") would pass a self-signed rotation made by anyone,
        // letting gossip alone plant someone else's lane key. The first key comes from the registry (setPeerKeyChain).
        if(cur.empty()) return false;
        if(!r.verify(cur)){ alarm("BAD_ROTATION "+r.edge_id); return false; }
        if(it!=peer_rot_.end() && it->second.size()>=MAX_LANE_ROTATIONS) return false;
        if(it!=peer_rot_.end() && !it->second.empty() && r.at_height <= it->second.back().at_height){
            alarm("ROTATION_REGRESSED "+r.edge_id); return false;
        }
        peer_rot_[r.edge_id].push_back(r);
        peer_keys_[r.edge_id]=r.new_key;
        return true;
    }

    // the registry's whole lane entry (current key + rotation chain). If the chain links by signatures and a key I already know is in it,
    // take the whole chain — so neighbor blocks from before the rotation can be verified with the old key. Otherwise setPeerKey (alarm if different).
    void setPeerKeyChain(const std::string& edge, const std::vector<LaneRotation>& rots, const std::string& key){
        if(rots.empty()){ setPeerKey(edge, key); return; }
        if(laneKeyEpochs(edge, rots, key).empty()){
            std::lock_guard lk(mu_); alarm("BAD_ROTATION_CHAIN "+edge); return;
        }
        {
            std::lock_guard lk(mu_);
            if(!validEdgeId(edge) || edge==edge_id_) return;
            auto pk=peer_keys_.find(edge);
            bool known_ok = pk==peer_keys_.end() || pk->second==rots.front().old_key;
            for(auto& r : rots) if(pk!=peer_keys_.end() && pk->second==r.new_key) known_ok=true;
            if(known_ok){
                auto pr=peer_rot_.find(edge);
                if(pr==peer_rot_.end() || pr->second.size()<=rots.size()){ peer_rot_[edge]=rots; }
                peer_keys_[edge]=key; confirmed_.insert(edge);
                return;
            }
        }
        setPeerKey(edge, key);
    }
    void setPeerKey(const std::string& edge, const std::string& key){
        std::lock_guard lk(mu_);
        if(!validEdgeId(edge) || !isHex64(key) || edge==edge_id_) return;
        // when the registry lags (v136) — if a rotation arrived first via gossip while the hub was stopped, the hub still gives the old key.
        // If it's an old key from a chain I confirmed by signatures, the hub is just late — no alarm and no discarding of the neighbor's head.
        {
            auto pr=peer_rot_.find(edge);
            if(pr!=peer_rot_.end()) for(auto& r : pr->second) if(r.old_key==key) return;
        }
        auto it=peer_keys_.find(edge);
        if(it!=peer_keys_.end() && it->second!=key){
            alarm("REGISTRY_KEY_DIFFERS "+edge);
            peers_.erase(edge);
        }
        peer_keys_[edge]=key;
        confirmed_.insert(edge);
    }
    PeerObs observePeerLane(const LaneBlock& lb){
        std::lock_guard lk(mu_);
        if(lb.edge_id==edge_id_) return PeerObs::SELF;
        if(!validEdgeId(lb.edge_id) || !isHex64(lb.lane_key)) return PeerObs::MALFORMED;
        auto pr=peer_rot_.find(lb.edge_id);
        bool rotated = pr!=peer_rot_.end() && !pr->second.empty();
        if(rotated){
            // a neighbor that rotated — must be the key for that height (v134). A block signed with the old key after rotation is evidence the old key leaked
            auto eps=laneKeyEpochs(lb.edge_id, pr->second, "");
            std::string expected=laneKeyAt(eps, lb.height);
            if(!expected.empty() && expected!=lb.lane_key){
                bool old=false; for(auto& e : eps) if(e.key==lb.lane_key) old=true;
                alarm(std::string(old ? "ROTATED_KEY_REUSED " : "KEY_CHANGED ")+lb.edge_id+"@"+std::to_string(lb.height));
                return PeerObs::KEY_CHANGED;
            }
        } else {
            auto pk=peer_keys_.find(lb.edge_id);
            if(pk!=peer_keys_.end() && pk->second!=lb.lane_key){
                alarm("KEY_CHANGED "+lb.edge_id);
                return PeerObs::KEY_CHANGED;
            }
        }
        if(!lb.verify(lb.lane_key)) return PeerObs::BAD_SIGNATURE;
        auto cur=peers_.find(lb.edge_id);
        if(cur==peers_.end() && peers_.size()>=MAX_PEERS && !confirmed_.count(lb.edge_id))
            return PeerObs::STALE;                       // so unknown lanes can't fill memory
        if(!rotated) peer_keys_[lb.edge_id]=lb.lane_key;  // a rotated neighbor's current key is set by its rotation chain (so old-height blocks can't revert it)
        if(cur!=peers_.end() && cur->second.height==lb.height && cur->second.hash!=lb.hash){
            alarm("LANE_EQUIVOCATION "+lb.edge_id+"@"+std::to_string(lb.height));
            return PeerObs::LANE_EQUIVOCATION;
        }
        bool fresh = cur==peers_.end() || cur->second.height<lb.height;
        if(fresh) peers_[lb.edge_id]=lb;
        // the hub block a neighbor saw differs from the one I saw — we need to fetch the evidence (signed blocks)
        if(lb.hub_height>0){
            auto mine=hub_.find(lb.hub_height);
            if(mine!=hub_.end() && mine->second!=lb.hub_hash) return PeerObs::HUB_DIVERGENCE;
        }
        return fresh ? PeerObs::NEW : PeerObs::STALE;
    }
    std::vector<LaneRef> peerHeads() const {
        std::lock_guard lk(mu_);
        std::vector<LaneRef> v;
        for(auto&[e,b] : peers_) v.push_back(b.ref());
        return v;
    }

    // ── creating my lane block ──
    //   only when there's a newly witnessed hub block or a new neighbor head.
    //   Not while stopped on evidence — signing that you witnessed some hub block
    //   is itself vouching for that hub.
    bool makeLaneBlock(LaneBlock& out, size_t max_peers=32){
        std::lock_guard lk(mu_);
        if(halted_ || edge_id_.empty() || !kp_.valid()) return false;
        uint64_t target=contiguous_;
        std::vector<LaneRef> refs;
        for(auto&[e,b] : peers_){
            if(refs.size()>=max_peers) break;
            if(confirmed_.count(e)) refs.push_back(b.ref());
        }
        sortRefs(refs);
        std::string psig;
        for(auto& r : refs) psig += r.edge_id+":"+std::to_string(r.height)+";";
        if(target==witnessed_ && psig==last_peer_sig_ && height_>0) return false;
        if(target<witnessed_) return false;   // the witnessed height never goes back

        LaneBlock b;
        b.edge_id=edge_id_; b.height=height_+1;
        b.prev= height_==0 ? ZERO() : head_;
        b.hub_height=target;
        b.hub_hash= target==0 ? ZERO() : hub_[target];
        b.peers=refs; b.ts_ms=crypto::now_ms();
        b.lane_key=kp_.public_hex;
        b.hash=b.computeHash();
        try{ b.sig=sign::signMessage(b.signingMessage(), kp_.secret_hex); }catch(...){ return false; }

        height_=b.height; head_=b.hash; witnessed_=target; last_peer_sig_=psig;
        if(db_) db_->put("lane_blocks", blockKey(b.height), b.toJson());
        persistState();
        out=b;
        return true;
    }
    LaneBlock laneBlock(uint64_t h) const {
        if(!db_) return LaneBlock{};
        return LaneBlock::fromJson(db_->get("lane_blocks", blockKey(h)));
    }
    LaneBlock headLaneBlock() const {
        uint64_t h; { std::lock_guard lk(mu_); h=height_; }
        return h ? laneBlock(h) : LaneBlock{};
    }
    // lane blocks not yet sent to the hub (in order)
    std::vector<LaneBlock> unsubmitted(size_t max=32) const {
        uint64_t from, to;
        { std::lock_guard lk(mu_); from=submitted_+1; to=height_; }
        std::vector<LaneBlock> v;
        for(uint64_t h=from; h<=to && v.size()<max; h++){
            auto b=laneBlock(h); if(b.height) v.push_back(b);
        }
        return v;
    }
    void markSubmitted(uint64_t h){
        std::lock_guard lk(mu_);
        if(h>submitted_ && h<=height_){ submitted_=h; persistState(); }
    }
    void rewindSubmitted(uint64_t expected_next){
        std::lock_guard lk(mu_);
        if(expected_next>0 && expected_next-1<submitted_){ submitted_=expected_next-1; persistState(); }
    }

    Json statusJson() const {
        std::lock_guard lk(mu_);
        Json j=Json::object();
        j["edge_id"]=edge_id_; j["lane_key"]=kp_.public_hex;
        j["key_rotations"]=(int64_t)my_rot_.size();
        j["lane_height"]=(int64_t)height_; j["lane_head"]=head_;
        j["submitted"]=(int64_t)submitted_;
        j["hub_key"]=hub_key_;
        j["hub_key_now"]=hubEpsNoLock().back().key;
        j["hub_key_rotations"]=(int64_t)hub_rot_.size();
        j["hub_verified_height"]=(int64_t)contiguous_;
        j["witnessed_height"]=(int64_t)witnessed_;
        j["halted"]=halted_;
        j["proofs"]=(int64_t)proofs_.size();
        Json ps=Json::array();
        for(auto&[e,b] : peers_){
            Json p=Json::object();
            p["edge_id"]=e; p["height"]=(int64_t)b.height; p["hub_height"]=(int64_t)b.hub_height;
            ps.push(p);
        }
        j["peers"]=ps;
        Json pa=Json::array(); for(auto& a : peer_alarms_) pa.push(a);
        j["peer_alarms_total"]=(int64_t)peer_alarms_total_;
        j["peer_alarms"]=pa;
        return j;
    }
    Json proofsJson() const {
        std::lock_guard lk(mu_);
        Json a=Json::array(); for(auto& p : proofs_) a.push(p.toJson()); return a;
    }
};

} // namespace weave
