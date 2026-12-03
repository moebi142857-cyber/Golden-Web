#pragma once
// ═══════════════════════════════════════════════════
// meshnet.h — web transport layer: puts consensus nodes on a real network
//
//   The hub and edges run **the same code**. The only differences are the signing key and authority (hub-signed commands).
//
//   Propagation — flooding
//     The first time a message is seen it goes into the consensus node and is passed to every neighbor except the sender.
//     So even if the direct A-B link is cut, it gets through as long as any one path survives: A-C-B, A-D-E-B …
//     Deduplication is by message hash (the consensus side adds rb/at to retransmissions so they pass).
//
//   Self-healing — peer exchange (PEX)
//     Periodically asks neighbors for their neighbor lists and adopts unknown nodes as neighbors (up to max_peers).
//     Neighbors that fail repeatedly are dropped (seed neighbors are not). So when a neighbor dies,
//     another path forms automatically.
//
//   Threads
//     · 1 consensus loop: ticks every 20ms and puts outgoing messages in per-neighbor queues
//     · 1 send thread per neighbor: so a slow neighbor doesn't hold up the others
//     · HTTP receive threads belong to HttpServer (handleIncoming)
//     The consensus node (mesh::Node) is not thread-safe — only touch it under mu_.
// ═══════════════════════════════════════════════════
#include <atomic>
#include <thread>
#include <mutex>
#include <deque>
#include <set>
#include <vector>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <memory>
#include <unordered_map>
#include <chrono>
#include <condition_variable>
#include "meshbft.h"
#include "httpclient.h"

namespace mesh {

// ── neighbor address scope ──
//   Addresses **learned** through peer exchange (PEX) or /web/msg's from are values someone else told us. Adopting them as neighbors directly would make the node
//   POST consensus messages to them — it could be made to send requests to internal services such as 127.0.0.1:6379 or cloud metadata (169.254.169.254)
//   (SSRF). Seeds given in config are not filtered. Learned addresses are accepted only within the same scope as my own address:
//     loopback   — only if I'm loopback too (single-machine tests)
//     private    — only if I'm private or loopback too
//     public/names — accepted (we can't know what a name resolves to — a limitation. Block internal names at the firewall)
//     link-local, 0.x, multicast, IPv6 literals, numeric-only variants (2130706433, 127.1, 0x7f.1) — not accepted
enum class AddrScope { LOOPBACK, PRIVATE, PUBLIC, NAME, FORBIDDEN };
inline AddrScope addrScope(const std::string& host){
    if(host.empty() || host.size()>253) return AddrScope::FORBIDDEN;
    std::string h; for(char ch : host) h+=(char)std::tolower((unsigned char)ch);
    for(char ch : h) if(!(std::isalnum((unsigned char)ch) || ch=='.' || ch=='-')) return AddrScope::FORBIDDEN;
    if(h=="localhost" || (h.size()>10 && h.compare(h.size()-10,10,".localhost")==0)) return AddrScope::LOOPBACK;
    unsigned a=0,b=0,c=0,d=0; char extra=0;
    if(std::sscanf(h.c_str(),"%u.%u.%u.%u%c",&a,&b,&c,&d,&extra)==4){
        if(a>255||b>255||c>255||d>255) return AddrScope::FORBIDDEN;
        if(a==127) return AddrScope::LOOPBACK;
        if(a==0 || a>=224 || (a==169 && b==254)) return AddrScope::FORBIDDEN;
        if(a==10 || (a==172 && b>=16 && b<=31) || (a==192 && b==168) || (a==100 && b>=64 && b<=127)) return AddrScope::PRIVATE;
        return AddrScope::PUBLIC;
    }
    // made only of digits, dots and x but not four dotted decimals — some resolvers turn it into an internal address
    bool numeric=true; for(char ch : h) if(!(std::isdigit((unsigned char)ch) || ch=='.' || ch=='x')) numeric=false;
    if(numeric) return AddrScope::FORBIDDEN;
    // if the last label starts with a digit it isn't a name (including hex variants like 0x7f.0.0.1)
    auto dot=h.rfind('.'); std::string last = dot==std::string::npos ? h : h.substr(dot+1);
    if(!last.empty() && std::isdigit((unsigned char)last[0])) return AddrScope::FORBIDDEN;
    return AddrScope::NAME;
}
// ── TLS neighbor addresses (v171) ── "https://name" is a neighbor reached over TLS (certificate and host name verified) (httpclient.h).
//   With the hub behind a TLS proxy, nodes on other machines can reach it only over https — the hub announces --web-self as https://name:443.
//   Scope rules apply unchanged to the host with the prefix removed (https://127.0.0.1 and https://169.254.169.254 are blocked too). http:// is not accepted.
inline std::string scopeHost(const std::string& host){
    if(host.size()>8){
        std::string p=host.substr(0,8); for(auto& ch : p) ch=(char)std::tolower((unsigned char)ch);
        if(p=="https://") return host.substr(8);
    }
    return host;
}
inline bool peerScopeOk(const std::string& self_host_in, const std::string& host_in){
    std::string self_host=scopeHost(self_host_in), host=scopeHost(host_in);
    AddrScope t=addrScope(host);
    if(t==AddrScope::FORBIDDEN) return false;
    AddrScope s=addrScope(self_host);                 // if my address is unknown (empty), treat it as public — the strictest
    if(t==AddrScope::LOOPBACK) return s==AddrScope::LOOPBACK;
    if(t==AddrScope::PRIVATE)  return s==AddrScope::LOOPBACK || s==AddrScope::PRIVATE;
    return true;
}

// ★ if my address (--web-self) is left as loopback while joined with a hub or neighbors on other machines — the default is 127.0.0.1:<port> —
//   others can't learn me through peer exchange (scope rule: public and private nodes don't accept loopback addresses), and I may not learn
//   the addresses they tell me either. It stays connected only through the configured seeds (--peer, hub), and the "net that reconnects itself" quietly never forms.
//   We warn at startup. Empty string = no problem.
inline std::string selfAddressWarning(const std::string& self, const std::vector<std::string>& seed_hosts){
    auto c=self.rfind(':');
    std::string h = scopeHost(c==std::string::npos ? self : self.substr(0,c));
    if(addrScope(h)!=AddrScope::LOOPBACK) return "";
    for(auto& s : seed_hosts)
        if(addrScope(scopeHost(s))!=AddrScope::LOOPBACK)
            return "this node's web address is "+self+" (loopback) but neighbor/hub "+s+" is on another machine — other nodes can't find this node "
                   "through peer exchange. Set --web-self <address:port other nodes can reach>";
    return "";
}

class WebRuntime {
public:
    struct Options {
        std::string self;                 // address host:port at which other nodes reach me (announced via PEX)
        size_t  max_peers=16;
        int     tick_ms=20;
        int     pex_every_ms=5000;
        int     drop_after_fails=10;      // drop a (non-seed) neighbor after this many consecutive failures
        size_t  max_batch_bytes=256*1024; // below HttpServer's body limit (1MB)
        // bytes that may pile up for one neighbor. Before, it was limited only by count (20k) — proposals and certificates are up to 400KB each, so
        //   one unreachable neighbor could hold several GB. When full, new messages are dropped (consensus recovers via retransmission and catch-up).
        size_t  max_queue_bytes=16*1024*1024;
        int64_t seen_ttl_ms=120000;
        size_t  max_seen=200000;          // cap on the dedup table (valid messages are remembered regardless of the cap)
        size_t  max_msgs_per_post=4000;   // messages processed per request (the sender's 256KB batches are below this)
        // if more than this many messages in one request have bad signatures, the rest are ignored. Honest neighbors relay "only valid ones", so this is 0 for them.
        int     max_bad_sigs_per_post=64;
        // light-proof limit (total, per second). A proof combines two buckets of size accounts/256 under the lock — a few ms for a million accounts.
        //   It's an unauthenticated path, so a few hundred per second would starve consensus of the lock. Wallets ask occasionally. Bursts up to twice this. 0 = off.
        int     proofs_per_s=50;
        // fence — if this ever returns false, this runtime **stops permanently** (it no longer
        //   touches the consensus node: no votes, proposals, WAL or state writes). When the hub runs as several processes, this keeps the one that
        //   lost the signing lease from voting with the same key as the new owner (= double vote → permanent ban) or overwriting
        //   the WAL in the shared store. If empty, always true (edges, single hub).
        std::function<bool()> may_act;
    };

    WebRuntime(Config cfg, State genesis, Database* db, Options opt)
        : node_(std::move(cfg), std::move(genesis), db), opt_(std::move(opt)) {}
    ~WebRuntime(){ stop(); }

    void addPeer(const std::string& host, int port, bool seed=false){
        std::string key=host+":"+std::to_string(port);
        if(key==opt_.self) return;
        std::lock_guard lk(peers_mu_);
        if(peers_.count(key) || peers_.size()>=opt_.max_peers) return;
        auto p=std::make_shared<Peer>();
        p->host=host; p->port=port; p->seed=seed; p->key=key;
        peers_[key]=p;
        if(running_) startSender(p);
    }

    void start(){
        if(running_) return;
        running_=true;
        { std::lock_guard lk(peers_mu_); for(auto&[k,p] : peers_) startSender(p); }
        loop_=std::thread([this]{ runLoop(); });
        pex_=std::thread([this]{ pexLoop(); });
    }
    void stop(){
        if(!running_) return;
        running_=false;
        if(loop_.joinable()) loop_.join();
        if(pex_.joinable()) pex_.join();
        std::vector<std::shared_ptr<Peer>> ps;
        {
            std::lock_guard lk(peers_mu_);
            for(auto&[k,p] : peers_) ps.push_back(p);
            for(auto& p : retired_) ps.push_back(p);       // also wait for the threads of retired neighbors to finish
            retired_.clear();
        }
        for(auto& p : ps){ p->alive=false; p->cv.notify_all(); if(p->th.joinable()) p->th.join(); }
        // so start() can be called again — keep the neighbors but start fresh send threads
        for(auto& p : ps){ p->alive=true; p->finished=false; }
    }

    // ── receive (called by the HTTP handler) ──  body: {"from":"host:port","msgs":[...]}
    Json handleIncoming(const Json& body){
        std::string from=body.get_str("from");
        int accepted=0;
        if(body.has("msgs") && body.obj.at("msgs").type==Json::ARR){
            const auto& arr=body.obj.at("msgs").arr;
            size_t lim=std::min(arr.size(), opt_.max_msgs_per_post);      // so one request can't hold the consensus lock for long
            std::vector<char> keep(lim, 1);
            prefilter(arr, lim, keep);                                   // ★ signature checks happen outside the lock
            std::lock_guard lk(mu_);
            if(haltedLocked()){ Json r=Json::object(); r["ok"]=false; r["error"]="HALTED"; return r; }
            int64_t now=nowMs();
            try {
                for(size_t i=0;i<lim;i++){
                    if(!keep[i]) continue;
                    const Json& m=arr[i];
                    if(m.type!=Json::OBJ) continue;
                    std::string h=crypto::sha256(m.dump());
                    if(seen_.count(h)) continue;
                    // web — to everyone except the sender. But only when consensus says it's "a valid one seen for the first time".
                    //   This entrance is unauthenticated, so relaying unconditionally would amplify one bucket of garbage across the whole network.
                    bool ok=node_.onMessage(m, now);
                    // the dedup table always remembers valid ones. Adding garbage too (a different forged message each time) would make
                    //   the table grow without end for seen_ttl_ms — add only while below the cap.
                    if(ok || seen_.size()<opt_.max_seen) seen_[h]=now;
                    if(ok){ relay(m, from); accepted++; }
                }
                flushOutboxLocked();
            } catch(const std::exception& e){ faultLocked(e.what()); }
              catch(...){ faultLocked("unknown"); }
            if(halted_){ Json r=Json::object(); r["ok"]=false; r["error"]="HALTED"; return r; }
        }
        // if the other side found me first, adopt it as a neighbor — but only if it brought at least one **new, valid**
        //   consensus message. from is unauthenticated, so without this condition fake addresses could fill
        //   the neighbor list (max_peers at most) and leave no room for real neighbors.
        if(accepted>0) offerPeer(from);
        Json r=Json::object(); r["ok"]=true; r["accepted"]=(int64_t)accepted; r["height"]=(int64_t)height();
        return r;
    }

    // ★ an address someone else told us — not adopted right away but kept as a candidate. The peer-exchange thread checks it with GET /web/status and
    //   it becomes a neighbor only if it is **a node on the same chain**. Before, it was added right away, so if one neighbor reported 16 arbitrary addresses
    //   the neighbor slots filled up with them and real neighbors couldn't get in (unreachable addresses dropped out after 10 failures and were refilled).
    //   Outside the scope (peerScopeOk) it doesn't even become a candidate. Returns: whether it was accepted as a candidate.
    bool offerPeer(const std::string& addr){
        auto c=addr.rfind(':');
        if(addr.empty() || addr.size()>300 || c==std::string::npos) return false;
        int port=atoi(addr.c_str()+c+1);
        if(port<=0 || port>65535) return false;
        std::string host=addr.substr(0,c), key=host+":"+std::to_string(port);
        if(key==opt_.self || !peerScopeOk(selfHost(), host)) return false;
        { std::lock_guard lk(peers_mu_); if(peers_.count(key) || peers_.size()>=opt_.max_peers) return false; }
        std::lock_guard lk(cand_mu_);
        if(cand_set_.count(key) || rejected_.count(key)) return false;
        if(cand_.size()>=64) return false;
        cand_.push_back(key); cand_set_.insert(key);
        return true;
    }
    size_t peerCount() const { std::lock_guard lk(peers_mu_); return peers_.size(); }
    size_t candidateCount() const { std::lock_guard lk(cand_mu_); return cand_.size(); }

    uint64_t badSigs() const { return bad_sigs_.load(); }

    Json peersJson() const {
        Json a=Json::array();
        std::lock_guard lk(peers_mu_);
        for(auto&[k,p] : peers_) a.push(k);
        if(!opt_.self.empty()) a.push(opt_.self);
        return a;
    }

    // ── client ──
    std::string submit(const Command& c){
        std::lock_guard lk(mu_);
        if(haltedLocked()) return "HALTED";
        try {
            std::string why=node_.submit(c);
            flushOutboxLocked();
            return why;
        } catch(const std::exception& e){ faultLocked(e.what()); }
          catch(...){ faultLocked("unknown"); }
        return "HALTED";
    }
    // ★ store reads happen outside the consensus lock. GET /web/receipt and /web/cert are unauthenticated — before, every request for an unknown ID or old height
    //   read the store inside the lock (one round trip each with PostgreSQL). If it's in memory, read it under the lock directly; otherwise release the lock and read.
    bool receipt(const std::string& id, Outcome& o){
        Database* db=nullptr;
        { std::lock_guard lk(mu_); if(node_.receiptMem(id,o)) return true; db=node_.store(); }
        if(!db) return false;
        Json j=db->get("mesh_receipts", id);
        if(j.type!=Json::OBJ) return false;
        o.ok=j.has("ok") && j.obj.at("ok").bval; o.error=j.get_str("error"); return true;
    }
    uint64_t height(){ std::lock_guard lk(mu_); return node_.height(); }
    // state snapshot (copy for queries) — copies the whole ledger (O(N)) inside the consensus lock.
    //   Not used on unauthenticated request paths (a request flood could stall consensus). Use the narrow queries below.
    State stateCopy(){ std::lock_guard lk(mu_); return node_.state(); }
    Json accountJson(const std::string& acct, const std::function<Json(const State&,const std::string&)>& f){
        std::lock_guard lk(mu_); return f(node_.state(), acct);
    }
    // light proof — uses the incremental root cache directly (no copy)
    Json proof(const std::string& acct){
        std::lock_guard lk(mu_);
        if(opt_.proofs_per_s>0){
            int64_t now=nowMs();
            if(proof_at_==0){ proof_at_=now; proof_tokens_=opt_.proofs_per_s*2.0; }
            proof_tokens_=std::min<double>(opt_.proofs_per_s*2.0, proof_tokens_+(double)(now-proof_at_)*opt_.proofs_per_s/1000.0);
            proof_at_=now;
            if(proof_tokens_<1){ Json e=Json::object(); e["error"]="RATE_LIMITED"; return e; }
            proof_tokens_-=1;
        }
        return node_.state().proveAccount(acct);
    }
    std::string stateRoot(uint64_t& h){ std::lock_guard lk(mu_); h=node_.state().height; return node_.state().root(); }
    std::map<std::string,std::string> members(){ std::lock_guard lk(mu_); return node_.state().members; }
    std::string hubId(){ std::lock_guard lk(mu_); return node_.state().hub_id; }
    std::string chainId(){ std::lock_guard lk(mu_); return node_.state().chain_id; }
    bool isBanned(const std::string& id, const std::string& pubkey){ std::lock_guard lk(mu_); return node_.state().isBanned(id, pubkey); }
    Cert cert(uint64_t h){
        Database* db=nullptr;
        { std::lock_guard lk(mu_); Cert c; if(node_.certMem(h,c)) return c; db=node_.store(); }
        if(!db) return Cert{};
        return Cert::fromJson(db->get("mesh_blocks", Node::certKey(h)));
    }
    // put directly into the consensus node (hub emergency reconfiguration etc.)
    void inject(const Json& m){
        std::lock_guard lk(mu_);
        if(haltedLocked()) return;
        try {
            std::string h=crypto::sha256(m.dump());
            seen_[h]=nowMs();
            node_.onMessage(m, nowMs());
            relay(m, "");
            flushOutboxLocked();
        } catch(const std::exception& e){ faultLocked(e.what()); }
          catch(...){ faultLocked("unknown"); }
    }

    Json statusJson(){
        Json j=Json::object();
        {
            std::lock_guard lk(mu_);
            const State& s=node_.state();
            j["id"]=node_.id(); j["chain"]=s.chain_id; j["height"]=(int64_t)s.height; j["round"]=(int64_t)node_.round();
            // state root (incremental Merkle) — a hash of the full serialization is O(N) per request, so it isn't used. Same state ⇔ same root.
            j["last_hash"]=s.last_hash; j["state_hash"]=s.root(); j["last_proposer"]=s.last_proposer;
            j["member"]=s.isMember(node_.id()); j["quorum"]=(int64_t)s.quorum();
            // number of simultaneous failures the current committee can tolerate — if 0, a single machine going down stops commits
            j["fault_tolerance"]=(int64_t)(s.members.empty()?0:(s.members.size()-1)/3);
            Json ms=Json::array(); for(auto&[k,v] : s.members) ms.push(k); j["members"]=ms;
            j["mempool"]=(int64_t)node_.mempoolSize();
            Json eq=Json::array(); for(auto& e : node_.equivocators()) eq.push(e); j["equivocators"]=eq;
            j["hub_leads"]= s.last_proposer==s.hub_id;
            j["bad_sigs"]=(int64_t)bad_sigs_.load();       // messages with bad signatures that came in via /web/msg and were dropped outside the lock
            // GOLD supply — if the target is on, circulation stays near the target (burns more when over, refuses issuance when reached)
            Json gd=Json::object();
            gd["minted"]=(int64_t)s.gold_minted; gd["burned"]=(int64_t)s.gold_burned; gd["circulating"]=(int64_t)s.circulating();
            gd["target"]=(int64_t)s.params.gold_target; gd["burn_bps_now"]=(int64_t)s.effBurnBps();
            gd["mint_room"]=(int64_t)s.mintRoom();          // -1 = no limit
            j["gold"]=gd;
        }
        {
            std::lock_guard lk(peers_mu_);
            Json ps=Json::array();
            for(auto&[k,p] : peers_){
                Json x=Json::object(); x["addr"]=k; x["seed"]=p->seed; x["fails"]=(int64_t)p->fails.load();
                x["sent"]=(int64_t)p->sent.load(); x["dropped"]=(int64_t)p->dropped.load(); ps.push(x);
            }
            j["peers"]=ps;
        }
        return j;
    }

private:
    struct Peer {
        std::string host, key; int port=0; bool seed=false;
        std::atomic<int> fails{0};
        std::atomic<uint64_t> sent{0};
        std::atomic<bool> alive{true};         // signal that ends a dropped neighbor's send thread
        std::atomic<bool> finished{false};     // the send thread has finished (join won't wait)
        std::mutex mu; std::condition_variable cv;
        std::deque<std::string> q;             // serialized messages
        size_t qbytes=0;                       // bytes queued in q (protected by mu)
        std::atomic<uint64_t> dropped{0};      // messages dropped because the queue was full
        std::thread th;
    };

    Node node_;
    Options opt_;
    std::mutex mu_;                            // protects node_ and seen_
    std::unordered_map<std::string,int64_t> seen_;
    bool halted_=false;                        // went outside the fence or faulted — stopped permanently (protected by mu_)
    bool faulted_=false;                       // was the stop caused by an exception (store failure etc.)
    mutable std::mutex peers_mu_;
    std::map<std::string,std::shared_ptr<Peer>> peers_;
    std::vector<std::shared_ptr<Peer>> retired_;   // dropped neighbors whose send threads are still running (protected by peers_mu_)
    std::atomic<bool> running_{false};
    std::thread loop_;
    std::thread pex_;                          // peer exchange and candidate checks — separate thread from the consensus tick (pexLoop below)
    int64_t last_prune_=0;
    mutable std::mutex cand_mu_;
    std::deque<std::string> cand_;             // neighbor candidates awaiting checks (at most 64)
    std::set<std::string> cand_set_;
    std::set<std::string> rejected_;           // addresses that failed the check — not asked again (cleared when 1024 fill up)
    std::atomic<uint64_t> bad_sigs_{0};
    double  proof_tokens_=0; int64_t proof_at_=0;       // light-proof limit (protected by mu_)        // count of bad-signature messages dropped outside the lock (status bad_sigs)

    // ★ a clock that never goes backwards, not the wall clock. Every timeout and interval in consensus (proposal wait, retransmission, safe start, mempool expiry,
    //   catch-up limit) is "now − earlier". If the wall clock went back, the node stalled by that much.
    static int64_t nowMs(){ return crypto::mono_ms(); }

    // ★ signature checks outside the lock — /web/msg is unauthenticated. Before, every signature check ran inside the consensus lock: put 4000 forged votes
    //   bearing member names (only the signature is garbage) in one 1MB request and you get 4000 signature checks inside the lock (about 0.2 s) — a few per second and
    //   the consensus tick thread couldn't get the lock, stalling the node. Now:
    //     1) hold the lock very briefly and copy only the committee, hub key and the keys of this request's command signers
    //     2) check the signatures of votes, proposals and commands outside the lock (verifyCached — passes are cached so the re-check inside the lock is one hash)
    //     3) drop what is definitely wrong, and once a request exceeds max_bad_sigs_per_post, drop the rest too
    //   Things that can't be judged (unknown voters, the next committee etc.) are passed on — consensus looks at them as before.
    void prefilter(const std::vector<Json>& arr, size_t lim, std::vector<char>& keep){
        std::map<std::string,std::string> members, keys; std::string chain, hub_id, hub_key;
        {
            std::lock_guard lk(mu_);
            const State& st=node_.state();
            members=st.members; chain=st.chain_id; hub_id=st.hub_id; hub_key=st.hub_key;
            for(size_t i=0;i<lim;i++){
                const Json& m=arr[i];
                if(m.type!=Json::OBJ || m.get_str("t")!="tx" || !m.has("cmd") || m.obj.at("cmd").type!=Json::OBJ) continue;
                std::string sg=m.obj.at("cmd").get_str("signer");
                auto k=st.keys.find(sg); if(k!=st.keys.end()) keys[sg]=k->second;
            }
        }
        int bad=0;
        for(size_t i=0;i<lim;i++){
            if(bad>=opt_.max_bad_sigs_per_post){ keep[i]=0; continue; }
            const Json& m=arr[i];
            if(m.type!=Json::OBJ) continue;
            std::string t=m.get_str("t"); bool checked=false, ok=true;
            if(t=="vote" && m.has("v")){
                Vote v=Vote::fromJson(m.obj.at("v"));
                auto k=members.find(v.voter);
                if(k!=members.end()){ checked=true; ok=verifyCached(v.msgFor(chain), v.sig, k->second); }
            } else if(t=="proposal" && m.has("p")){
                Proposal p=Proposal::fromJson(m.obj.at("p"));
                auto k=members.find(p.proposer);
                if(k!=members.end()){ checked=true; ok=verifyCached(p.msgFor(chain), p.sig, k->second); }
                // the POL votes that come along — someone could attach thousands of forged votes to a genuine proposal (retransmission)
                if(ok && m.has("pol") && m.obj.at("pol").type==Json::ARR){
                    const auto& pa=m.obj.at("pol").arr;
                    if(pa.size()>members.size()*4+16){ checked=true; ok=false; }
                    for(size_t j=0; ok && j<pa.size(); j++){
                        Vote v=Vote::fromJson(pa[j]); auto vk=members.find(v.voter);
                        if(vk!=members.end()){ checked=true; ok=verifyCached(v.msgFor(chain), v.sig, vk->second); }
                    }
                }
            } else if(t=="cert" && m.has("c") && m.obj.at("c").type==Json::OBJ){
                // certificate — at most (committee×4+16) commit votes. Stops at the first forged signature (one failed check per message)
                const Json& cj=m.obj.at("c");
                if(cj.has("precommits") && cj.obj.at("precommits").type==Json::ARR){
                    const auto& pa=cj.obj.at("precommits").arr;
                    if(pa.size()>members.size()*4+16){ checked=true; ok=false; }
                    for(size_t j=0; ok && j<pa.size(); j++){
                        Vote v=Vote::fromJson(pa[j]); auto vk=members.find(v.voter);
                        if(vk!=members.end()){ checked=true; ok=verifyCached(v.msgFor(chain), v.sig, vk->second); }
                    }
                }
            } else if(t=="reconfig"){
                // emergency reconfiguration — hub signature (inside the lock the signature was checked after the height check: thousands of forgeries at the same height meant thousands of checks)
                if(hex64(hub_key) && m.has("members") && m.obj.at("members").type==Json::OBJ){
                    checked=true;
                    ok=verifyCached(Node::reconfigSignedMsg((uint64_t)m.get_int("height"), m.get_str("state_hash"), m.obj.at("members")), m.get_str("sig"), hub_key);
                }
            } else if(t=="tx" && m.has("cmd")){
                Command c=Command::fromJson(m.obj.at("cmd"));
                if(!c.signer.empty() && c.type!="recover_key"){        // recovery commands are signed with the recovery key, not the account key — the ledger checks it
                    std::string pl=c.payload(); bool any=false; ok=false;
                    if(c.signer==hub_id && hex64(hub_key)){ any=true; ok=verifyCached(pl, c.sig, hub_key); }
                    auto k=keys.find(c.signer);
                    if(!ok && k!=keys.end()){ any=true; ok=verifyCached(pl, c.sig, k->second); }
                    if(any) checked=true; else ok=true;
                }
            }
            if(checked && !ok){ keep[i]=0; bad++; bad_sigs_++; }
        }
    }
    std::string selfHost() const {
        auto c=opt_.self.rfind(':');
        return c==std::string::npos ? opt_.self : opt_.self.substr(0,c);
    }

    // the caller holds mu_. Once stopped it never comes back (even if the lease is regained, this instance's
    //   memory may be older than the WAL the new owner wrote — when taking over again, a fresh one is built from the store).
    bool haltedLocked(){
        if(!halted_ && opt_.may_act && !opt_.may_act()){
            halted_=true;
            std::fprintf(stderr,"[WEB] left the signing-lease fence — stopping this consensus instance\n");
        }
        return halted_;
    }
    // an exception happened inside the consensus node (usually a store write failure: disk full, DB connection lost).
    //   The node writes to the store **while** changing its state. If an exception cuts that off midway, the in-memory node is left
    //   half-changed — say, the block was applied and the height raised, but the round records (votes and blocks received) weren't cleared.
    //   Carrying on could apply the same block twice. So that instance **stops permanently**.
    //   The store holds the last fully saved state, so a newly built node picks up from there.
    //   (Before: on the periodic thread the process died; on an HTTP thread it returned 500 and kept using the broken node.)
    void faultLocked(const std::string& what){
        if(!halted_) std::fprintf(stderr,"[WEB] exception in the consensus node — stopping this instance (it must be rebuilt from the store): %s\n", what.c_str());
        halted_=true; faulted_=true;
    }
public:
    bool halted(){ std::lock_guard lk(mu_); return haltedLocked(); }
    bool faulted(){ std::lock_guard lk(mu_); return faulted_; }
private:
    void relay(const Json& m, const std::string& except){
        std::string s=m.dump();
        std::lock_guard lk(peers_mu_);
        for(auto&[k,p] : peers_){
            if(k==except) continue;
            std::lock_guard pl(p->mu);
            if(p->q.size()<20000 && p->qbytes+s.size()<=opt_.max_queue_bytes){ p->q.push_back(s); p->qbytes+=s.size(); }
            else p->dropped++;
            p->cv.notify_one();
        }
    }
    void flushOutboxLocked(){
        for(auto& m : node_.takeOutbox()){
            seen_[crypto::sha256(m.dump())]=nowMs();
            relay(m, "");
        }
    }

    void runLoop(){
        while(running_){
            std::this_thread::sleep_for(std::chrono::milliseconds(opt_.tick_ms));
            int64_t now=nowMs();
            {
                std::lock_guard lk(mu_);
                if(haltedLocked()) continue;          // outside the fence or faulted — consensus doesn't run any further
                try {
                    node_.tick(now);
                    flushOutboxLocked();
                } catch(const std::exception& e){ faultLocked(e.what()); continue; }
                  catch(...){ faultLocked("unknown"); continue; }
                if(now-last_prune_>10000){
                    last_prune_=now;
                    for(auto it=seen_.begin(); it!=seen_.end();)
                        it = now-it->second>opt_.seen_ttl_ms ? seen_.erase(it) : std::next(it);
                }
            }
        }
    }
    // ★ peer exchange is an HTTP request and can take seconds. Before, it ran on the consensus tick thread, so one slow (or deliberately slow-to-answer)
    //   neighbor stalled this node's consensus clock for up to 3 seconds every 5 seconds — longer than the proposal wait (1.5 seconds).
    void pexLoop(){
        while(running_){
            for(int w=0; running_ && w<opt_.pex_every_ms; w+=50) std::this_thread::sleep_for(std::chrono::milliseconds(50));
            if(!running_) break;
            pex(); probeCandidates(); prunePeers();
        }
    }
    // check a few candidates at a time — is it a web node with the same chain identifier
    void probeCandidates(){
        std::vector<std::string> take;
        { std::lock_guard lk(cand_mu_); while(!cand_.empty() && take.size()<4){ take.push_back(cand_.front()); cand_.pop_front(); } }
        std::string ours=chainId();
        for(auto& key : take){
            bool ok=false;
            auto c=key.rfind(':'); std::string host=key.substr(0,c); int port=atoi(key.c_str()+c+1);
            if(running_){
                HttpClient cl(host, port); cl.setTimeouts(800, 1500);
                auto r=cl.get("/web/status");
                if(r.ok()){ Json s=r.json(); ok = s.type==Json::OBJ && s.has("height") && s.get_str("chain")==ours; }
            }
            if(ok) addPeer(host, port, false);
            std::lock_guard lk(cand_mu_);
            cand_set_.erase(key);
            if(!ok){ if(rejected_.size()>=1024) rejected_.clear(); rejected_.insert(key); }
        }
    }

    // peer exchange — get the list from one neighbor and adopt unknown nodes as neighbors
    void pex(){
        std::vector<std::shared_ptr<Peer>> ps;
        { std::lock_guard lk(peers_mu_); for(auto&[k,p] : peers_) ps.push_back(p); }
        if(ps.empty()) return;
        auto p=ps[(size_t)(nowMs()/opt_.pex_every_ms) % ps.size()];
        HttpClient c(p->host, p->port); c.setTimeouts(1500, 3000);
        auto r=c.get("/web/peers");
        if(!r.ok()) return;
        Json a=r.json();
        if(a.type!=Json::ARR) return;
        for(auto& x : a.arr) if(x.type==Json::STR) offerPeer(x.str);
    }
    void prunePeers(){
        std::vector<std::shared_ptr<Peer>> dead;
        {
            std::lock_guard lk(peers_mu_);
            for(auto it=peers_.begin(); it!=peers_.end();){
                if(!it->second->seed && it->second->fails.load()>=opt_.drop_after_fails){
                    dead.push_back(it->second); it=peers_.erase(it);
                } else ++it;
            }
        }
        // ★ threads are not detached. A send thread holds this and keeps running for a few seconds if mid-request.
        //   If detached, stop() couldn't wait for it, and if the runtime disappeared meanwhile it would touch a destroyed object
        //   (the hub destroys and rebuilds the runtime when the lease moves or the store breaks — v64, v73).
        //   Move it to the retired neighbors, reap finished ones here, and stop() waits for the rest.
        for(auto& p : dead){ p->alive=false; p->cv.notify_all(); }
        std::vector<std::shared_ptr<Peer>> done;
        {
            std::lock_guard lk(peers_mu_);
            for(auto& p : dead) retired_.push_back(p);
            for(auto it=retired_.begin(); it!=retired_.end();){
                if((*it)->finished.load()){ done.push_back(*it); it=retired_.erase(it); } else ++it;
            }
        }
        for(auto& p : done) if(p->th.joinable()) p->th.join();     // threads already finished — no waiting
    }

    void startSender(std::shared_ptr<Peer> p){
        if(p->th.joinable()) return;
        p->th=std::thread([this,p]{
            while(running_ && p->alive){
                std::vector<std::string> batch; size_t bytes=0;
                {
                    std::unique_lock<std::mutex> lk(p->mu);
                    p->cv.wait_for(lk, std::chrono::milliseconds(200), [&]{ return !p->q.empty() || !running_ || !p->alive; });
                    while(!p->q.empty() && bytes<opt_.max_batch_bytes){
                        size_t sz=p->q.front().size();
                        bytes+=sz; p->qbytes = p->qbytes>=sz ? p->qbytes-sz : 0;
                        batch.push_back(std::move(p->q.front())); p->q.pop_front();
                    }
                }
                if(batch.empty()) continue;
                // concatenate already-serialized messages into an array (no re-parsing or dumping)
                std::string body="{\"from\":\""+opt_.self+"\",\"msgs\":[";
                for(size_t i=0;i<batch.size();i++){ if(i) body+=","; body+=batch[i]; }
                body+="]}";
                HttpClient c(p->host, p->port); c.setTimeouts(1500, 4000);
                auto r=c.request("POST","/web/msg", body);
                if(r.ok()){ p->fails=0; p->sent+=batch.size(); }
                else {
                    int f=++p->fails;
                    // if it can't be delivered, put it back instead of dropping it — but don't pile up forever for a neighbor that's been cut off a long time
                    //   (consensus recovers by itself through retransmission and catch-up, so losing it here is safe)
                    if(f<5){ std::lock_guard lk(p->mu); for(auto it=batch.rbegin(); it!=batch.rend(); ++it){ p->qbytes+=it->size(); p->q.push_front(*it); } }
                    std::this_thread::sleep_for(std::chrono::milliseconds(std::min(2000, 100*f)));
                }
            }
            p->finished=true;
        });
    }
};

// ── genesis ── the initial state signed by the hub. Every node must start from the same one.
inline std::string genesisMsg(const State& s){ return "GWG1|"+s.toJson().dump(); }
inline Json signedGenesis(const State& s, const Signer& hubSign){
    Json j=Json::object(); j["state"]=s.toJson(); j["sig"]=hubSign(genesisMsg(s)); return j;
}
// accept only a genesis verified with the hub public key (pin)
inline bool verifyGenesis(const Json& j, const std::string& hub_pub, State& out){
    if(j.type!=Json::OBJ || !j.has("state")) return false;
    State s=State::fromJson(j.obj.at("state"));
    if(s.hub_key!=hub_pub || s.height!=0) return false;
    if(!sign::verifyMessage(genesisMsg(s), j.get_str("sig"), hub_pub)) return false;
    out=s; return true;
}

} // namespace mesh
