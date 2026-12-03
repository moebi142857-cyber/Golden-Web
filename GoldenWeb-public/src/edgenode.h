#pragma once
// ═══════════════════════════════════════════════════
// edgenode.h — the edge node itself (shared by gwnode and the real TCP tests)
//
//   NodeConfig / EdgeNodeApp moved here from nodemain.cpp.
//   While they lived only inside main(), there was no way to run several nodes in one process and verify
//   gossip, indirect relay and evidence propagation over real TCP.
//   See the header of nodemain.cpp for the description.
// ═══════════════════════════════════════════════════
#include <iostream>
#include <string>
#include <atomic>
#include <thread>
#include <deque>
#include <mutex>
#include "json.h"
#include "crypto.h"
#include "store.h"
#include "http.h"
#include "httpclient.h"
#include "hubidentity.h"
#include "weave.h"
#include "webcommon.h"
#include "relaysig.h"
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>

using namespace std;

struct NodeConfig {
    // ── hub addresses (plural) ──
    //   It used to be a single one. When the hub died, that edge just stopped.
    //   Now several addresses are kept and on failure it moves to the next.
    //   ★ Commit authority still belongs only to the hub — the edge only picks which hub to send to.
    //     Pinning still applies, so it doesn't accept just any hub.
    std::vector<std::pair<std::string,int>> hubs{{"127.0.0.1",8080}};
    size_t hub_idx=0;
    string edge_key;
    int    listen_port=9100;
    string spool_dir="./node_spool";
    int    heartbeat_sec=20;
    std::string pin_override;      // --pin (only when there's no built-in pin)
    bool   allow_tofu=false;       // --trust-on-first-use
    int    drain_sec=5;
    size_t max_queue=10000;
    // holding-queue limits (v138). While the hub is unreachable the edge can't verify user keys, so anything with any Authorization used to be held.
    size_t max_queued_body=16*1024;          // cap on the request body held (transaction JSON is a few hundred bytes)
    size_t max_queue_per_source=200;         // number held per source IP
    size_t max_queue_bytes=64*1024*1024;     // total bytes held (spool disk)

    // ── web (edge ↔ edge) ──
    //   neighbor edge addresses. Used for gossip (comparing hub views) and indirect relay.
    std::vector<std::pair<std::string,int>> peers;
    int    weave_sec=5;          // lane and gossip interval
    bool   weave_on=true;        // turned off with --no-weave

    // ── web mode (--web) ──
    //   this edge replicates the whole ledger and takes part in BFT consensus. Commits continue even if the hub dies.
    bool   web_on=false;
    string web_self;             // the address at which other nodes reach me (default 127.0.0.1:<port>)
    // per-source (IP) rate limits on unauthenticated paths (v137). 0 turns them off.
    double gossip_per_s=10;      // /mesh/gossip — an honest neighbor sends once per lattice interval (5 seconds)
    double proof_per_s=2;        // /proof — each request makes an outgoing call to the hub
};

// ── per-source token bucket (v137) ──
//   /mesh/gossip is unauthenticated, and loading hundreds of evidence items and rotations into one request (up to 1MB) forced that many signature checks.
//   /proof makes an outgoing call to the hub per request. A single global bucket would let an attacker starve honest neighbors' gossip (= the propagation path
//   for double-signing evidence) too, so it's counted per source. The number of tracked sources is capped as well (when full, idle sources are cleared first).
class SourceLimiter {
    mutable std::mutex mu_;
    struct B { double tokens=0; int64_t at=0; };
    std::unordered_map<string,B> m_;
    double rate_, burst_;
    size_t max_src_;
public:
    SourceLimiter(double rate, double burst, size_t max_src=4096) : rate_(rate), burst_(burst), max_src_(max_src) {}
    bool allow(const string& src){
        if(rate_<=0) return true;
        std::lock_guard lk(mu_);
        int64_t now=crypto::mono_ms();
        auto it=m_.find(src);
        if(it==m_.end()){
            if(m_.size()>=max_src_){
                // a source idle long enough for its bucket to be full again can be deleted with the same result
                for(auto x=m_.begin(); x!=m_.end(); ){
                    if(x->second.tokens+(double)(now-x->second.at)*rate_/1000.0 >= burst_) x=m_.erase(x); else ++x;
                }
                if(m_.size()>=max_src_) return true;      // can't track — the per-request caps bound the cost
            }
            it=m_.emplace(src, B{burst_, now}).first;
        }
        auto& b=it->second;
        b.tokens=std::min(burst_, b.tokens+(double)(now-b.at)*rate_/1000.0); b.at=now;
        if(b.tokens<1) return false;
        b.tokens-=1;
        return true;
    }
    size_t tracked() const { std::lock_guard lk(mu_); return m_.size(); }
};

// caps on what one gossip message processes (v137)
constexpr size_t MAX_GOSSIP_PROOFS = 8;

// ── exclusive spool lock (v135) ──
//   If two gwnodes start on the same spool, they sign different lane blocks at the same height with the same lane key — an honest operator
//   leaves LANE_EQUIVOCATION evidence on their own lane. Same if the rotation command (--rotate-lane-key) changes the key next to a running daemon.
//   The kernel releases flock when the process dies, so there are no stale lock files to clean up. Returns: fd (>=0) or -1 + why.
inline int acquireSpoolLock(const string& dir, string* why=nullptr){
    std::error_code ec; std::filesystem::create_directories(dir, ec);
    string p=dir+"/gwnode.lock";
    int fd=::open(p.c_str(), O_RDWR|O_CREAT|O_CLOEXEC, 0600);
    if(fd<0){ if(why) *why="SPOOL_LOCK_OPEN_FAILED "+p; return -1; }
    if(::flock(fd, LOCK_EX|LOCK_NB)!=0){
        ::close(fd);
        if(why) *why="SPOOL_IN_USE — another gwnode is using this spool ("+dir+")";
        return -1;
    }
    string pid=std::to_string(::getpid())+"\n";
    if(::ftruncate(fd,0)==0 && ::write(fd, pid.data(), pid.size())<0){}
    return fd;
}
inline void releaseSpoolLock(int fd){ if(fd>=0) ::close(fd); }

class EdgeNodeApp {
    NodeConfig cfg_;
    FileStore  spool_;
    Database   lanedb_;            // lane key, lane blocks, hub view, evidence (same spool directory)
    weave::LaneKeeper lane_;
    atomic<bool> lane_registered_{false};
    atomic<bool> peer_keys_synced_{false};
    atomic<bool> rotate_req_{false};      // lane key rotation request (v134)
    SourceLimiter gossip_limit_{cfg_.gossip_per_s, cfg_.gossip_per_s*4};
    SourceLimiter proof_limit_{cfg_.proof_per_s, cfg_.proof_per_s*5};
    unique_ptr<mesh::WebRuntime> web_;   // web-mode consensus node
    string       web_pub_, web_sec_;      // consensus signing key (only in the spool)
    atomic<bool> web_member_{false};
    bool web_broken_=false;              // couldn't read the store records, so consensus couldn't start — won't retry
    int64_t      last_join_ms_=0;
    mutable mutex hub_mu_;          // cfg_.hub_idx (hub switching)
    mutex        weave_mu_;         // so the periodic job and long-poll watcher don't interleave lane submissions
    string       lane_status_="init";
    atomic<uint64_t> n_gossip_ok_{0}, n_gossip_fail_{0}, n_mesh_relayed_{0}, n_mesh_served_{0};
    mutex      mu_;

    // key = spool key = SHA-256(user_auth|idem) (v138). It used to be idem as is — idempotency keys are per user, so
    //   two users using the same idem overwrote and deleted each other in the spool, and idems with '/' or over 200 characters threw in the store key check.
    struct Pending { string idem, body, user_auth; int64_t first_ms; int attempts; string key, src; };
    deque<Pending> queue_;
    size_t queue_bytes_=0;                       // mu_ — total body bytes held
    std::unordered_map<string,size_t> queue_src_; // mu_ — count held per source
    static string queueKey(const string& user_auth, const string& idem){ return crypto::sha256(user_auth+"|"+idem); }
    void queueAccount(const Pending& p, int sign){             // with mu_ held
        if(sign>0){ queue_bytes_+=p.body.size(); queue_src_[p.src]++; return; }
        queue_bytes_ -= std::min(queue_bytes_, p.body.size());
        auto it=queue_src_.find(p.src);
        if(it!=queue_src_.end() && --it->second==0) queue_src_.erase(it);
    }

    atomic<uint64_t> n_ok_{0}, n_rej_{0}, n_queued_{0}, n_drained_{0}, n_hb_{0};
    atomic<bool>     hub_up_{false};
    atomic<uint64_t> hub_switches_{0};
    int              consecutive_fail_ = 0;
    HubPin           pin_;
    std::vector<weave::LaneRotation> hub_chain_;       // hub key rotation chain (v151)
    std::mutex       chain_mu_;
    atomic<bool>     hub_verified_{false};
    string           pin_status_="unverified";
    mutable mutex    pin_mu_;
    void   setPinStatus(const string& s){ lock_guard lk(pin_mu_); pin_status_=s; }
    string pinStatusCopy() const { lock_guard lk(pin_mu_); return pin_status_; }
    bool   pinStatusIs(const string& s) const { lock_guard lk(pin_mu_); return pin_status_==s; }
    atomic<int64_t>  last_hub_ok_{0};
    string           edge_id_="(unregistered)";

    HttpClient mkClient(){
        auto [h,p] = currentHub();
        HttpClient c(h, p);
        c.setBearer(cfg_.edge_key);
        c.setTimeouts(2000, 6000);
        return c;
    }

    void spoolPut(const Pending& p){
        Json j=Json::object();
        j["idem"]=p.idem; j["body"]=p.body; j["user_auth"]=p.user_auth;
        j["first_ms"]=(int64_t)p.first_ms; j["attempts"]=(int64_t)p.attempts; j["src"]=p.src;
        if(!spool_.put("queue", p.key, j)) throw std::runtime_error("SPOOL_WRITE_FAILED");
    }
    void spoolDel(const string& k){ spool_.del("queue", k); }
    void dequeued(const Pending& p){ lock_guard lk(mu_); queueAccount(p, -1); }

public:
    // current target hub
    //   ★ both the heartbeat thread and request threads can switch it, so a lock is needed
    //     (a race introduced in v57 when switching on request failure was added).
    std::pair<std::string,int> currentHub() const {
        lock_guard lk(hub_mu_);
        if(cfg_.hubs.empty()) return {"127.0.0.1",8080};
        return cfg_.hubs[cfg_.hub_idx % cfg_.hubs.size()];
    }
    // switch to the next hub. Returns the number of full rounds.
    //   Commit authority doesn't move — only where requests go changes.
    bool rotateHub(const std::string& why){
        if(cfg_.hubs.size()<2) return false;
        auto [oh,op] = currentHub();
        { lock_guard lk(hub_mu_); cfg_.hub_idx = (cfg_.hub_idx + 1) % cfg_.hubs.size(); }
        auto [nh,np] = currentHub();
        cout<<"[NODE] switching hub: "<<oh<<":"<<op<<" → "<<nh<<":"<<np
            <<"  ("<<why<<")\n";
        hub_switches_++;
        return true;
    }
    uint64_t hubSwitches() const { return hub_switches_.load(); }

    // ── plaintext transport check ──
    //   (since v130 gwnode connects over TLS to https:// addresses — tlsclient.h. Below is the check for plaintext addresses)
    //   ★ gwnode used to be unable to do TLS (httpclient.h had no TLS code).
    //     Even with the hub behind nginx, the nginx→hub leg and the edge→nginx leg
    //     are separate, and when an edge connects to a remote hub **the API key flows in plaintext.**
    //     Matches the hub's transport.h, which refuses to start in the same situation.
    //   Loopback is fine. Remote requires explicit approval
    //   (tunneling — stunnel / WireGuard / SSH forwarding — is recommended).
    static bool isLoopback(const std::string& h){
        return h=="127.0.0.1" || h=="localhost" || h=="::1" || h.rfind("127.",0)==0;
    }
    // returns: empty string if OK to proceed, otherwise the reason for refusal
    static std::string checkTransport(const std::vector<std::pair<std::string,int>>& hubs){
        std::vector<std::string> remote;
        for(auto&[h,p] : hubs) if(!isLoopback(h) && h.rfind("https://",0)!=0) remote.push_back(h);   // https:// is TLS (v130)
        if(remote.empty()) return "";
        const char* ok = std::getenv("GW_NODE_ALLOW_PLAINTEXT");
        if(ok && std::string(ok)=="I_ACCEPT_PLAINTEXT_EDGE_KEYS") return "";
        std::string s = "about to connect to a remote hub in plaintext: ";
        for(size_t i=0;i<remote.size();i++){ if(i) s+=", "; s+=remote[i]; }
        s += "\n  connecting in plaintext exposes the edge API key as-is.\n"
             "  give the address as https://name (through a TLS proxy in front of the hub — certificate and host name are verified).\n"
             "  to accept the risk: GW_NODE_ALLOW_PLAINTEXT=I_ACCEPT_PLAINTEXT_EDGE_KEYS";
        return s;
    }

    HubPin& pin(){ return pin_; }
    bool hubVerified() const { return hub_verified_.load(); }
    string pinStatus() const { return pinStatusCopy(); }

    // ── hub identity check ──
    //   With a pin, only that hub is trusted. A hub someone set up by copying the code
    //   is caught here because its signature doesn't match my pin.
    bool verifyHub(){
        if(!sign::available()){
            setPinStatus("signing_unavailable: "+sign::unavailableReason());
            hub_verified_=false;
            return false;
        }
        auto c=mkClient();
        auto r=c.get("/api/hub/attest");
        if(!r.ok()){ setPinStatus("hub_unreachable"); hub_verified_=false; return false; }
        auto doc=SignedDoc::fromJson(r.json());

        // no pin yet: fix the first key only if TOFU is allowed
        if(!pin_.isPinned()){
            if(!cfg_.allow_tofu){
                setPinStatus("NOT_PINNED (needs --pin or --trust-on-first-use)");
                hub_verified_=false;
                return false;
            }
            if(!pin_.trustOnFirstUse(doc.hub_key)){
                setPinStatus("tofu_failed"); hub_verified_=false; return false;
            }
            // ★ v139 — the fixed key is kept in the spool. Before, it was only in memory, so a restart made it "first use" again
            //   (trusting whatever key the hub presented then — trust on every start, not just the first).
            Json pj=Json::object(); pj["public_hex"]=doc.hub_key; pj["pinned_at"]=crypto::timestamp_str();
            if(!spool_.put("meta","hub_pin", pj))
                cerr<<"[NODE] \033[31mwarning: couldn't write the TOFU pin to the spool — a restart will be first use again\033[0m\n";
            cout<<"[NODE] TOFU: pinned hub public key "<<doc.hub_key.substr(0,16)<<"...\n";
            cout<<"[NODE] \033[33mwarning: useless if the first connection is intercepted. "
                <<"In production, build the pin in.\033[0m\n";
        }

        auto v=pin_.verify(doc);
        // if it isn't a key I know, it may have been rotated — follow only if the chain received continues from my pin (v151)
        std::string chain_err;
        if(v==HubPin::Verdict::WRONG_HUB && syncHubKeys(&chain_err)) v=pin_.verify(doc);
        setPinStatus(chain_err.empty() ? HubPin::verdictStr(v) : chain_err);
        hub_verified_ = (v==HubPin::Verdict::OK);
        if(!hub_verified_ && ExpectedFailure::active())
            cerr<<"  (hub verification refusal caused on purpose by a test — "<<pinStatusCopy()<<")\n";
        else if(!hub_verified_){
            cerr<<"[NODE] \033[31mhub verification failed: "<<pinStatusCopy()<<"\033[0m\n";
            if(v==HubPin::Verdict::WRONG_HUB)
                cerr<<"[NODE] this hub is not the hub I trust.\n"
                    <<"       expected: "<<pin_.pin().substr(0,16)<<"...\n"
                    <<"       actual:   "<<doc.hub_key.substr(0,16)<<"...\n";
        }
        return hub_verified_;
    }

    explicit EdgeNodeApp(NodeConfig c)
        : cfg_(std::move(c)), spool_(cfg_.spool_dir), lanedb_(cfg_.spool_dir) {
        pin_.init();
        if(!cfg_.pin_override.empty()){
            if(pin_.setPin(cfg_.pin_override,"cli"))
                cout<<"[NODE] pin set: "<<cfg_.pin_override.substr(0,16)<<"...\n";
            else
                cerr<<"[NODE] \033[31mpin setting refused — there is already a built-in pin "
                    <<"(a pin built into the binary can't be changed)\033[0m\n";
        }
        // a pin fixed by TOFU on a previous start (v139) — only when there's no built-in pin or --pin. If there is, that's the operator's explicit choice.
        if(!pin_.isPinned()){
            auto t=spool_.get("meta","hub_pin");
            if(t.type==Json::OBJ && pin_.setPin(t.get_str("public_hex"),"tofu"))
                cout<<"[NODE] saved TOFU pin: "<<pin_.pin().substr(0,16)<<"...\n";
        }
        // restore the hub key rotation chain (v151) — with a pin, it must continue from that pin
        {
            auto saved=weave::rotationsFrom(spool_.get("meta","hub_chain"));
            std::string w;
            if(!saved.empty()){
                auto eps=weave::hubKeyEpochs(saved, pin_.isPinned() ? pin_.pin() : "", &w);
                if(eps.empty()) cerr<<"[NODE] \033[31mcan't use the saved hub key chain: "<<w<<"\033[0m\n";
                else { hub_chain_=saved; if(pin_.isPinned()) pin_.setCurrent(eps.back().key); }
            }
        }
        // restore held items on restart
        for(auto& k : spool_.keys("queue")){
            auto j=spool_.get("queue",k);
            if(j.type==Json::NUL) continue;
            Pending p;
            p.idem=j.get_str("idem",k); p.body=j.get_str("body");
            p.user_auth=j.get_str("user_auth");
            p.first_ms=j.get_int("first_ms"); p.attempts=(int)j.get_int("attempts");
            p.key=k;                                   // the old format (idem key) is deleted under that same key
            p.src=j.get_str("src");
            queue_.push_back(p); queueAccount(p, +1);
        }
        if(!queue_.empty())
            cout<<"[NODE] restored "<<queue_.size()<<" queued tx from spool\n";

        if(cfg_.weave_on){
            if(lane_.init(&lanedb_)){
                cout<<"[WEAVE] lane key "<<lane_.publicKey().substr(0,16)<<"...  "
                    <<"lane height "<<lane_.height()<<"  verified hub height "<<lane_.contiguousHeight()<<"\n";
                if(lane_.halted())
                    cerr<<"[WEAVE] \033[31mhub double-signing evidence was caught earlier — relaying is stopped.\n"
                        <<"        evidence: GET /mesh/alarms  (after investigating, delete alarms/ in the spool to resume)\033[0m\n";
                setLaneStatus("key_ready");
            } else {
                setLaneStatus("signing_unavailable: "+sign::unavailableReason());
                cerr<<"[WEAVE] \033[33mlane disabled — "<<sign::unavailableReason()<<"\033[0m\n";
            }
        } else setLaneStatus("disabled");
    }

    // ═══════════════════════════════════════
    //  2D lattice — horizontal axis (lanes) and web (gossip, indirect relay)
    // ═══════════════════════════════════════
private:
    mutable mutex status_mu_;
    void setLaneStatus(const string& s){ lock_guard lk(status_mu_); lane_status_=s; }
    string laneStatus() const { lock_guard lk(status_mu_); return lane_status_; }

    static HttpClient peerClient(const pair<string,int>& p){
        HttpClient c(p.first, p.second);
        c.setTimeouts(1500, 4000);
        return c;
    }
    static string peerName(const pair<string,int>& p){ return p.first+":"+to_string(p.second); }

    // gossip message — same format in both directions
    Json gossipPayload(){
        Json j=Json::object();
        j["edge_id"]=lane_.edgeId();
        auto hb=lane_.hubHeadBlock();
        if(hb.height) j["hub_block"]=hb.toJson();
        auto lb=lane_.headLaneBlock();
        if(lb.height) j["lane_block"]=lb.toJson();
        j["proofs"]=lane_.proofsJson();
        j["lane_rotations"]=lane_.rotationsJson();      // my key rotation chain (v134) — neighbors learn the new key without going through the hub
        {   // hub key rotation chain (v152) — so edges that can't reach the hub also learn the new key and can reject another chain made with the old key
            lock_guard lk(chain_mu_);
            if(!hub_chain_.empty()){ Json a=Json::array(); for(auto& r : hub_chain_) a.push(r.toJson()); j["hub_rotations"]=a; }
        }
        j["hub_up"]=hub_up_.load();
        return j;
    }

public:
    // processes received gossip. Returns: the height where a neighbor's hub view diverged (0 if none)
    uint64_t absorbGossip(const Json& g, const string& source){
        if(g.type!=Json::OBJ) return 0;
        uint64_t diverged=0;
        // the hub key chain first — so new-key blocks and evidence made with that key can be accepted (v152). It must chain from my pin by signatures, so it doesn't matter who sent it
        if(g.has("hub_rotations") && !lane_.hubKey().empty()){
            std::string w;
            if(!applyHubChain(weave::rotationsFrom(g,"hub_rotations"),&w) && w.rfind("HUB_KEY_FORK",0)==0)
                cerr<<"[WEAVE] \033[31m"<<w<<" — source "<<source<<"\033[0m\n";
        }
        if(g.has("proofs") && g.obj.at("proofs").type==Json::ARR)
            for(size_t i=0; i<g.obj.at("proofs").arr.size() && i<MAX_GOSSIP_PROOFS; i++){     // per-request cap (v137)
                auto e=weave::Equivocation::fromJson(g.obj.at("proofs").arr[i]);
                if(lane_.acceptProof(e))
                    cerr<<"[WEAVE] \033[31mreceived and verified hub double-signing evidence from neighbor "<<source<<" — relaying stopped\033[0m\n";
            }
        if(g.has("hub_block")){
            auto r=lane_.observeHubBlock(weave::HubBlock::fromJson(g.obj.at("hub_block")), source);
            if(r.kind==weave::LaneKeeper::Obs::EQUIVOCATION)
                cerr<<"[WEAVE] \033[31mhub double signing detected ("<<r.proof.kind<<", height "
                    <<r.proof.a.height<<") — source "<<source<<". Relaying stops.\033[0m\n";
        }
        {
            // rotations first — so new-key blocks don't look like KEY_CHANGED. Gossiped rotations: only the sending edge's own, up to the cap (v137)
            auto rots=weave::rotationsFrom(g, "lane_rotations");
            std::string sender=g.get_str("edge_id");
            for(size_t i=0; i<rots.size() && i<weave::MAX_LANE_ROTATIONS; i++)
                if(rots[i].edge_id==sender) lane_.observePeerRotation(rots[i]);
        }
        if(g.has("lane_block")){
            auto lb=weave::LaneBlock::fromJson(g.obj.at("lane_block"));
            auto po=lane_.observePeerLane(lb);
            if(po==weave::LaneKeeper::PeerObs::HUB_DIVERGENCE) diverged=lb.hub_height;
            else if(po==weave::LaneKeeper::PeerObs::LANE_EQUIVOCATION ||
                    po==weave::LaneKeeper::PeerObs::KEY_CHANGED)
                cerr<<"[WEAVE] \033[33mneighbor lane anomaly: "<<weave::LaneKeeper::peerObsStr(po)
                    <<" "<<lb.edge_id<<"\033[0m\n";
        }
        return diverged;
    }

    Json meshGossip(const Json& incoming, const string& source){
        uint64_t div=absorbGossip(incoming, source);
        Json out=gossipPayload();
        if(div) out["want_hub_block"]=(int64_t)div;
        return out;
    }

    // hub identity key — the pin if there is one, otherwise the key the hub presented (with a warning)
    // ── hub key rotation chain (v151) ── kept in the spool at meta/hub_chain
    bool applyHubChain(const std::vector<weave::LaneRotation>& rots, std::string* why=nullptr){
        auto fail=[&](const std::string& w){ if(why) *why=w; return false; };
        std::string root = pin_.isPinned() ? pin_.pin() : lane_.hubKey();
        if(root.empty()) return fail("NO_HUB_KEY");
        std::lock_guard lk(chain_mu_);
        bool same=true;                                           // is the overlapping beginning the same as what I know
        for(size_t i=0; i<rots.size() && i<hub_chain_.size(); i++) if(rots[i].hash!=hub_chain_[i].hash) same=false;
        if(same && rots.size()<=hub_chain_.size()) return true;   // nothing new — don't spend on signature checks (gossip is unauthenticated)
        std::string w;
        auto eps=weave::hubKeyEpochs(rots, root, &w);
        if(eps.empty()) return fail(w);
        // ★ it chains from my pin by signatures but forked — evidence that the same key signed two rotations (key leak). Raise an alarm and refuse, but don't stop:
        //   an attacker holding a retired key must not be able to halt the whole network permanently with one gossip message (v152)
        if(!same){ lane_.noteAlarm("HUB_KEY_FORK — the hub key rotation chain forked. Suspect a hub key leak"); return fail("HUB_KEY_FORK — the hub key rotation chain forked from the one I know"); }
        if(!lane_.hubKey().empty() && !lane_.setHubChain(rots,&w)) return fail(w);
        if(rots.size()>hub_chain_.size()){
            Json a=Json::array(); for(auto& r : rots) a.push(r.toJson());
            Json j=Json::object(); j["rotations"]=a;
            if(!spool_.put("meta","hub_chain",j)) return fail("SPOOL_WRITE_FAILED");
            cout<<"[NODE] hub key rotation #"<<rots.size()<<" — current key "<<eps.back().key.substr(0,16)<<"...\n";
        }
        hub_chain_=rots;
        if(pin_.isPinned()) pin_.setCurrent(eps.back().key);
        return true;
    }
    bool syncHubKeys(std::string* why=nullptr){
        auto c=mkClient();
        auto r=c.get("/api/weave/hub-keys");
        if(!r.ok()) return false;                                 // an old hub, or unreachable
        std::string w;
        bool ok=applyHubChain(weave::rotationsFrom(r.json()), &w);
        if(!ok){ setLaneStatus(w); cerr<<"[WEAVE] \033[31m"<<w<<"\033[0m\n"; if(why) *why=w; }
        return ok;
    }

    bool ensureHubKey(){
        if(!lane_.hubKey().empty()) return true;
        std::string why;
        auto refuse=[&]{
            setLaneStatus(why);
            cerr<<"[WEAVE] \033[31m"<<why<<" — stopping the lattice. If the hub identity changed, start with a new spool.\033[0m\n";
            return false;
        };
        auto loadChain=[&]{ lock_guard lk(chain_mu_); if(!hub_chain_.empty() && !lane_.setHubChain(hub_chain_,&why)) return false; return true; };
        if(pin_.isPinned()){
            if(!(lane_.adoptHubKey(pin_.pin(), &why) && loadChain())) return refuse();
            syncHubKeys();                                          // a new edge that got the latest key as its pin must also know the keys of earlier eras
            return true;
        }
        auto c=mkClient();
        auto r=c.get("/api/weave/head");
        if(!r.ok()) return false;
        auto k=r.json().get_str("hub_key");
        if(!weave::isHex64(k)) return false;
        // what the hub presents is the **current** key. If it differs from the saved root, it counts as a rotation only if it chains from that root by signatures (v151) — otherwise HUB_KEY_CHANGED below
        {
            std::string saved=lane_.savedHubKey();
            if(saved!=k){
                auto kr=c.get("/api/weave/hub-keys");
                std::string w;
                auto rots = kr.ok() ? weave::rotationsFrom(kr.json()) : std::vector<weave::LaneRotation>{};
                auto eps=weave::hubKeyEpochs(rots, saved, &w);
                if(!rots.empty() && !eps.empty() && eps.back().key==k) k = saved.empty() ? eps.front().key : saved;
            }
        }
        if(!(lane_.adoptHubKey(k, &why) && loadChain())) return refuse();
        syncHubKeys();
        cout<<"[WEAVE] \033[33mno pin — verifying the lattice with the key the hub presented ("
            <<k.substr(0,16)<<"...). Double-signing detection works, but the hub's identity isn't guaranteed.\033[0m\n";
        return true;
    }

    bool ensureLaneRegistered(){
        if(lane_registered_) return true;
        if(edge_id_.empty() || edge_id_[0]=='(') return false;
        lane_.setEdgeId(edge_id_);
        if(lane_.edgeId()!=edge_id_){
            // the spool's lane belongs to another edge. Mixing them would mean signing someone else's lane.
            setLaneStatus("SPOOL_BELONGS_TO "+lane_.edgeId()+" — use a separate --spool");
            return false;
        }
        auto c=mkClient();
        // a rotated lane (v134) — if the hub doesn't know this lane yet, register it with the chain's first key, then announce the rotations in order.
        //   If the hub already has a later key, registering the first key ends with 409, and rotations it already has are handled idempotently by hash.
        auto rots=lane_.rotations();
        if(!rots.empty()){
            Json fb=Json::object(); fb["lane_key"]=rots.front().old_key;
            c.post("/api/weave/lane/register", fb);
            if(!submitRotations(c)) return false;
        }
        Json b=Json::object(); b["lane_key"]=lane_.publicKey();
        auto r=c.post("/api/weave/lane/register", b);
        if(r.ok()){ lane_registered_=true; setLaneStatus("registered"); return true; }
        auto e=r.json().get_str("error");
        if(r.status==409){
            setLaneStatus("LANE_KEY_LOCKED — a different lane key is bound on the hub (spool lost?)");
            cerr<<"[WEAVE] \033[31m"<<laneStatus()<<"\033[0m\n";
        } else setLaneStatus("register_failed: "+(e.empty()? to_string(r.status) : e));
        return false;
    }

    // catching up on hub blocks — from the verified contiguous height to the hub head
    void syncHubChain(){
        auto c=mkClient();
        auto r=c.get("/api/weave/head");
        if(!r.ok()) return;
        auto hj=r.json();
        if(hj.has("block")){
            auto hb=weave::HubBlock::fromJson(hj.obj.at("block"));
            if(hb.hub_key!=lane_.hubKeyAt(hb.height)) syncHubKeys();    // may have been rotated (v151)
            lane_.observeHubBlock(hb, "hub");
        }
        uint64_t target=(uint64_t)hj.get_int("height");
        for(int round=0; round<4 && lane_.contiguousHeight()<target && !lane_.halted(); round++){
            uint64_t from=lane_.contiguousHeight()+1;
            auto br=c.get("/api/weave/blocks?from="+to_string(from)+"&limit=64");
            if(!br.ok()) break;
            auto bj=br.json();
            if(!bj.has("blocks") || bj.obj.at("blocks").arr.empty()) break;
            for(auto& x : bj.obj.at("blocks").arr)
                lane_.observeHubBlock(weave::HubBlock::fromJson(x), "hub");
        }
    }

    // pre-fill neighbor lane public keys from the hub registry (prevents impersonation before first sighting)
    void syncPeerKeys(){
        auto c=mkClient();
        auto r=c.get("/api/weave/lanes");
        if(!r.ok()) return;
        auto j=r.json();
        if(!j.has("lanes")) return;
        for(auto& l : j.obj.at("lanes").arr){
            // take the whole rotation chain — only if it chains by signatures and a key I know is in it (v134)
            lane_.setPeerKeyChain(l.get_str("edge_id"), weave::rotationsFrom(l), l.get_str("lane_key"));
        }
        peer_keys_synced_=true;
    }

    void gossipRound(){
        for(auto& p : cfg_.peers){
            auto c=peerClient(p);
            auto r=c.post("/mesh/gossip", gossipPayload());
            if(!r.ok()){ n_gossip_fail_++; continue; }
            n_gossip_ok_++;
            auto reply=r.json();
            uint64_t div=absorbGossip(reply, "peer "+peerName(p));
            // the hub block a neighbor saw differs from mine → fetch the signed originals and make them evidence
            if(div){
                auto hr=c.get("/mesh/hubblock?h="+to_string(div));
                if(hr.ok()){
                    auto o=lane_.observeHubBlock(weave::HubBlock::fromJson(hr.json()), "peer "+peerName(p));
                    if(o.kind==weave::LaneKeeper::Obs::EQUIVOCATION)
                        cerr<<"[WEAVE] \033[31mhub view diverged → double-signing evidence obtained (height "<<div<<")\033[0m\n";
                }
            }
        }
    }

    // sends key rotations not yet announced to the hub (v134). Returns false on failure — later lane blocks use the new key, which the hub couldn't verify.
    bool submitRotations(HttpClient& c){
        for(auto& rr : lane_.unsubmittedRotations()){
            Json body=Json::object(); body["rotation"]=rr.toJson();
            auto r=c.post("/api/weave/lane/rotate", body);
            if(r.ok()){ lane_.markRotationSubmitted(rr.hash); continue; }
            setLaneStatus("rotation_failed: "+r.json().get_str("error", to_string(r.status)));
            return false;
        }
        return true;
    }
    // requests a lane key rotation (in-process — for tests and embedding). Rotates at the next lattice interval and announces to the hub and neighbors.
    void requestLaneKeyRotation(){ rotate_req_=true; }
    // gwnode --rotate-lane-key — only rotates in the spool and exits (v135). As a daemon flag the key changed on every restart.
    //   Announcing to the hub and neighbors is done by the next normal start (check registration → submit rotation → lane blocks).
    bool rotateLaneKeyNow(string& msg){
        if(!cfg_.weave_on){ msg="the lattice is turned off (--no-weave)"; return false; }
        weave::LaneRotation r; string why;
        if(!lane_.rotateKey(r, &why)){ msg=why; return false; }
        msg="lane key rotation: "+r.old_key.substr(0,16)+"… → "+r.new_key.substr(0,16)+"… (lane "+r.edge_id
           +", old key up to height "+to_string(r.at_height)+"). Start gwnode without this flag to announce it to the hub and neighbors.";
        return true;
    }

    void submitLane(){
        weave::LaneBlock nb;
        auto c=mkClient();
        if(rotate_req_.exchange(false)){
            weave::LaneRotation rr; string why;
            if(lane_.rotateKey(rr, &why))
                cout<<"[WEAVE] lane key rotation: "<<rr.old_key.substr(0,16)<<"… → "<<rr.new_key.substr(0,16)<<"… (old key up to height "<<rr.at_height<<")\n";
            else cerr<<"[WEAVE] \033[31mlane key rotation failed: "<<why<<"\033[0m\n";
        }
        if(!submitRotations(c)) return;
        lane_.makeLaneBlock(nb);
        for(auto& b : lane_.unsubmitted(32)){
            Json body=Json::object(); body["lane_block"]=b.toJson();
            auto r=c.post("/api/weave/lane/submit", body);
            if(r.ok()){ lane_.markSubmitted(b.height); continue; }
            auto j=r.json();
            std::string err=j.get_str("error");
            if(err=="LANE_GAP"){ lane_.rewindSubmitted((uint64_t)j.get_int("expected_height")); break; }
            if(err.rfind("HUB_VIEW_CONFLICT",0)==0)
                cerr<<"[WEAVE] \033[31mthe hub denies a block I witnessed (lane "<<b.height
                    <<", hub height "<<b.hub_height<<"). The hub's history may have changed.\033[0m\n";
            setLaneStatus("submit_failed: "+(err.empty()? to_string(r.status) : err));
            break;
        }
    }

    // periodic job: sync the hub view → gossip → create and submit my lane block
    //   ★ gossip runs regardless of the hub. Before, if hub registration failed (the hub was out of sight)
    //     gossip was skipped too, so an edge cut off from the hub couldn't receive double-signing evidence
    //     its neighbors had caught — and an edge under a partition attack is exactly such an edge.
    void weaveTick(uint64_t tick){
        if(!cfg_.weave_on || lane_.publicKey().empty()) return;
        lock_guard wl(weave_mu_);
        bool have_key = ensureHubKey();
        bool registered = have_key && ensureLaneRegistered();
        if(registered){
            if(tick % 12 == 0 || !peer_keys_synced_) { syncPeerKeys(); }
            if(hub_up_.load() || tick % 3 == 0) syncHubChain();
        }
        if(have_key) gossipRound();
        if(lane_.halted()){ setLaneStatus("HALTED — holding hub double-signing evidence"); return; }
        if(!registered) return;
        submitLane();
        if(lane_.unsubmitted(1).empty()) setLaneStatus("weaving");
    }

    // ── long-poll watcher ──
    //   waits for new blocks on the hub's /api/weave/wait and verifies and witnesses them as soon as they arrive.
    //   With only the periodic job (weaveTick, default 5 seconds), there'd be a window of up to 5 seconds after sealing
    //   when nobody has witnessed — a window in which the hub could rewrite without leaving evidence.
    //   Returns: true if a new block was received and processed. On failure the caller rests briefly.
    bool watchOnce(int timeout_ms=4000){
        if(!cfg_.weave_on || !lane_registered_.load() || lane_.halted()) return false;
        auto c=mkClient();
        c.setTimeouts(2000, timeout_ms+3000);     // longer than the server holds the request
        uint64_t have=lane_.contiguousHeight();
        auto r=c.get("/api/weave/wait?after="+to_string(have)+"&timeout_ms="+to_string(timeout_ms));
        if(!r.ok()) return false;
        if((uint64_t)r.json().get_int("height") <= have) return true;   // timed out — normal
        lock_guard wl(weave_mu_);
        syncHubChain();
        if(!lane_.halted()) submitLane();
        return true;
    }

    // ═══════════════════════════════════════
    //  web mode
    // ═══════════════════════════════════════
    bool webOn() const { return (bool)web_; }
    // did the consensus node stop on an exception (store write failure etc.) — that instance isn't used again (nodemain ends the process)
    bool webFaulted(){ return web_ && web_->faulted(); }
    string webSelf() const {
        return cfg_.web_self.empty() ? "127.0.0.1:"+to_string(cfg_.listen_port) : cfg_.web_self;
    }
    // starts the consensus node. The genesis comes **from what was saved, first** — because a restart while the hub is dead
    // must still be able to rejoin the web. Only if there is none is it fetched from the hub.
    // ── automatic web-mode decision (v169: automatic by default) ──
    //   If the spool has a genesis, it's already a web node (starts right away even if the hub is dead).
    //   Otherwise ask the hub: 1 = the hub is in web mode (gives the genesis), 0 = the hub is central (no route, 404), -1 = unknown (unreachable, other).
    bool hasSavedWebGenesis(){
        try{ return lanedb_.get("web","genesis").type==Json::OBJ; }catch(const std::exception&){ return false; }
    }
    int hubWebMode(){
        auto c=mkClient();
        auto r=c.get("/api/web/genesis");
        if(r.ok()) return 1;
        if(r.transport_ok && r.status==404) return 0;
        return -1;
    }
    void setWebOn(bool on){ cfg_.web_on=on; }

    bool startWeb(){
        if(!cfg_.web_on || web_broken_) return false;
        if(web_) return true;
        // restarting while the hub is dead, registration can't be confirmed so the ID is unknown — use the one saved in the spool
        if(!mesh::validId(edge_id_)){
            string cached=lanedb_.get("web","edge_id").get_str("id");
            if(mesh::validId(cached)) edge_id_=cached;
            else if(mesh::validId(lane_.edgeId())) edge_id_=lane_.edgeId();
        }
        if(!mesh::validId(edge_id_)){ cerr<<"[WEB] edge ID unknown (registration check failed, nothing saved) — web mode on hold\n"; return false; }
        { Json e=Json::object(); e["id"]=edge_id_; lanedb_.put("web","edge_id", e); }
        string hub_pub = pin_.isPinned() ? pin_.pin() : lane_.hubKey();
        if(!mesh::hex64(hub_pub)){ cerr<<"[WEB] no hub public key (pin), so the genesis can't be verified\n"; return false; }
        auto k=lanedb_.get("web","key");
        if(k.type==Json::OBJ && mesh::hex64(k.get_str("pub"))){ web_pub_=k.get_str("pub"); web_sec_=k.get_str("sec"); }
        else {
            try{ auto kp=sign::generate(); web_pub_=kp.public_hex; web_sec_=kp.secret_hex; }catch(...){ return false; }
            Json nk=Json::object(); nk["pub"]=web_pub_; nk["sec"]=web_sec_; lanedb_.put("web","key", nk);
        }
        mesh::State gs;
        Json g=lanedb_.get("web","genesis");
        if(g.type!=Json::OBJ || !mesh::verifyGenesis(g, hub_pub, gs)){
            auto c=mkClient();
            auto r=c.get("/api/web/genesis");
            if(!r.ok()){ cerr<<"[WEB] can't get the genesis (hub unreachable, nothing saved)\n"; return false; }
            g=r.json();
            if(!mesh::verifyGenesis(g, hub_pub, gs)){ cerr<<"[WEB] the genesis signature doesn't match the pin\n"; return false; }
            lanedb_.put("web","genesis", g);
        }
        mesh::Config mc;
        mc.id=edge_id_;
        string sec=web_sec_;
        mc.sign=[sec](const string& m){ return sign::signMessage(m, sec); };
        mesh::WebRuntime::Options wo; wo.self=webSelf();
        // if saved records exist but can't be read (corrupt, read error), the consensus node refuses to start — voting after losing
        //   its signing record could be a double vote. It is left as is, not even observing (normal edge functions continue).
        try { web_=make_unique<mesh::WebRuntime>(mc, gs, &lanedb_, wo); }
        catch(const std::exception& e){
            cerr<<"[WEB] \033[31mcan't start the consensus node — "<<e.what()
                <<"\n      Repair the store, or empty this node's spool and have it rejoin with a new consensus key.\033[0m\n";
            web_.reset(); web_broken_=true; return false;
        }
        for(auto&[h,p] : cfg_.hubs)  web_->addPeer(h,p,true);
        for(auto&[h,p] : cfg_.peers) web_->addPeer(h,p,true);
        {   std::vector<std::string> hs; for(auto&[h,p] : cfg_.hubs) hs.push_back(h); for(auto&[h,p] : cfg_.peers) hs.push_back(h);
            string warn=mesh::selfAddressWarning(wo.self, hs);
            if(!warn.empty()) cerr<<"\033[33m[WEB] "<<warn<<"\033[0m\n"; }
        web_->start();
        cout<<"[WEB] web node started — "<<edge_id_<<" height "<<web_->height()<<", me "<<wo.self<<"\n";
        return true;
    }
    // joining the committee — the hub signs add_member. Replication and propagation happen even before joining.
    //   ★ checked every time. After being cut off for a long time it may have been removed from the members (evict) —
    //     if it never looked again once it had become a member, a returning edge would only observe forever.
    void webJoinIfNeeded(){
        if(!web_) return;
        auto members=web_->members();                   // every 3 seconds — doesn't copy the whole ledger
        auto m=members.find(edge_id_);
        bool member = m!=members.end() && m->second==web_pub_;
        if(member){
            if(!web_member_) cout<<"[WEB] became a committee member ("<<members.size()<<" members)\n";
            web_member_=true;
            return;
        }
        if(web_member_) cout<<"[WEB] no longer in the committee — requesting to join again\n";
        web_member_=false;
        // each join request becomes a new command (at), so only once every 30 seconds until committed
        int64_t now=crypto::now_ms();
        if(now-last_join_ms_<30000) return;
        last_join_ms_=now;
        auto c=mkClient();
        Json b=Json::object(); b["pubkey"]=web_pub_; b["addr"]=webSelf();
        c.post("/api/web/join", b);
    }

    bool laneHalted() const { return lane_.halted(); }
    weave::LaneKeeper& lane(){ return lane_; }

    Json meshStatusJson(){
        Json j=lane_.statusJson();
        j["status"]=laneStatus();
        j["registered"]=lane_registered_.load();
        Json ps=Json::array();
        for(auto& p : cfg_.peers) ps.push(peerName(p));
        j["configured_peers"]=ps;
        j["gossip_ok"]=(int64_t)n_gossip_ok_.load();
        j["gossip_fail"]=(int64_t)n_gossip_fail_.load();
        j["mesh_relayed"]=(int64_t)n_mesh_relayed_.load();
        j["mesh_served"]=(int64_t)n_mesh_served_.load();
        return j;
    }

    // ── relay through neighbors (web detour) ──
    //   used only when the hub can't be reached directly. A neighbor forwards **only over its own hub connection**
    //   (it doesn't pass it to another neighbor) — paths are at most 2 hops, so there are no loops.
    //   The hub still commits. Only the path changes.
    bool tryMeshRelay(const string& body, const string& user_auth, HttpResponse& out){
        for(auto& p : cfg_.peers){
            auto c=peerClient(p);
            map<string,string> hd; if(!user_auth.empty()) hd["Authorization"]=user_auth;   // signed requests carry no key
            auto r=c.request("POST","/mesh/relay",body,hd);
            if(!r.transport_ok) continue;
            auto st=r.headers.count("x-relay-status") ? r.headers["x-relay-status"] : "";
            if(st!="FORWARDED") continue;
            n_mesh_relayed_++;
            out=HttpResponse::json(r.body, r.status? r.status:200);
            out.extra["X-Relay-Status"]="MESH_FORWARDED";
            out.extra["X-Mesh-Via"]=peerName(p);
            out.extra["X-Relayed-By"]=edge_id_;
            return true;
        }
        return false;
    }

    // forwards a relay request from a neighbor over my hub connection
    HttpResponse handleMeshRelay(const HttpRequest& req){
        auto ua=req.headers.find("Authorization");
        string user_auth = ua==req.headers.end() ? "" : ua->second;
        // signed requests (v141) come without a key — just check the signature matches the body and pass it on
        auto sb=Json::tryParse(req.body);
        if(relaysig::isSigned(sb)){
            string why; if(!relaysig::selfCheck(sb,&why)) return HttpResponse::error(why,400);
            user_auth.clear();
        } else if(user_auth.empty())
            return HttpResponse::error("Authorization (user key) or a signed request (relay_sig) required",401);
        if(lane_.halted()){
            auto r=HttpResponse::error("HUB_EQUIVOCATION_DETECTED — this edge has stopped relaying",503);
            r.extra["X-Relay-Status"]="HALTED";
            return r;
        }
        if(pin_.isPinned() && !hub_verified_.load()){
            auto r=HttpResponse::error("HUB_NOT_VERIFIED",502);
            r.extra["X-Relay-Status"]="HUB_UNVERIFIED";
            return r;
        }
        auto out=relay(req.body, user_auth);
        if(!out.reachable){
            auto r=HttpResponse::error("HUB_UNREACHABLE",502);
            r.extra["X-Relay-Status"]="HUB_UNREACHABLE";
            return r;
        }
        n_mesh_served_++;
        n_ok_ += out.accepted?1:0;
        n_rej_+= out.accepted?0:1;
        auto resp=HttpResponse::json(out.body, out.status? out.status:200);
        resp.extra["X-Relay-Status"]="FORWARDED";
        resp.extra["X-Relayed-By"]=edge_id_;
        return resp;
    }

    const string& edgeId() const { return edge_id_; }
    size_t queued(){ lock_guard lk(mu_); return queue_.size(); }
    FileStore& spoolDb(){ return spool_; }
    bool hubUp() const { return hub_up_.load(); }

    // ── relaying to the hub ──
    struct RelayOut { bool reachable=false, accepted=false; string body; int status=0; };
    RelayOut relay(const string& body, const string& user_auth){
        RelayOut o;
        auto c=mkClient();
        map<string,string> extra;
        if(!user_auth.empty()) extra["X-User-Authorization"]=user_auth;
        auto r=c.request("POST","/api/edge/relay",body,extra);
        o.reachable=r.transport_ok;
        o.status=r.status;
        o.body=r.body;
        if(r.transport_ok){
            hub_up_=true; last_hub_ok_=crypto::now_ms();
            auto j=r.json();
            o.accepted = j.type!=Json::NUL && j.has("ok") && j.obj.at("ok").bval;
        } else hub_up_=false;
        return o;
    }

    // ── handling user requests ──
    HttpResponse handleTx(const HttpRequest& req){
        auto b=Json::tryParse(req.body);
        if(b.type==Json::NUL) return HttpResponse::error("invalid json");

        // web mode — passes user-signed commands to consensus. Doesn't go through the hub.
        if(web_){
            if(!b.has("cmd"))
                return HttpResponse::error("WEB_MODE — send a user-signed command {\"cmd\":{…}} (gwwallet)",400);
            auto c=mesh::Command::fromJson(b.obj.at("cmd"));
            string why=web_->submit(c);
            Json j=Json::object(); j["id"]=c.id(); j["accepted"]=why.empty();
            if(!why.empty()) j["error"]=why;
            j["receipt"]="/web/receipt?id="+c.id();
            auto r=HttpResponse::json(j.dump(), why.empty()?202:400);
            r.extra["X-Relay-Status"]= why.empty() ? "WEB_SUBMITTED" : "WEB_REJECTED";
            return r;
        }
        string idem=b.get_str("idem");
        if(idem.empty()) return HttpResponse::error("idem (idempotency key) required");

        auto ua=req.headers.find("Authorization");
        string user_auth = ua==req.headers.end()? "" : ua->second;
        // ★ v141 — per-request user signatures. This edge doesn't accept user API keys (relaysig.h).
        //   Check here first that the signature matches the body — so broken signatures can't fill neighbors or the holding spool. Whether the key belongs to that account is checked by the hub.
        //   Any Authorization that came along is dropped: even if a client sends a key with a signed request, it doesn't leak to the hub, neighbors or the spool.
        const bool signed_req = relaysig::isSigned(b);
        if(signed_req){
            string why;
            if(!relaysig::selfCheck(b,&why)){
                auto r=HttpResponse::error(why,400); r.extra["X-Relay-Status"]="BAD_SIGNATURE"; return r;
            }
            user_auth.clear();
        } else if(user_auth.empty())
            return HttpResponse::error("Authorization (user key) or a signed request (relay_sig) required — node cannot act for you",401);

        // an edge holding hub double-signing evidence doesn't relay.
        // Sending new funds to a hub that rewrote history would be vouching for that hub.
        if(lane_.halted()){
            Json j=Json::object();
            j["ok"]=false; j["error"]="HUB_EQUIVOCATION_DETECTED";
            j["message"]="There is evidence that the hub signed different blocks at the same height. Relaying has stopped. GET /mesh/alarms";
            auto r=HttpResponse::json(j.dump(),503);
            r.extra["X-Relay-Status"]="HALTED";
            return r;
        }

        // if the hub isn't verified, don't relay to that hub.
        // Keeps user funds from flowing to an impersonating hub.
        //
        // ★ but "couldn't verify because the hub was **unreachable**" and "verification failed because
        //   the hub was **wrong**" are different. Before, both were blocked the same way, so a pinned node
        //   couldn't detour through neighbors or hold requests the moment the hub went out of sight —
        //   the web detour was off in exactly the situation it was needed for.
        //   When unreachable, skip only the direct relay and go to neighbors (verified with their own pins) or holding.
        bool unverified = pin_.isPinned() && !hub_verified_.load();
        bool only_unreachable = unverified && pinStatusIs("hub_unreachable");

        // ── immediate switch ──
        //   Before, hub switching happened only after consecutive heartbeat failures (default 20 seconds).
        //   Every request in that time went to detour or holding. If there's a spare hub,
        //   try switching right at request time. With a pin, the new hub must also pass verification.
        if(only_unreachable && cfg_.hubs.size()>1){
            for(size_t i=1;i<cfg_.hubs.size();i++){
                rotateHub("at request time — current hub unreachable");
                if(verifyHub()){ unverified=false; only_unreachable=false; break; }
                if(!pinStatusIs("hub_unreachable")) { only_unreachable=false; break; }   // reachable but the wrong hub
            }
        }
        if(unverified && !only_unreachable){
            Json j=Json::object();
            j["ok"]=false; j["error"]="HUB_NOT_VERIFIED";
            j["pin_status"]=pinStatusCopy();
            j["message"]="This node trusts only its designated hub. It doesn't relay while verification is failing.";
            auto r=HttpResponse::json(j.dump(),502);
            r.extra["X-Relay-Status"]="HUB_UNVERIFIED";
            return r;
        }

        RelayOut out;
        if(!unverified){
            out=relay(req.body, user_auth);
            // a hub that had been verified just died — try a spare hub once more
            if(!out.reachable && cfg_.hubs.size()>1){
                for(size_t i=1;i<cfg_.hubs.size() && !out.reachable;i++){
                    rotateHub("relay failed");
                    if(pin_.isPinned() && !verifyHub()) continue;
                    out=relay(req.body, user_auth);
                }
            }
        }

        if(out.reachable){
            n_ok_ += out.accepted?1:0;
            n_rej_+= out.accepted?0:1;
            auto resp=HttpResponse::json(out.body, out.status? out.status:200);
            resp.extra["X-Relayed-By"]=edge_id_;
            resp.extra["X-Relay-Status"]="FORWARDED";
            return resp;
        }

        // hub unavailable → via neighbor edges (web detour)
        {
            HttpResponse via;
            if(tryMeshRelay(req.body, user_auth, via)) return via;
        }

        // neighbors unreachable too → hold
        //   ★ v138 — at this point the edge can't verify user keys (the hub is unreachable). So holding has limits on body size, count per source
        //     and total bytes. Before, anyone with any Authorization could pile 10,000 1MB bodies (≈10GB) onto the spool disk,
        //     and once the queue was full, honest users during the outage were the ones who got NODE_QUEUE_FULL.
        bool dup=false;
        {
            auto drop=[&](const string& e, int st){
                auto r=HttpResponse::error(e,st);
                r.extra["X-Relay-Status"]="DROPPED";
                return r;
            };
            if(req.body.size()>cfg_.max_queued_body)
                return drop("TX_TOO_LARGE_TO_QUEUE — while the hub is unreachable, up to "+to_string(cfg_.max_queued_body)+" bytes are held",413);
            // signed requests are scoped by relay key — scoping by from would let someone sign the same from and idem with their own key, put it in first, and have the victim's request dropped as a "duplicate"
            Pending p{idem, req.body, user_auth, crypto::now_ms(), 0,
                      queueKey(signed_req ? "sig:"+b.get_str("relay_pub") : user_auth, idem), req.peer};
            lock_guard lk(mu_);
            for(auto& q : queue_) if(q.key==p.key){ dup=true; break; }      // the same user retrying the same idem — already held
            if(!dup){
                if(queue_.size()>=cfg_.max_queue || queue_bytes_+p.body.size()>cfg_.max_queue_bytes)
                    return drop("NODE_QUEUE_FULL — retry later",503);
                auto sc=queue_src_.find(p.src);
                if(sc!=queue_src_.end() && sc->second>=cfg_.max_queue_per_source)
                    return drop("QUEUE_LIMIT_PER_SOURCE — this source has reached its hold limit ("+to_string(cfg_.max_queue_per_source)+")",429);
                // write to disk first — if it can't be written, don't hold it and say so. Before, the spool (LOG policy) reported failure only as false,
                //   and the return value wasn't checked, so even with a full disk or invalid key it answered 202 "held" and the item vanished on restart.
                try{ spoolPut(p); }
                catch(const std::exception& e){ return drop(string("SPOOL_WRITE_FAILED — couldn't hold it: ")+e.what(),503); }
                queue_.push_back(p); queueAccount(p, +1);
            }
        }
        if(!dup) n_queued_++;
        Json j=Json::object();
        j["ok"]=false; j["queued"]=true; j["idem"]=idem;
        if(dup) j["duplicate"]=true;
        j["message"]="hub unreachable — request stored and will be retried. NOT confirmed yet.";
        auto r=HttpResponse::json(j.dump(),202);
        r.extra["X-Relay-Status"]="QUEUED";
        r.extra["X-Relayed-By"]=edge_id_;
        return r;
    }

    // ── resending held items ──
    void drainOnce(){
        deque<Pending> batch;
        { lock_guard lk(mu_);
          int n=0;
          while(!queue_.empty() && n<100){ batch.push_back(queue_.front()); queue_.pop_front(); n++; } }
        if(batch.empty()) return;

        deque<Pending> keep;
        bool hub_dead=false;
        // held items follow the same rules as handleTx: if evidence was caught, don't send,
        // and never send directly to an unverified hub (before, verification wasn't checked).
        bool halted = lane_.halted();
        bool direct_ok = !(pin_.isPinned() && !hub_verified_.load());
        for(auto& p : batch){
            if(hub_dead || halted){ keep.push_back(p); continue; }
            RelayOut out;
            if(direct_ok) out=relay(p.body, p.user_auth);
            if(out.reachable){
                // thanks to idempotency keys, sending twice doesn't pay twice
                spoolDel(p.key); dequeued(p); n_drained_++;
                continue;
            }
            HttpResponse via;
            if(tryMeshRelay(p.body, p.user_auth, via)){ spoolDel(p.key); dequeued(p); n_drained_++; continue; }
            p.attempts++; keep.push_back(p);
            hub_dead=true;   // stop at the first failure. The rest would fail anyway.
        }
        if(!keep.empty()){
            lock_guard lk(mu_);
            for(auto it=keep.rbegin(); it!=keep.rend(); ++it) queue_.push_front(*it);
        }
    }

    void heartbeatOnce(){
        if(pin_.isPinned() || cfg_.allow_tofu) verifyHub();
        auto c=mkClient();
        Json j=Json::object(); j["version"]="gwnode/1.0";
        auto r=c.post("/api/edge/heartbeat", j);
        if(r.ok()){
            hub_up_=true; last_hub_ok_=crypto::now_ms(); n_hb_++;
            consecutive_fail_ = 0;
            auto b=r.json();
            if(b.type!=Json::NUL && b.has("edge_id")) edge_id_=b.get_str("edge_id");
            return;
        }
        hub_up_=false;
        // ── if the hub doesn't respond, move to the next hub ──
        //   judged by **the result of this attempt**. Deciding to switch before the heartbeat
        //   would abandon a healthy hub right after startup (before any success).
        //   A consecutive-failure threshold keeps it from overreacting to brief drops.
        if(cfg_.hubs.size()>1 && ++consecutive_fail_ >= 2){
            rotateHub("heartbeat failed "+std::to_string(consecutive_fail_)+" times in a row");
            consecutive_fail_ = 0;
            // try once right after switching
            auto c2=mkClient();
            auto r2=c2.post("/api/edge/heartbeat", j);
            if(r2.ok()){ hub_up_=true; last_hub_ok_=crypto::now_ms(); n_hb_++; }
        }
    }

    bool verifyRegistration(){
        auto c=mkClient();
        auto r=c.get("/api/edge/me");
        if(!r.ok()){
            cerr<<"[NODE] registration check failed: HTTP "<<r.status
                <<" "<<(r.error.empty()?r.body:r.error)<<"\n";
            return false;
        }
        auto j=r.json();
        edge_id_=j.get_str("edge_id","(unknown)");
        cout<<"[NODE] registered as edge_id="<<edge_id_
            <<" owner="<<j.get_str("owner_account")
            <<" region="<<j.get_str("region")<<"\n";
        return true;
    }

    Json statusJson(){
        Json j=Json::object();
        j["edge_id"]=edge_id_;
        { auto [h,p]=currentHub(); j["hub"]=h+":"+to_string(p); }
        { Json hs=Json::array();
          for(auto&[h,p] : cfg_.hubs) hs.push(h+":"+to_string(p));
          j["hubs"]=hs;
          j["hub_index"]=(int64_t)cfg_.hub_idx; }
        j["hub_up"]=hub_up_.load();
        j["queued"]=(int64_t)queued();
        j["relayed_ok"]=(int64_t)n_ok_.load();
        j["relayed_rejected"]=(int64_t)n_rej_.load();
        j["queued_total"]=(int64_t)n_queued_.load();
        j["drained"]=(int64_t)n_drained_.load();
        j["heartbeats"]=(int64_t)n_hb_.load();
        j["last_hub_ok_ms"]=(int64_t)last_hub_ok_.load();
        j["hub_verified"]=hub_verified_.load();
        j["pin_status"]=pinStatusCopy();
        j["pin"]=pin_.statusJson();
        j["weave"]=meshStatusJson();
        return j;
    }

    Json earningsJson(){
        auto c=mkClient();
        auto r=c.get("/api/edge/me");
        return r.ok()? r.json() : Json(nullptr);
    }

    const NodeConfig& cfg() const { return cfg_; }

    // ── local HTTP routes ──
    //   gwnode and the real TCP tests use the same routes (so tests don't drift from the real node).
    void registerRoutes(HttpServer& srv){
        if(web_) registerWebCommon(srv, web_.get());   // must be called after startWeb()
        srv.route("POST","/tx",[this](const HttpRequest& r){ return this->handleTx(r); });
        srv.route("GET","/status",[this](const HttpRequest&){
            return HttpResponse::json(this->statusJson().dump()); });
        srv.route("GET","/earnings",[this](const HttpRequest&){
            auto j=this->earningsJson();
            if(j.type==Json::NUL) return HttpResponse::error("hub unreachable",503);
            return HttpResponse::json(j.dump()); });
        srv.route("GET","/health",[this](const HttpRequest&){
            Json j=Json::object(); j["status"]="ok"; j["hub_up"]=this->hubUp();
            j["halted"]=this->laneHalted();
            return HttpResponse::json(j.dump()); });

        // ── web ──
        srv.route("POST","/mesh/gossip",[this](const HttpRequest& r){
            if(!gossip_limit_.allow(r.peer)) return HttpResponse::error("RATE_LIMITED — gossip is too frequent",429);
            auto g=Json::tryParse(r.body);
            if(g.type!=Json::OBJ) return HttpResponse::error("invalid json");
            std::string src="peer "+(g.get_str("edge_id").empty()? r.peer : g.get_str("edge_id"));
            return HttpResponse::json(this->meshGossip(g, src).dump()); });
        srv.route("GET","/mesh/hubblock",[this](const HttpRequest& r){
            auto it=r.params.find("h");
            uint64_t h=0;
            if(it!=r.params.end()){ try{ h=std::stoull(it->second); }catch(...){ h=0; } }
            auto b=this->lane().hubBlock(h);
            if(b.height==0) return HttpResponse::error("NOT_FOUND",404);
            return HttpResponse::json(b.toJson().dump()); });
        // ── verification paths that bypass the hub ──
        //   Used by gwverify --edge. Even if the hub hides lane blocks (by not storing blocks containing disputes, say)
        //   or shows each edge a different history, asking the edges directly exposes it.
        srv.route("GET","/mesh/lanechain",[this](const HttpRequest& r){
            uint64_t from=1, limit=64;
            auto f=r.params.find("from"), l=r.params.find("limit");
            try{ if(f!=r.params.end()) from=std::stoull(f->second);
                 if(l!=r.params.end()) limit=std::stoull(l->second); }catch(...){}
            if(from<1) from=1;
            if(limit<1) limit=1;
            if(limit>256) limit=256;
            Json a=Json::array();
            for(uint64_t h=from; h<from+limit; h++){
                auto b=this->lane().laneBlock(h);
                if(b.height==0) break;
                a.push(b.toJson());
            }
            Json j=Json::object();
            j["edge_id"]=this->lane().edgeId(); j["lane_key"]=this->lane().publicKey();
            j["rotations"]=this->lane().rotationsJson();     // rotation chain (v134) — blocks are verified with the key for their height
            j["height"]=(int64_t)this->lane().height(); j["blocks"]=a;
            return HttpResponse::json(j.dump()); });
        srv.route("GET","/mesh/view",[this](const HttpRequest& r){
            // hub blocks this edge verified and accepted (height → hash). Originals at /mesh/hubblock.
            uint64_t from=1, limit=256;
            auto f=r.params.find("from"), l=r.params.find("limit");
            try{ if(f!=r.params.end()) from=std::stoull(f->second);
                 if(l!=r.params.end()) limit=std::stoull(l->second); }catch(...){}
            if(from<1) from=1;
            if(limit<1) limit=1;
            if(limit>1024) limit=1024;
            Json a=Json::array();
            uint64_t top=this->lane().contiguousHeight();
            for(uint64_t h=from; h<=top && h<from+limit; h++){
                auto b=this->lane().hubBlock(h);
                if(b.height==0) break;
                Json x=Json::object(); x["height"]=(int64_t)b.height; x["hash"]=b.hash;
                a.push(x);
            }
            Json j=Json::object();
            j["edge_id"]=this->lane().edgeId(); j["verified_height"]=(int64_t)top;
            j["halted"]=this->laneHalted(); j["view"]=a;
            return HttpResponse::json(j.dump()); });
        // ── was my transaction sealed — the edge verifies on the user's behalf ──
        //   A user may trust the edge they chose more than the hub. The edge gets the proof from the hub
        //   and verifies the signature, Merkle path and entry contents with **its own pin**,
        //   and also compares it with the hub view it already verified. A mismatch is itself double-signing evidence.
        srv.route("GET","/proof",[this](const HttpRequest& r){
            if(!proof_limit_.allow(r.peer)) return HttpResponse::error("RATE_LIMITED — proof requests are too frequent",429);
            auto it=r.params.find("tx");
            if(it==r.params.end() || it->second.empty()) return HttpResponse::error("tx required");
            for(char ch : it->second)
                if(!(isalnum((unsigned char)ch) || ch=='-' || ch=='_' || ch=='.'))
                    return HttpResponse::error("bad tx id");
            std::string key=this->lane().hubKey();
            if(key.empty() && this->pin().isPinned()) key=this->pin().pin();
            if(key.empty()) return HttpResponse::error("NO_HUB_KEY — no pin, so it can't be verified",503);
            auto c=this->mkClient();
            auto pr=c.get("/api/weave/proof?tx="+it->second);
            if(!pr.transport_ok) return HttpResponse::error("HUB_UNREACHABLE",502);
            if(!pr.ok()) return HttpResponse::json(pr.body, pr.status);
            Json pj=pr.json();
            auto p=weave::InclusionProof::fromJson(pj);
            std::string why;
            { auto k2=this->lane().hubKeyAt(p.block.height); if(!k2.empty()) key=k2; }    // the key of the era that signed that block (v151)
            bool sig_ok=p.verify(key,&why);
            bool content_ok= pj.has("entry") && weave::entryMatchesProof(pj.obj.at("entry"), p);
            // compare with my hub view — if different, observeHubBlock catches it as double-signing evidence
            auto o=this->lane().observeHubBlock(p.block, "proof");
            bool conflict = o.kind==weave::LaneKeeper::Obs::EQUIVOCATION;
            Json j=Json::object();
            j["tx"]=it->second; j["entry_id"]=p.entry_id;
            j["block_height"]=(int64_t)p.block.height;
            j["verified"]= sig_ok && content_ok && !conflict;
            j["reason"]= conflict ? std::string("HUB_EQUIVOCATION — differs from the block I saw")
                       : !sig_ok ? why : !content_ok ? std::string("ENTRY_CONTENT_MISMATCH") : why;
            if(pj.has("finality")) j["finality"]=pj.obj.at("finality").get_str("status");
            j["checked_by"]=this->lane().edgeId();
            return HttpResponse::json(j.dump(), conflict ? 409 : 200); });
        srv.route("POST","/mesh/relay",[this](const HttpRequest& r){ return this->handleMeshRelay(r); });
        srv.route("GET","/mesh/status",[this](const HttpRequest&){
            return HttpResponse::json(this->meshStatusJson().dump()); });
        srv.route("GET","/mesh/alarms",[this](const HttpRequest&){
            Json j=Json::object();
            j["halted"]=this->laneHalted();
            j["proofs"]=this->lane().proofsJson();
            j["how_to_verify"]="Verify blocks a and b of each evidence item with the hub public key. "
                               "Two different signed blocks at the same height (DOUBLE_SIGN) or "
                               "consecutive signed blocks whose prev doesn't match (PREV_CONFLICT) mean the hub changed its history.";
            return HttpResponse::json(j.dump()); });
    }
};
