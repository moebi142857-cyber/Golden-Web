#pragma once
// ═══════════════════════════════════════════════════
// leader.h — leader lease between hub processes
//
//   When several hub processes share one store (PostgreSQL), periodic jobs
//   (sealing the grid, creating anchors, publishing anchors) are run by **only one process**.
//   If the leader dies, the lease expires and another process takes over automatically.
//
//   ★ Correctness does not depend on the leader.
//     Sealing is already race-safe through per-height claims (putIfAbsent) + the __weave__ lock, and anchors
//     through ID claims. Even if there are briefly two leaders (clock skew, a pause),
//     blocks don't fork. All the lease prevents is **duplicate work and needless contention**.
//     So a simple lease on top of a store CAS is enough; no consensus algorithm (Raft etc.) is needed.
//
//   Behavior
//     call tick() at an interval of at most 1/3 of ttl.
//       · if there is no lease, claim it
//       · if it's my lease, renew it (rev CAS — fails if someone took it in between)
//       · if someone else's lease has expired, take it (term +1)
//     term goes up by 1 each time the leader changes — it tells you in the logs "who was leader when".
//
//   Limitation: the expiry check relies on each process's clock. If clocks differ by more than ttl,
//   leaders can overlap (safe for the reasons above, but work is duplicated). NTP is assumed.
// ═══════════════════════════════════════════════════
#include <string>
#include <mutex>
#include <atomic>
#include <unistd.h>
#include "crypto.h"
#include "json.h"
#include "store.h"

class LeaderLease {
    Database*   db_=nullptr;
    std::string name_, id_;
    int64_t     ttl_ms_=15000;
    std::atomic<bool>    leader_{false};
    std::atomic<int64_t> term_{0};
    std::atomic<int64_t> changes_{0};
    std::atomic<int64_t> renewed_at_{0};     // when the lease was last acquired or renewed (local, time **before** the renew request)
    std::atomic<int64_t> renewed_steady_{0}; // monotonic clock at the same moment
    std::atomic<int64_t> grace_until_steady_{0};   // after taking over, not valid until this (monotonic) time
    mutable std::mutex   mu_;
    std::string holder_seen_;

    static std::string hostTag(){
        char h[128]={0};
        if(::gethostname(h,sizeof(h)-1)!=0) return "host";
        return h;
    }

public:
    // name: lease name (group of jobs), ttl_ms: without a renewal, another process takes it after this long
    void attach(Database* db, const std::string& name, int64_t ttl_ms=15000){
        db_=db; name_=name; ttl_ms_= ttl_ms<100 ? 100 : ttl_ms;
        id_=hostTag()+":"+std::to_string((long long)::getpid())+":"+crypto::random_hex(4);
    }
    const std::string& id() const { return id_; }
    bool isLeader() const { return leader_.load(); }
    // fencing — "definitely mine" only until the last successful renewal + ttl - margin.
    //   Other processes only take it after expiry (renewal time + ttl), so if margin is larger than clock skew and processing delay,
    //   there is never a moment when two processes both believe "it's mine". isLeader() is only the result of the last tick,
    //   so if a tick runs late (process paused, etc.) it keeps believing it holds a lease that has already moved — use this for
    //   things that can't be undone, like signing.
    //
    //   ★ looks at both clocks + waits one ttl after taking over.
    //     With only the wall clock: if my clock is slow I believe "still mine" while the other side already sees it expired and takes it → both sign
    //     → hub key double-votes → permanent ban. Far too high a price for one misset clock.
    //     · monotonic clock: invalid once ttl − margin has **actually** passed since the last renewal, whatever the wall clock says
    //     · wall clock: invalid if it jumps forward (VM resume etc. — when the monotonic clock was stopped)
    //     · the side taking over: if it took a lease the previous owner did not release, it is not valid for ttl. If the previous owner is alive,
    //       in that time its own tick (every ttl/3) sees it was taken and stops, or its own fence closes — however far apart the clocks
    //       are, there is no overlap. A lease released by a clean shutdown needs no wait.
    bool validFor(int64_t margin_ms) const {
        if(!leader_.load()) return false;
        int64_t sn=crypto::steady_ms();
        if(sn < grace_until_steady_.load()) return false;
        return crypto::now_ms() < renewed_at_.load() + ttl_ms_ - margin_ms
            && sn < renewed_steady_.load() + ttl_ms_ - margin_ms;
    }
    // still in the wait right after taking over? (leader, but must not sign yet)
    bool inGrace() const { return leader_.load() && crypto::steady_ms() < grace_until_steady_.load(); }
    int64_t term() const { return term_.load(); }
    int64_t ttl() const { return ttl_ms_; }
    // renewal interval (seconds) — at most 1/3 of ttl. Calling less often makes a healthy leader lose its lease.
    int renewEverySec() const { int s=(int)(ttl_ms_/3000); return s<1 ? 1 : s; }

    // returns: are we leader after this tick
    bool tick(){
        if(!db_) return false;
        int64_t now=crypto::now_ms();
        int64_t snow=crypto::steady_ms();
        auto cur=db_->get("leases", name_);
        bool was=leader_.load();
        bool got=false, takeover=false;
        int64_t new_term=0;

        if(cur.type==Json::NUL){
            Json j=Json::object();
            j["holder"]=id_; j["expires"]=(int64_t)(now+ttl_ms_); j["term"]=(int64_t)1; j["rev"]=(int64_t)1;
            got=db_->putIfAbsent("leases", name_, j);
            new_term=1;
        } else {
            std::string holder=cur.get_str("holder");
            int64_t exp=cur.get_int("expires"), term=cur.get_int("term"), rev=cur.get_int("rev");
            { std::lock_guard lk(mu_); holder_seen_=holder; }
            bool mine = holder==id_;
            if(mine || exp<now){
                // taking a lease that someone else held (and did not release)? Then it is valid only after waiting one ttl (validFor)
                takeover = !mine && !(cur.has("released") && cur.obj.at("released").bval);
                new_term = mine ? term : term+1;
                Json j=Json::object();
                j["holder"]=id_; j["expires"]=(int64_t)(now+ttl_ms_);
                j["term"]=(int64_t)new_term; j["rev"]=(int64_t)(rev+1);
                got=db_->putIfVersion("leases", name_, j, rev, "rev");
            }
        }
        if(got){
            term_=new_term; renewed_at_=now; renewed_steady_=snow;
            if(takeover) grace_until_steady_=snow+ttl_ms_;
            std::lock_guard lk(mu_); holder_seen_=id_;
        }
        leader_=got;
        if(got!=was) changes_++;
        return got;
    }

    // on clean shutdown, release the lease immediately — so the next leader doesn't wait ttl
    void release(){
        // step down first — the moment "released" is written to the store, another process can take it without waiting
        bool was=leader_.exchange(false);
        if(!db_ || !was) return;
        auto cur=db_->get("leases", name_);
        if(cur.type!=Json::NUL && cur.get_str("holder")==id_){
            Json j=cur; j["expires"]=(int64_t)0; j["rev"]=(int64_t)(cur.get_int("rev")+1);
            j["released"]=true;                 // released by its owner — the next owner need not wait
            db_->putIfVersion("leases", name_, j, cur.get_int("rev"), "rev");
        }
        leader_=false;
    }

    Json statusJson() const {
        Json j=Json::object();
        j["lease"]=name_; j["me"]=id_; j["leader"]=leader_.load();
        j["term"]=(int64_t)term_.load(); j["ttl_ms"]=(int64_t)ttl_ms_;
        j["leadership_changes_seen"]=(int64_t)changes_.load();
        { std::lock_guard lk(mu_); j["holder"]=holder_seen_; }
        if(db_){
            auto cur=db_->get("leases", name_);
            if(cur.type!=Json::NUL){
                j["expires_in_ms"]=(int64_t)(cur.get_int("expires")-crypto::now_ms());
                j["holder"]=cur.get_str("holder");
            }
        }
        return j;
    }
};
