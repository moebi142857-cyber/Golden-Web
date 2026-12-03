// ═══════════════════════════════════════════════════
// meshbfttest.cpp — web consensus simulation
//
//   Puts 1 hub + 4 edges on a virtual network. The network behaves the same way as
//   meshnet.h: the first time a message is seen it's passed to every neighbor (flooding).
//   So even if a direct link is cut, it gets through **as long as any path around remains**.
//
//   What it tests
//     · normally the hub makes the blocks
//     · if the hub dies the edges carry on committing, and when the hub returns it leads again
//     · trying to spend the same money twice succeeds exactly once (every node reaches the same conclusion)
//     · edges can't forge user transfers
//     · even with direct links cut, a node takes part through detours
//     · if the network splits only the larger side proceeds; the smaller side holds requests → catches up when rejoined
//     · commits even with 20% message loss
//     · a restarted node picks up from its store and catches up
//     · when nodes die one at a time they're removed from the members and it keeps running. If the quorum collapses, reconfiguration by hub signature
//     · in no case are different blocks committed at the same height
//
//   Every CHECK runs exactly once, unconditionally. Skipped without libsodium.
// ═══════════════════════════════════════════════════
#include <iostream>
#include <algorithm>
#include <memory>
#include <deque>
#include <random>
#include <functional>
#include <thread>
#include <chrono>
#include "meshbft.h"
#include "meshnet.h"     // WebRuntime fence latch (section 17) — transport isn't started
#include "leader.h"      // signing-lease fence (section 17)

using namespace std;
using namespace mesh;

static int PASS=0,FAIL=0;
#define CHECK(c,m) do{ if(c){PASS++;cout<<"  \033[32m✓\033[0m "<<m<<"\n";} \
                       else{FAIL++;cout<<"  \033[31m✗ FAIL\033[0m "<<m<<" ("<<__LINE__<<")\n";} }while(0)
static void sec(const string& s){ cout<<"\n\033[1m── "<<s<<" ──\033[0m\n"; }

struct Msg { int from, to; Json m; int64_t at; };

// a store whose writes can be made to fail — imitates a full disk or lost DB connection (sections 25, 28).
//   Database's default policy (LOG) reports failure only as false — the consensus node turns it into an exception itself (Node::put_).
struct FlakyStore : MemoryStore {
    std::atomic<bool> failBlocks{false};         // certificate (mesh_blocks) writes fail
    std::atomic<int>  failAcctAfter{-1};         // account rows (mesh_acct) fail after this many writes (-1 = off)
    std::atomic<uint64_t> bytes{0};              // total bytes written
    std::string unreadable;                      // "table/key" — a record that exists but can't be read (corrupt file, read error). Empty = off
    Json get(const std::string& t,const std::string& k) override {
        if(!unreadable.empty() && unreadable==t+"/"+k) return Json(nullptr);     // exists() is still true
        return MemoryStore::get(t,k);
    }
    bool put(const std::string& t,const std::string& k,const Json& v) override {
        if(failBlocks.load() && t=="mesh_blocks") return false;
        if(t=="mesh_acct" && failAcctAfter.load()>=0 && failAcctAfter.fetch_sub(1)<=0) return false;
        bytes+=v.dump().size();
        return MemoryStore::put(t,k,v);
    }
};

// counts reads and writes of result records (mesh_receipts) (section 42)
struct CountStore : MemoryStore {
    std::atomic<int> rget{0}, rput{0};
    Json get(const std::string& t,const std::string& k) override { if(t=="mesh_receipts") rget++; return MemoryStore::get(t,k); }
    bool put(const std::string& t,const std::string& k,const Json& v) override { if(t=="mesh_receipts") rput++; return MemoryStore::put(t,k,v); }
};

struct Sim {
    int n=0;
    vector<string> ids;
    vector<sign::SignKeyPair> keys;
    vector<unique_ptr<Node>> nodes;
    vector<unique_ptr<Database>> dbs;
    vector<bool> down;
    set<pair<int,int>> cut;
    vector<set<string>> seen;
    deque<Msg> q;
    int64_t now=0;
    double drop=0;
    mt19937 rng{12345};
    State genesis;
    Config base;

    bool linked(int a,int b) const {
        if(a==b) return false;
        return !cut.count(a<b?make_pair(a,b):make_pair(b,a));
    }
    void cutLink(int a,int b){ cut.insert(a<b?make_pair(a,b):make_pair(b,a)); }
    void isolate(int i){ for(int j=0;j<n;j++) if(j!=i) cutLink(i,j); }
    void heal(){ cut.clear(); }

    Config cfgFor(int i){
        Config c=base; c.id=ids[i];
        string sk=keys[i].secret_hex;
        c.sign=[sk](const string& m){ return sign::signMessage(m, sk); };
        return c;
    }
    void boot(int i){ nodes[i]=make_unique<Node>(cfgFor(i), genesis, dbs[i].get()); }

    void send(int from, const Json& m){
        seen[from].insert(crypto::sha256(m.dump()));
        for(int j=0;j<n;j++) if(j!=from && linked(from,j)) q.push_back({from,j,m,now+(lat?lat(from,j):5)});
    }
    function<void(int,const Json&)> tap;             // peeks at messages a node sends out (section 18)
    function<bool(int,int,const Json&)> filter;      // if false, that message isn't delivered (section 20)
    function<void(int,int,Json&)> mutate;            // an attacker changing contents in transit (section 31)
    function<int64_t(int,int)> lat;                  // per-link latency in ms (default 5) — distant edges (section 39)
    void collect(int i){ for(auto& m : nodes[i]->takeOutbox()){ if(tap) tap(i,m); send(i,m); } }
    void inject(int i, const Json& m){ if(nodes[i]->onMessage(m, now)) send(i,m); collect(i); }

    void step(int64_t dt=10){
        now+=dt;
        for(int i=0;i<n;i++) if(!down[i] && nodes[i]){ nodes[i]->tick(now); collect(i); }
        deque<Msg> later;
        while(!q.empty()){
            Msg x=q.front(); q.pop_front();
            if(x.at>now){ later.push_back(x); continue; }
            if(down[x.to] || !nodes[x.to] || !linked(x.from,x.to)) continue;
            if(drop>0 && uniform_real_distribution<double>(0,1)(rng)<drop) continue;
            if(filter && !filter(x.from, x.to, x.m)) continue;
            if(mutate) mutate(x.from, x.to, x.m);
            string h=crypto::sha256(x.m.dump());
            if(seen[x.to].count(h)) continue;
            seen[x.to].insert(h);
            bool rel=nodes[x.to]->onMessage(x.m, now);
            collect(x.to);
            // flooding — only messages consensus called "valid, seen for the first time", to every neighbor except the sender
            if(rel) for(int j=0;j<n;j++) if(j!=x.to && j!=x.from && linked(x.to,j)) q.push_back({x.to,j,x.m,now+(lat?lat(x.to,j):5)});
        }
        q.swap(later);
    }
    bool runUntil(int64_t max_ms, const function<bool()>& cond){
        int64_t end=now+max_ms;
        while(now<end){ step(); if(cond()) return true; }
        return cond();
    }
    void run(int64_t ms){ runUntil(ms, []{ return false; }); }

    uint64_t h(int i) const { return nodes[i]->height(); }
    bool receipt(int i, const string& id, Outcome* o=nullptr) const {
        Outcome x; bool f=nodes[i]->receipt(id,x); if(o) *o=x; return f;
    }
    bool allHave(const vector<int>& who, const string& id) const {
        for(int i : who) if(!receipt(i,id)) return false;
        return true;
    }
    bool sameState(const vector<int>& who) const {
        for(int i : who) if(nodes[i]->state().hash()!=nodes[who[0]]->state().hash()) return false;
        return true;
    }
    string proposerOf(int i, const string& cmd_id) const {
        for(uint64_t k=1;k<=h(i);k++){
            auto c=nodes[i]->cert(k);
            for(auto& x : c.block.cmds) if(x.id()==cmd_id) return c.block.proposer;
        }
        return "";
    }
    // safety — at every height, did the nodes commit only one block
    bool noFork() const {
        uint64_t mx=0; for(int i=0;i<n;i++) if(nodes[i]) mx=max(mx,h(i));
        for(uint64_t k=1;k<=mx;k++){
            string seenHash;
            for(int i=0;i<n;i++){
                if(!nodes[i] || h(i)<k) continue;
                string hh=nodes[i]->cert(k).block.hash;
                if(seenHash.empty()) seenHash=hh; else if(hh!=seenHash) return false;
            }
        }
        return true;
    }
};

static Command transfer(const string& from, const string& to, int64_t amt, uint64_t nonce, const string& sk){
    Command c; c.type="transfer"; c.signer=from; c.body=Json::object();
    c.body["from"]=from; c.body["to"]=to; c.body["amount"]=(int64_t)amt; c.body["nonce"]=(int64_t)nonce;
    c.signWith(sk); return c;
}

// ── random failure injection ──
//   A random event every second for 60 seconds: cutting, restoring and isolating links, stopping and restarting nodes (at most 1 — f=1 for n=5),
//   message loss (0–30%), transfers and same-nonce double-spend attempts. Checks for forks every 100ms, and
//   at the end revives everything and confirms convergence, a result for every request, no double spend, and totals of 0.
//   (At the design stage the same scenario was ported to JS and run with 100 seeds — four defects found there were fixed.)
static bool fuzzRun(unsigned seed, string& summary){
    Sim S; S.rng.seed(seed);
    S.ids={"hub","e1","e2","e3","e4"}; S.n=5;
    for(int i=0;i<S.n;i++){ S.keys.push_back(sign::generate()); S.dbs.push_back(make_unique<Database>(Database::memory())); }
    S.nodes.resize(S.n); S.down.assign(S.n,false); S.seen.resize(S.n);
    auto alice=sign::generate();
    State& g=S.genesis;
    g.hub_id="hub"; g.hub_key=S.keys[0].public_hex; g.last_proposer="hub";
    for(int i=0;i<S.n;i++) g.members[S.ids[i]]=S.keys[i].public_hex;
    g.params.evict_after=1000; g.params.hub_probe_every=5;   // member removal left out — pure safety and liveness only
    g.keys["alice"]=alice.public_hex;
    g.bal["alice"]["USD"]=10000000; g.bal["@bank"]["USD"]=-10000000;
    S.base.propose_timeout_ms=300; S.base.vote_timeout_ms=200; S.base.round_step_ms=100;
    S.base.idle_block_ms=500; S.base.rebroadcast_ms=200; S.base.status_ms=400;
    S.base.stall_ms=1000000000; S.base.min_block_gap_ms=30;
    S.base.max_per_signer=1000;     // alice alone sends for the whole 60 seconds — only safety is checked here (signer limit is section 14)
    for(int i=0;i<S.n;i++) S.boot(i);
    uniform_real_distribution<double> U(0,1);
    auto R=[&]{ return U(S.rng); };
    vector<Command> txs; uint64_t nonce=0; bool forked=false;
    for(int sec=0; sec<60; sec++){
        double r=R();
        if(r<0.15){ int a=(int)(R()*5), b=(int)(R()*5); if(a!=b) S.cutLink(a,b); }
        else if(r<0.25) S.heal();
        else if(r<0.32) S.isolate((int)(R()*5));
        else if(r<0.42){
            int i=(int)(R()*5); bool any=false; for(bool d : S.down) any|=d;
            if(!any){ S.down[i]=true; if(R()<0.5) S.nodes[i].reset(); }
        }
        else if(r<0.55){ for(int i=0;i<S.n;i++) if(S.down[i]){ if(!S.nodes[i]) S.boot(i); S.down[i]=false; } }
        S.drop = R()<0.3 ? R()*0.3 : 0;
        vector<int> alive; for(int i=0;i<S.n;i++) if(!S.down[i] && S.nodes[i]) alive.push_back(i);
        if(!alive.empty()){
            uint64_t k=++nonce;
            auto t=transfer("alice","bob",1+(int64_t)(R()*100),k,alice.secret_hex);
            int at=alive[(size_t)(R()*alive.size())%alive.size()]; S.nodes[at]->submit(t); S.collect(at); txs.push_back(t);
            if(R()<0.3){
                auto t2=transfer("alice","carol",1+(int64_t)(R()*100),k,alice.secret_hex);
                int at2=alive[(size_t)(R()*alive.size())%alive.size()]; S.nodes[at2]->submit(t2); S.collect(at2); txs.push_back(t2);
            }
        }
        for(int s=0;s<100;s++){ S.step(); if(s%10==0 && !S.noFork()) forked=true; }
    }
    S.heal(); S.drop=0;
    for(int i=0;i<S.n;i++){ if(!S.nodes[i]) S.boot(i); S.down[i]=false; }
    vector<int> all={0,1,2,3,4};
    bool conv=S.runUntil(30000,[&]{
        for(int i : all){ if(S.h(i)!=S.h(0) || S.nodes[i]->mempoolSize()!=0) return false; }
        return S.sameState(all);
    });
    map<int64_t,int> okBy; size_t decided=0;
    for(auto& t : txs){
        Outcome o; bool any=false;
        for(int i : all){ if(S.receipt(i,t.id(),&o)){ any=true; break; } }
        if(any) decided++;
        if(S.receipt(0,t.id(),&o) && o.ok) okBy[t.body.get_int("nonce")]++;
    }
    bool noDouble=true; for(auto&[k,v] : okBy) if(v!=1) noDouble=false;
    auto sums=S.nodes[0]->state().sums();
    bool ok = !forked && S.noFork() && conv && noDouble && sums["USD"]==0 && decided==txs.size();
    summary="height "+to_string(S.h(0))+", requests "+to_string(txs.size())+", with results "+to_string(decided)
           +", committed "+to_string(okBy.size())+(forked?", forked!":"")+(conv?"":", not converged")+(noDouble?"":", double spend!");
    return ok;
}

int main(){
    cout<<"\n╔══════════════════════════════════════════════╗\n"
        <<"║   GoldenWeb — Web consensus (simulation)     ║\n"
        <<"╚══════════════════════════════════════════════╝\n";
    if(!sign::available()){
        cout<<"\n\033[33mlibsodium not found — can't sign, skipping all tests.\033[0m\n";
        printf("║   PASS: %-3d   FAIL: %-3d                      ║\n",PASS,FAIL);
        return 0;
    }
    // safe start (votes held for 5 seconds after starting) is checked separately in section 18 — the other scenarios keep their timing assumptions
    setenv("GW_WEB_SAFE_START_MS","0",1);

    Sim S;
    S.ids={"hub","e1","e2","e3","e4"};
    S.n=(int)S.ids.size();
    for(int i=0;i<S.n;i++){
        S.keys.push_back(sign::generate());
        S.dbs.push_back(make_unique<Database>(Database::memory()));
    }
    S.nodes.resize(S.n); S.down.assign(S.n,false); S.seen.resize(S.n);
    auto alice=sign::generate(), bob=sign::generate();

    State& g=S.genesis;
    g.hub_id="hub"; g.hub_key=S.keys[0].public_hex; g.last_proposer="hub";
    for(int i=0;i<S.n;i++) g.members[S.ids[i]]=S.keys[i].public_hex;
    g.params.evict_after=12; g.params.hub_probe_every=5;
    g.keys["alice"]=alice.public_hex; g.keys["bob"]=bob.public_hex;
    g.bal["alice"]["USD"]=100000; g.bal["@bank"]["USD"]=-100000;

    S.base.propose_timeout_ms=300; S.base.vote_timeout_ms=200; S.base.round_step_ms=100;
    S.base.idle_block_ms=500; S.base.rebroadcast_ms=200; S.base.status_ms=400;
    S.base.stall_ms=3000; S.base.min_block_gap_ms=30;
    for(int i=0;i<S.n;i++) S.boot(i);
    vector<int> all={0,1,2,3,4}, edges={1,2,3,4};
    uint64_t nonce=0;

    // ═══════════════════════════════════════
    sec("1. Normal operation — the hub sets the order");
    S.run(2000);
    {
        bool eq=true; for(int i : all) if(S.h(i)!=S.h(0)) eq=false;
        CHECK(S.h(0)>0 && eq && S.sameState(all), "liveness via empty blocks — 5 nodes at the same height with the same state");
        auto t=transfer("alice","bob",1000,++nonce,alice.secret_hex);
        S.nodes[1]->submit(t); S.collect(1);
        S.runUntil(5000,[&]{ return S.allHave(all,t.id()); });
        Outcome o; S.receipt(3,t.id(),&o);
        CHECK(S.allHave(all,t.id()) && o.ok && S.sameState(all), "a transfer that came in at edge e1 commits on every node");
        CHECK(S.proposerOf(0,t.id())=="hub", "the hub made that block");
    }

    // ═══════════════════════════════════════
    sec("2. The hub dies — nodes carry on committing by 2/3 agreement");
    {
        S.down[0]=true;
        auto t=transfer("alice","bob",500,++nonce,alice.secret_hex);
        S.nodes[2]->submit(t); S.collect(2);
        S.runUntil(10000,[&]{ return S.allHave(edges,t.id()); });
        Outcome o; S.receipt(1,t.id(),&o);
        CHECK(S.allHave(edges,t.id()) && o.ok, "4 edges commit without the hub (quorum 4/5)");
        CHECK(S.proposerOf(1,t.id())!="hub" && !S.proposerOf(1,t.id()).empty(), "an edge proposed that block");
        CHECK(S.sameState(edges), "the 4 edges have the same state");
    }

    // ═══════════════════════════════════════
    sec("3. The hub returns — catches up and leads again");
    {
        S.down[0]=false;
        S.runUntil(8000,[&]{ return S.h(0)==S.h(1); });
        CHECK(S.h(0)==S.h(1) && S.sameState(all), "the hub caught up with signed commit certificates");
        uint64_t back=S.h(0);
        auto t=transfer("alice","bob",100,++nonce,alice.secret_hex);
        S.nodes[3]->submit(t); S.collect(3);
        bool led=S.runUntil(15000,[&]{
            for(uint64_t k=back+1;k<=S.h(1);k++) if(S.nodes[1]->cert(k).block.proposer=="hub") return true;
            return false;
        });
        CHECK(led && S.allHave(all,t.id()), "the hub makes blocks again (hub-first restored)");
    }

    // ═══════════════════════════════════════
    sec("3b. The hub is cut off long enough to be expelled, then comes back");
    {
        S.down[0]=true;
        S.runUntil(30000,[&]{ return !S.nodes[1]->state().isMember("hub"); });
        CHECK(!S.nodes[1]->state().isMember("hub"), "when the hub is cut off for more than evict_after, edges remove it from the members (commits continue meanwhile)");
        S.down[0]=false;
        int64_t lastTry=-1000000000;
        string hsk=S.keys[0].secret_hex, hpk=S.keys[0].public_hex;
        auto rejoin=[&]{                       // same as the hub server's rejoin loop
            if(S.nodes[0]->state().isMember("hub") || S.now-lastTry<1500) return;
            lastTry=S.now;
            Command c; c.type="add_member"; c.signer="hub"; c.body=Json::object();
            c.body["id"]="hub"; c.body["pubkey"]=hpk; c.body["ref"]="rejoin:"+to_string(S.now);
            c.signWith(hsk);
            S.nodes[0]->submit(c); S.collect(0);
        };
        uint64_t back=S.h(1);
        bool ok=S.runUntil(30000,[&]{
            rejoin();
            if(!S.nodes[1]->state().isMember("hub")) return false;
            for(uint64_t k=back+1;k<=S.h(1);k++) if(S.nodes[1]->cert(k).block.proposer=="hub") return true;
            return false;
        });
        CHECK(ok && S.sameState(all), "the returning hub rejoins on its own and leads blocks again");
    }

    // ═══════════════════════════════════════
    sec("4. Double spend — two transfers with the same nonce sent to different nodes at once");
    {
        uint64_t k=++nonce;
        auto a=transfer("alice","bob",100,k,alice.secret_hex);
        auto b=transfer("alice","carol",100,k,alice.secret_hex);
        S.nodes[1]->submit(a); S.collect(1);
        S.nodes[4]->submit(b); S.collect(4);
        S.runUntil(10000,[&]{ return S.allHave(all,a.id()) && S.allHave(all,b.id()); });
        Outcome oa, ob; S.receipt(0,a.id(),&oa); S.receipt(0,b.id(),&ob);
        CHECK(oa.ok!=ob.ok && (oa.ok?ob:oa).error=="DROPPED_BAD_NONCE",
              "exactly one succeeds ("+string(oa.ok?"bob":"carol")+"), the loser is DROPPED_BAD_NONCE");
        CHECK(S.sameState(all), "every node reaches the same conclusion (same state hash)");
    }

    // ═══════════════════════════════════════
    sec("5. Edges can't forge user transfers");
    {
        auto f=transfer("alice","e1",10,++nonce,S.keys[1].secret_hex);   // pretending to be alice with e1's key
        string why=S.nodes[1]->submit(f); S.collect(1);
        CHECK(why=="BAD_USER_SIGNATURE", "a forged signature is refused by the mempool");
        S.run(1500);
        bool any=false; for(int i : all) if(S.receipt(i,f.id())) any=true;
        CHECK(!any, "not committed on any node");
        nonce--;                                  // wasn't used, so roll it back
    }

    // ═══════════════════════════════════════
    sec("6. Web — around a cut direct link");
    {
        S.cutLink(1,0); S.cutLink(1,2); S.cutLink(1,3);   // e1 is connected only to e4
        auto t=transfer("alice","bob",10,++nonce,alice.secret_hex);
        S.nodes[1]->submit(t); S.collect(1);
        S.runUntil(10000,[&]{ return S.allHave(all,t.id()); });
        CHECK(S.allHave(all,t.id()) && S.sameState(all), "delivered and committed via e1 → e4 → the rest, and e1 gets the result too");
        S.heal();
    }

    // ═══════════════════════════════════════
    sec("7. Network split — the larger side proceeds, the smaller side holds requests and rejoins");
    {
        S.isolate(4);
        auto t=transfer("alice","bob",10,++nonce,alice.secret_hex);
        S.nodes[0]->submit(t); S.collect(0);
        vector<int> major={0,1,2,3};
        S.runUntil(10000,[&]{ return S.allHave(major,t.id()); });
        CHECK(S.allHave(major,t.id()), "the 4/5 side keeps committing");
        CHECK(S.h(4)<S.h(0), "isolated e4 doesn't commit (stops so it can't fork)");
        auto t2=transfer("alice","bob",10,++nonce,alice.secret_hex);
        S.nodes[4]->submit(t2); S.collect(4);
        S.run(1000);
        CHECK(S.nodes[4]->mempoolSize()>0 && !S.receipt(4,t2.id()), "requests that came in at e4 are held, not dropped");
        S.heal();
        S.runUntil(15000,[&]{ return S.h(4)==S.h(0) && S.allHave(all,t2.id()); });
        CHECK(S.allHave(all,t2.id()), "once rejoined, e4's held request spreads and commits");
        CHECK(S.h(4)==S.h(0) && S.sameState(all), "e4 catches up with certificates and its state matches");
    }

    // ═══════════════════════════════════════
    sec("8. 20% message loss");
    {
        S.drop=0.2;
        vector<Command> ts;
        for(int i=0;i<3;i++){ ts.push_back(transfer("alice","bob",5,++nonce,alice.secret_hex)); S.nodes[1+i]->submit(ts.back()); S.collect(1+i); }
        bool ok=S.runUntil(30000,[&]{ for(auto& t : ts) if(!S.allHave(all,t.id())) return false; return true; });
        S.drop=0;
        CHECK(ok, "resends and multiple paths commit all three on every node");
    }

    // ═══════════════════════════════════════
    sec("9. Restart — picking up from the store");
    {
        S.nodes[2].reset(); S.down[2]=true;
        S.run(1500);
        S.boot(2); S.down[2]=false;
        S.runUntil(10000,[&]{ return S.h(2)==S.h(0); });
        CHECK(S.h(2)==S.h(0), "restarted e2 caught up");
        CHECK(S.sameState(all), "states match");
    }

    // ═══════════════════════════════════════
    sec("10. Nodes disappear one at a time — removed from the members as it keeps going");
    {
        S.down[4]=true;
        S.runUntil(30000,[&]{ return !S.nodes[0]->state().isMember("e4"); });
        CHECK(!S.nodes[0]->state().isMember("e4") && S.nodes[0]->state().members.size()==4, "e4 removed — 4 members");
        uint64_t h1=S.h(0); S.run(3000);
        CHECK(S.h(0)>h1, "keeps committing with 4 members");
        S.down[3]=true;
        S.runUntil(30000,[&]{ return !S.nodes[0]->state().isMember("e3"); });
        CHECK(S.nodes[0]->state().members.size()==3, "e3 removed — 3 members (hub, e1, e2)");
        S.down[2]=true;                                           // only 2 of 3 left — quorum of 3 impossible
        S.run(1000);
        uint64_t stuck=S.h(0); S.run(3000);
        CHECK(S.h(0)==stuck, "when the quorum collapses it stops (choosing not to fork)");
        // hub-signed emergency reconfiguration — with the remaining hub and e1
        std::map<std::string,std::string> mem={{"hub",S.keys[0].public_hex},{"e1",S.keys[1].public_hex}};
        string hsk=S.keys[0].secret_hex;
        auto m=Node::makeReconfig(S.h(0), S.nodes[0]->state().root(), mem,
                                  [hsk](const string& x){ return sign::signMessage(x,hsk); });
        S.inject(0,m);
        S.runUntil(10000,[&]{ return S.h(0)>stuck && S.h(1)==S.h(0); });
        CHECK(S.h(0)>stuck && S.h(1)==S.h(0), "after hub-signed reconfiguration, hub and e1 keep committing together");
    }

    // ═══════════════════════════════════════
    sec("11. Ledger invariants · GOLD trade burn");
    {
        Command mint; mint.type="mint_gold"; mint.signer="hub"; mint.body=Json::object();
        mint.body["account"]="alice"; mint.body["amount"]=(int64_t)100000; mint.body["ref"]="MINT-1";
        mint.signWith(S.keys[0].secret_hex);
        S.nodes[1]->submit(mint); S.collect(1);
        S.runUntil(10000,[&]{ return S.allHave({0,1},mint.id()); });
        auto& st=S.nodes[1]->state();
        CHECK(st.balance("alice","GOLD")==99000 && st.gold_burned==1000, "of 100000 issued, 1% burns on receipt → 99000");
        auto sums=st.sums();
        CHECK(sums["USD"]==0 && sums["GOLD"]==0, "total per asset is 0 (double-entry)");
    }

    // ═══════════════════════════════════════
    sec("11b. State root · light proofs — checking a balance without the ledger, without trusting nodes");
    {
        // is the incrementally maintained root the same as one rebuilt from scratch (even after restarts and hundreds of blocks)
        bool same=true;
        for(int i : {0,1}){
            const State& st=S.nodes[i]->state();
            if(st.root()!=State::fromJson(st.toJson()).root()) same=false;
            uint64_t hh=S.h(i);
            if(hh>=2 && S.nodes[i]->hasCert(hh) && S.nodes[i]->cert(hh).block.app_hash.size()!=64) same=false;
        }
        CHECK(same, "incremental state root == fully recomputed root, app_hash on every block");

        // proof from e1, next-height certificate from the hub — two different nodes
        State snap=S.nodes[1]->state();
        Json proof=snap.proveAccount("alice");
        Json none=snap.proveAccount("nobody");
        uint64_t ph=snap.height;
        S.runUntil(10000,[&]{ return S.h(0)>=ph+1; });
        Cert c=S.nodes[0]->cert(ph+1);
        std::map<string,string> trusted=snap.members;
        string w1, w2;
        bool ok1=verifyLightProof(proof, c, &trusted, w1);
        bool ok2=verifyLightProof(none, c, &trusted, w2);
        bool gold=proof.obj.at("acct").obj.at("value").obj.at("bal").get_int("GOLD")==99000;
        bool absent=none.obj.at("acct").obj.at("value").type==Json::NUL;
        CHECK(ok1 && gold && ok2 && absent, "proof of alice GOLD 99000 + proof of absence for a missing account verified with a certificate ("+w1+w2+")");

        // tampering — inflating the balance, attaching another account name, or using an unknown committee as the anchor fails
        Json fake=proof; fake.obj["acct"].obj["value"].obj["bal"].obj["GOLD"]=(int64_t)99999999;
        Json renamed=proof; renamed["account"]="bob";
        std::map<string,string> strangers; for(int i=0;i<3;i++) strangers["x"+to_string(i)]=sign::generate().public_hex;
        Cert other=S.nodes[0]->cert(ph);                      // a certificate for another height
        string a,b2,cc,d;
        bool r1=verifyLightProof(fake, c, &trusted, a);
        bool r2=verifyLightProof(renamed, c, &trusted, b2);
        bool r3=verifyLightProof(proof, c, &strangers, cc);
        bool r4=verifyLightProof(proof, other, &trusted, d);
        CHECK(!r1 && !r2 && !r3 && !r4, "tampered proofs refused ("+a+", "+b2+", "+cc+", "+d+")");

        // is it the proof for the account asked about — offering alice's **valid** proof as the answer about bob must be refused.
        //   (The proof itself is flawless, so verifyLightProof passes it. The wallet uses verifyLightProofFor)
        string e1, e2, e3;
        bool asIs =verifyLightProof(proof, c, &trusted, e1);
        bool forBob=verifyLightProofFor("bob", proof, c, &trusted, e2);
        bool forAlice=verifyLightProofFor("alice", proof, c, &trusted, e3);
        CHECK(asIs && !forBob && e2=="PROOF_FOR_ANOTHER_ACCOUNT" && forAlice,
              "answering with another account's valid proof is refused ("+e2+"), passes for the account asked about");
    }

    // ═══════════════════════════════════════
    sec("12. Safety — no fork throughout");
    CHECK(S.noFork(), "at every height every node committed the same block");
    {
        bool none=true; for(int i : all) if(S.nodes[i] && !S.nodes[i]->equivocators().empty()) none=false;
        CHECK(none, "no node double-voted");
    }

    // ═══════════════════════════════════════
    sec("13. Random failure injection — cuts, isolation, stops, restarts, loss, double spends");
    for(unsigned s : {101u, 202u, 303u, 404u, 505u}){
        string sum;
        bool ok=fuzzRun(s, sum);
        CHECK(ok, "seed "+to_string(s)+": no fork or double spend, converges after recovery, every request has a result ("+sum+")");
    }

    // ═══════════════════════════════════════
    sec("14. Mempool defense — one user can't block everyone · deadline for unexecutable commands");
    {
        // leave alice's next nonce empty (no cur+1) and send only later ones → none of them can execute
        uint64_t cur=0; { auto& ns=S.nodes[1]->state().nonces; auto it=ns.find("alice"); if(it!=ns.end()) cur=it->second; }
        auto far=transfer("alice","bob",1,cur+65,alice.secret_hex);
        string wFar=S.nodes[1]->submit(far);
        int accepted=0;
        for(uint64_t k=cur+2;k<=cur+64;k++) if(S.nodes[1]->submit(transfer("alice","bob",1,k,alice.secret_hex)).empty()) accepted++;
        if(S.nodes[1]->submit(transfer("alice","bob",2,cur+2,alice.secret_hex)).empty()) accepted++;   // same nonce, different command
        string wMany=S.nodes[1]->submit(transfer("alice","bob",3,cur+2,alice.secret_hex));
        CHECK(wFar=="NONCE_TOO_FAR" && accepted==64 && wMany=="TOO_MANY_PENDING",
              "far nonce refused ("+wFar+"), up to 64 per signer ("+to_string(accepted)+"), the 65th refused ("+wMany+")");

        // what couldn't execute for 10 minutes (simulated time) leaves as DROPPED_EXPIRED, and is accepted again if the user resubmits directly
        auto probe=transfer("alice","bob",1,cur+2,alice.secret_hex);
        S.collect(1);
        S.run(Config{}.mempool_ttl_ms+5000);
        Outcome o; bool got=S.receipt(1,probe.id(),&o);
        size_t left=S.nodes[1]->mempoolSize();
        string again=S.nodes[1]->submit(probe);
        CHECK(got && o.error=="DROPPED_EXPIRED" && left==0 && again.empty(),
              "deadline expired → DROPPED_EXPIRED, mempool emptied ("+to_string(left)+"), direct resubmission accepted");
    }

    // ═══════════════════════════════════════
    sec("15. Unauthenticated catch-up entrance — garbage certificates · request amplification");
    {
        // 100 forged certificates for later heights (full of forged signatures) + forged certificates for the current height — neither held nor committed
        uint64_t h0=S.h(0);
        auto evil=sign::generate();
        for(int i=1;i<=100;i++){
            Cert c; c.block.height=h0+(uint64_t)(i==100?1:i); c.block.prev=string(64,'a'); c.block.proposer="hub";
            c.block.app_hash=string(64,'b'); c.block.ts=i; c.block.hash=c.block.computeHash();
            for(auto& id : {"hub","e1","e2","e3"}){
                Vote v; v.type=PRECOMMIT; v.height=c.block.height; v.block=c.block.hash; v.voter=id;
                v.sig=sign::signMessage(v.msg(), evil.secret_hex); c.precommits.push_back(v);
            }
            Json m=Json::object(); m["t"]="cert"; m["c"]=c.toJson();
            S.inject(0, m);
        }
        size_t buffered=S.nodes[0]->futureCerts();
        uint64_t before=S.h(0);
        S.run(3000);
        S.runUntil(5000,[&]{ return S.h(1)==S.h(0); });
        CHECK(buffered==0 && S.h(0)>before && S.h(1)==S.h(0) && S.noFork(),
              "100 forged certificates — "+to_string(buffered)+" held, commits continue, no fork");

        // the same sync_req 1000 times with only at changed — the number of certificates answered stays within the token limit
        S.collect(0);
        size_t certs=0;
        for(int i=0;i<1000;i++){
            Json m=Json::object(); m["t"]="sync_req"; m["from"]=(int64_t)1; m["by"]="x"; m["at"]=(int64_t)i;
            S.nodes[0]->onMessage(m, S.now);
            for(auto& o : S.nodes[0]->takeOutbox()) if(o.get_str("t")=="cert") certs++;
        }
        CHECK(certs>0 && certs<=(size_t)(Config{}.sync_certs_per_s*2+20),
              "sync_req 1000 times (up to 20 each = 20,000) → actually answered "+to_string(certs)+" certificates");
        S.run(2000);                                  // dropped votes etc. are filled in by resends

        // what's asked again or resubmitted must differ in bytes — the transport layer passes identical bytes only once.
        //   (Two defects measured in the JS simulator: stalling because a catch-up answer dropped as out of range couldn't be received again,
        //    and resubmission after expiry never reaching the proposer)
        auto ask=[&](int64_t at){
            Json m=Json::object(); m["t"]="sync_req"; m["from"]=(int64_t)1; m["by"]="lagger"; m["at"]=at;
            S.nodes[0]->onMessage(m, S.now);
            string out; for(auto& o : S.nodes[0]->takeOutbox()) if(o.get_str("t")=="cert") out+=o.dump();
            return out;
        };
        string r1=ask(9000001), r2=ask(9000002);
        uint64_t an=0; { auto& ns=S.nodes[0]->state().nonces; auto it=ns.find("alice"); if(it!=ns.end()) an=it->second; }
        auto again=transfer("alice","bob",1,an+3,alice.secret_hex);
        auto txOut=[&]{ string out; for(auto& o : S.nodes[0]->takeOutbox()) if(o.get_str("t")=="tx") out+=o.dump(); return out; };
        S.collect(0);
        S.nodes[0]->submit(again); string t1=txOut();
        S.run(50); S.collect(0);
        S.nodes[0]->submit(again); string t2=txOut();
        CHECK(!r1.empty() && !r2.empty() && r1!=r2 && !t1.empty() && !t2.empty() && t1!=t2,
              "resending the same catch-up request or the same command gives answer/propagation messages with different bytes (not swallowed by dedup)");
    }

    // ═══════════════════════════════════════
    sec("16. Double-vote evidence — a betraying member is removed from the ledger and can't come back");
    {
        // (current committee: hub · e1)
        auto mkVote=[&](const string& voter, const string& sk, uint64_t h, int r, char blk){
            Vote v; v.type=PREVOTE; v.height=h; v.round=r; v.block=string(64,blk); v.voter=voter;
            v.sig=sign::signMessage(v.msg(), sk); return v;
        };
        // forged evidence — "two votes by e1" signed with a different key are refused
        auto evil=sign::generate();
        Command fake; fake.type="evidence"; fake.body=Json::object();
        fake.body["a"]=mkVote("e1",evil.secret_hex,S.h(0),0,'c').toJson();
        fake.body["b"]=mkVote("e1",evil.secret_hex,S.h(0),0,'d').toJson();
        string wFake=S.nodes[0]->submit(fake);

        // a real double vote — two different votes in the same slot with e1's key
        uint64_t H=S.h(0)+1; int r=S.nodes[0]->round();
        for(char blk : {'c','d'}){
            Json m=Json::object(); m["t"]="vote"; m["v"]=mkVote("e1",S.keys[1].secret_hex,H,r,blk).toJson();
            S.inject(0, m);
        }
        string e1pk=S.keys[1].public_hex;
        S.runUntil(20000,[&]{ return !S.nodes[0]->state().isMember("e1") && !S.nodes[1]->state().isMember("e1"); });
        uint64_t hb=S.h(0); S.run(3000);
        bool out = !S.nodes[0]->state().isMember("e1") && S.nodes[0]->state().banned.count(e1pk)
                && S.nodes[1]->state().banned.count(e1pk) && S.h(0)>hb && S.noFork();
        CHECK(wFake=="BAD_SIGNATURE" && out,
              "forged evidence refused ("+wFake+"), real evidence removes e1 and bans its key → the hub keeps committing alone ("
              +to_string(S.nodes[0]->state().members.size())+")");

        // the hub can't readmit a banned key either
        Command add; add.type="add_member"; add.signer="hub"; add.body=Json::object();
        add.body["id"]="e1"; add.body["pubkey"]=e1pk; add.body["ref"]="readd:"+to_string(S.now);
        add.signWith(S.keys[0].secret_hex);
        string wAdd=S.nodes[0]->submit(add);
        CHECK(wAdd=="BANNED" && !S.nodes[0]->state().isMember("e1"), "rejoining with a banned key refused ("+wAdd+")");

        // banning only the key would let that edge make a new consensus key and come right back (the join API authenticates edges by API key).
        //   The identity must be banned too, and only the hub operator's pardon lifts it. The hub can't pardon itself.
        auto nk=sign::generate();
        auto hubC=[&](const string& type, const string& id, const string& pub, const string& ref){
            Command c; c.type=type; c.signer="hub"; c.body=Json::object(); c.body["id"]=id;
            if(!pub.empty()) c.body["pubkey"]=pub;
            c.body["ref"]=ref; c.signWith(S.keys[0].secret_hex); return c;
        };
        string wNew=S.nodes[0]->submit(hubC("add_member","e1",nk.public_hex,"readd2:"+to_string(S.now)));
        string wHub=S.nodes[0]->state().check(hubC("pardon","hub","","ph"), S.h(0)+1).error;
        Command par=hubC("pardon","e1","","pardon:"+to_string(S.now));
        S.nodes[0]->submit(par); S.collect(0);
        S.runUntil(10000,[&]{ return S.receipt(0, par.id()); });
        Outcome po; S.receipt(0, par.id(), &po);
        const State& s0=S.nodes[0]->state();
        bool newOk=s0.check(hubC("add_member","e1",nk.public_hex,"readd3"), S.h(0)+1).ok;      // the new key is accepted now
        string wOld=s0.check(hubC("add_member","e1",e1pk,"readd4"), S.h(0)+1).error;            // the old key stays banned
        CHECK(wNew=="BANNED" && wHub=="BAD_ARGS" && po.ok && newOk && wOld=="BANNED",
              "same identity rejoining with a new key "+wNew+" · hub pardoning itself "+wHub+" → once the operator pardons e1 the new key is accepted, the old key is still "+wOld);

        // v173: removing a member — the operator removes a cut-off edge from the committee (hub signature, not the hub itself, ref once). Not a ban; it can rejoin with the same key.
        {
            auto hk2=sign::generate(), k2=sign::generate(), k3=sign::generate(), other=sign::generate();
            State t; t.hub_id="hub"; t.hub_key=hk2.public_hex;
            t.members["hub"]=hk2.public_hex; t.members["e2"]=k2.public_hex; t.members["e3"]=k3.public_hex;
            auto rm=[&](const string& id, const string& ref, const string& sk){
                Command c; c.type="remove_member"; c.signer="hub"; c.body=Json::object(); c.body["id"]=id; c.body["ref"]=ref;
                c.signWith(sk); return c;
            };
            string forged=t.check(rm("e2","r1",other.secret_hex), 10).error;
            string self=t.check(rm("hub","r2",hk2.secret_hex), 10).error;
            string stranger=t.check(rm("zz","r3",hk2.secret_hex), 10).error;
            Outcome o=t.apply(rm("e2","r4",hk2.secret_hex), 10);
            string again=t.check(rm("e2","r5",hk2.secret_hex), 11).error;
            string replay=t.check(rm("e3","r4",hk2.secret_hex), 11).error;
            Command back; back.type="add_member"; back.signer="hub"; back.body=Json::object(); back.body["id"]="e2";
            back.body["pubkey"]=k2.public_hex; back.body["ref"]="r6"; back.signWith(hk2.secret_hex);
            bool rejoin=t.check(back, 11).ok;
            CHECK(forged=="BAD_HUB_SIGNATURE" && self=="BAD_ARGS" && stranger=="NOT_A_MEMBER" && o.ok && !t.isMember("e2") && t.isMember("e3")
                  && again=="NOT_A_MEMBER" && replay=="DUPLICATE_REF" && rejoin,
                  "\033[1mremove member (remove_member)\033[0m — hub signature only, hub itself and non-members refused, ref reuse refused, rejoining with the same key after removal works ("
                  +forged+"/"+self+"/"+stranger+"/"+again+"/"+replay+")");
        }
    }

    // ═══════════════════════════════════════
    sec("17. Signing fence — multiple hub processes (HA) don't double-vote with the same key");
    {
        // (1) lease fence: the next owner gets it only after the previous owner's "certain window" ends — no overlap
        Database ldb=Database::memory();
        LeaderLease A, B;
        A.attach(&ldb, "web-signer", 400); B.attach(&ldb, "web-signer", 400);
        bool a0=A.tick(), b0=B.tick();
        bool overlap=false, bGot=false; int64_t t0=crypto::now_ms();
        while(crypto::now_ms()-t0<1500 && !bGot){              // A doesn't renew (a stopped process)
            bGot=B.tick();
            if(bGot && A.validFor(130)) overlap=true;
            this_thread::sleep_for(chrono::milliseconds(10));
        }
        // the side taking over waits one more ttl — so they don't overlap even if wall clocks differ (even if the previous owner's clock is slow).
        //   A lease **released** by a clean shutdown needs no wait.
        bool bGraceAtFirst = bGot && B.inGrace() && !B.validFor(130);
        bool bValidLater=false; int64_t t1=crypto::now_ms();
        while(crypto::now_ms()-t1<2000 && !bValidLater){
            B.tick(); bValidLater=B.validFor(130);
            this_thread::sleep_for(chrono::milliseconds(20));
        }
        LeaderLease C1, C2;
        C1.attach(&ldb, "web-signer-2", 400); C2.attach(&ldb, "web-signer-2", 400);
        bool c1=C1.tick(), c1Valid=C1.validFor(130);          // a newly created lease — no wait
        C1.release();
        bool c2=C2.tick(), c2Valid=C2.validFor(130);          // took a released lease — no wait
        CHECK(bGraceAtFirst && bValidLater && c1 && c1Valid && !C1.validFor(130) && c2 && c2Valid,
              "not valid right after taking over (waiting), valid after one ttl · a released lease is valid immediately");

        // runtime latch: once outside the fence, this instance never moves again even if the lease is regained
        auto kp=sign::generate();
        State g1; g1.hub_id="hub"; g1.hub_key=kp.public_hex; g1.members["hub"]=kp.public_hex; g1.last_proposer="hub";
        g1.keys["alice"]=alice.public_hex; g1.bal["alice"]["USD"]=1000; g1.bal["@bank"]["USD"]=-1000;
        Database rdb=Database::memory();
        bool allow=true;
        Config rc; rc.id="hub"; string ksk=kp.secret_hex;
        rc.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };
        WebRuntime::Options wo; wo.may_act=[&allow]{ return allow; };
        WebRuntime rt(rc, g1, &rdb, wo);
        string s1=rt.submit(transfer("alice","bob",1,1,alice.secret_hex));
        allow=false; string s2=rt.submit(transfer("alice","bob",2,1,alice.secret_hex));
        allow=true;  string s3=rt.submit(transfer("alice","bob",3,1,alice.secret_hex));
        CHECK(a0 && !b0 && bGot && !overlap && s1.empty() && s2=="HALTED" && s3=="HALTED",
              "no lease overlap (A's fence already closed when B gets it), runtime stopped permanently after leaving the fence ("+s2+"/"+s3+")");

        // (2) while the signer refuses, the node neither casts votes or proposals nor leaves a signing record (WAL)
        //     that instance is discarded, and the side that got the lease builds **a fresh one from the same store** (same as server3's takeover)
        Database ndb=Database::memory();
        Config nc; nc.id="hub"; nc.idle_block_ms=50; nc.min_block_gap_ms=10; nc.propose_timeout_ms=100; nc.vote_timeout_ms=100;
        Config fenced=nc; fenced.sign=[](const string&){ return string(); };
        size_t signedOut=0; int64_t t=0; uint64_t hFenced=0;
        {
            Node old(fenced, g1, &ndb);
            for(int i=0;i<200;i++){ t+=20; old.tick(t);
                for(auto& o : old.takeOutbox()){ string ty=o.get_str("t"); if(ty=="vote"||ty=="proposal") signedOut++; } }
            hFenced=old.height();
        }
        auto wal=ndb.get("mesh","wal");
        bool walClean = wal.type!=Json::OBJ || !wal.has("signed") || wal.obj.at("signed").obj.empty();
        Config live=nc; live.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };
        Node fresh(live, g1, &ndb);
        for(int i=0;i<400 && fresh.height()<3;i++){ t+=20; fresh.tick(t); fresh.takeOutbox(); }
        CHECK(signedOut==0 && walClean && hFenced==0 && fresh.height()>=3,
              "while refusing: 0 votes and proposals, no WAL signing record, 0 commits → a node rebuilt from the same store carries on committing (height "
              +to_string(fresh.height())+")");
    }

    // ═══════════════════════════════════════
    sec("18. Safe start — an honest node returning after losing its store doesn't get itself banned");
    {
        // hub + 3 edges. e3 loses its whole store and comes back **with the same key** (like a hub DB loss or restoring an old backup).
        //   Without safe start it votes again from height 1 — clashing with its own vote left in an old block's last_commit, which becomes evidence.
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.params.hub_probe_every=5;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.runUntil(20000,[&]{ return T.h(0)>=8 && T.h(3)==T.h(0); });

        T.down[3]=true; T.nodes[3].reset();
        T.dbs[3]=make_unique<Database>(Database::memory());      // store lost — WAL, state and blocks all gone
        T.seen[3].clear();
        T.run(1000);
        uint64_t headAtBoot=T.h(0);
        size_t staleVotes=0;
        T.tap=[&](int from, const Json& m){
            if(from==3 && m.get_str("t")=="vote" && (uint64_t)m.obj.at("v").get_int("height")<=headAtBoot) staleVotes++;
            if(from==3 && m.get_str("t")=="proposal" && (uint64_t)m.obj.at("p").get_int("height")<=headAtBoot) staleVotes++;
        };
        T.base.safe_start_ms=5000; T.boot(3); T.base.safe_start_ms=0;
        T.down[3]=false;
        bool guardedAtStart=false;
        T.runUntil(30000,[&]{
            if(T.h(3)<headAtBoot && T.nodes[3]->safeStartGuard()) guardedAtStart=true;
            return T.h(3)>=T.h(0) && T.h(3)>headAtBoot && !T.nodes[3]->safeStartGuard();
        });
        // after catching up it votes again — e3's votes appear in later blocks' last_commit
        bool votesAgain=T.runUntil(20000,[&]{
            Cert head=T.nodes[0]->cert(T.h(0));                  // don't iterate a temporary's members directly
            for(auto& v : head.block.last_commit) if(v.voter=="e3") return true;
            return false;
        });
        const State& ts=T.nodes[0]->state();
        CHECK(guardedAtStart && staleVotes==0 && ts.isMember("e3") && ts.banned.empty() && votesAgain && T.noFork(),
              "votes and proposals at old heights while catching up: "+to_string(staleVotes)+", no ban, votes again after reaching the front");

        // an unauthenticated fake "network ahead" signal can't hold safe start — only signed traces count
        auto kp=sign::generate(); string ksk=kp.secret_hex;
        State g1; g1.hub_id="hub"; g1.hub_key=kp.public_hex; g1.members["hub"]=kp.public_hex; g1.last_proposer="hub";
        Database sdb=Database::memory();
        Config sc; sc.id="hub"; sc.idle_block_ms=50; sc.min_block_gap_ms=10; sc.propose_timeout_ms=100; sc.vote_timeout_ms=100;
        sc.safe_start_ms=300;
        sc.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };
        Node solo(sc, g1, &sdb);
        auto evil=sign::generate();
        int64_t t=0; uint64_t hEarly=0; bool gEarly=false;
        for(int i=0;i<200;i++){
            t+=20; solo.tick(t);
            Json st=Json::object(); st["t"]="status"; st["height"]=(int64_t)999999; st["from"]="x"; st["at"]=(int64_t)t;
            solo.onMessage(st, t);
            Cert c; c.block.height=solo.height()+5; c.block.prev=string(64,'a'); c.block.proposer="hub";
            c.block.app_hash=string(64,'b'); c.block.ts=t; c.block.hash=c.block.computeHash();
            Vote v; v.type=PRECOMMIT; v.height=c.block.height; v.block=c.block.hash; v.voter="hub";
            v.sig=sign::signMessage(v.msg(), evil.secret_hex); c.precommits.push_back(v);
            Json cm=Json::object(); cm["t"]="cert"; cm["c"]=c.toJson(); solo.onMessage(cm, t);
            solo.takeOutbox();
            if(t==200){ hEarly=solo.height(); gEarly=solo.safeStartGuard(); }
        }
        CHECK(gEarly && hEarly==0 && !solo.safeStartGuard() && solo.height()>=3,
              "held right after starting (height 0) → released and committing even as fake status and forged certificates keep coming (height "+to_string(solo.height())+")");
    }

    // ═══════════════════════════════════════
    sec("19. Double proposals — an honest proposer that proposed, died and came back · a lying proposer");
    {
        vector<sign::SignKeyPair> ks; for(int i=0;i<4;i++) ks.push_back(sign::generate());
        vector<string> ids={"hub","e1","e2","e3"};
        State g4; g4.hub_id="hub"; g4.hub_key=ks[0].public_hex; g4.last_proposer="hub";
        for(int i=0;i<4;i++) g4.members[ids[i]]=ks[i].public_hex;
        Config b4; b4.propose_timeout_ms=300; b4.vote_timeout_ms=200; b4.idle_block_ms=50; b4.min_block_gap_ms=10;
        b4.rebroadcast_ms=1000000000; b4.status_ms=1000000000;
        auto cfgOf=[&](int i){ Config c=b4; c.id=ids[i]; string sk=ks[i].secret_hex; c.sign=[sk](const string& m){ return sign::signMessage(m, sk); }; return c; };
        // take out the first proposal at height 1, round 0 (alone it can't fill the quorum of 3, so it doesn't commit)
        auto firstProposal=[&](Node& nd, int64_t t0, Json& out){
            int64_t t=t0;
            for(int i=0;i<20;i++){ t+=20; nd.tick(t);
                for(auto& o : nd.takeOutbox())
                    if(o.get_str("t")=="proposal" && !o.has("rb") && o.obj.at("p").get_int("height")==1 && o.obj.at("p").get_int("round")==0){ out=o; return true; } }
            return false;
        };
        // (1) restart from the same store after signing a proposal and dying — doesn't propose again in the same slot
        Database pdb=Database::memory();
        Json p1, p2; bool got1=false, got2=false;
        { Node hub1(cfgOf(0), g4, &pdb); got1=firstProposal(hub1, 0, p1); }
        { Node hub2(cfgOf(0), g4, &pdb); got2=firstProposal(hub2, 1000, p2); }
        CHECK(got1 && !got2, "a proposer that proposed, died and restarted doesn't propose again at the same height and round (WAL)");

        // (2) a lying proposer — signs two different blocks. A node that sees it builds evidence and the state machine accepts it
        auto mkP=[&](int64_t ts, const string& sk){
            Block b; b.height=1; b.prev=g4.last_hash; b.proposer="hub"; b.ts=ts; b.app_hash=g4.root(); b.hash=b.computeHash();
            Proposal p; p.height=1; p.round=0; p.pol_round=-1; p.block=b; p.proposer="hub"; p.sig=sign::signMessage(p.msg(), sk);
            Json m=Json::object(); m["t"]="proposal"; m["p"]=p.toJson(); m["pol"]=Json::array(); return m;
        };
        Database odb=Database::memory();
        Node obs(cfgOf(1), g4, &odb); obs.tick(10); obs.takeOutbox();
        Command ev; bool haveEv=false;
        for(auto& m : {mkP(1,ks[0].secret_hex), mkP(2,ks[0].secret_hex)}){
            obs.onMessage(m, 20);
            for(auto& o : obs.takeOutbox()) if(o.get_str("t")=="tx" && o.obj.at("cmd").get_str("type")=="evidence"){ ev=Command::fromJson(o.obj.at("cmd")); haveEv=true; }
        }
        State st2=g4; Outcome ap; if(haveEv) ap=st2.apply(ev, 1);
        // forgery — evidence with the second signature swapped for a different key is refused
        Command forged=ev; string wForged="-";
        if(haveEv){
            auto evil=sign::generate(); const Json& y=forged.body.obj.at("b");
            string sig=sign::signMessage(proposalMsg(1,0,-1,y.get_str("hash"),"hub"), evil.secret_hex);
            forged.body.obj["b"].obj["sig"]=sig;
            wForged=g4.check(forged, 1).error;
        }
        CHECK(haveEv && ev.body.get_str("kind")=="proposal" && ap.ok && !st2.isMember("hub") && st2.banned.count(ks[0].public_hex)
              && wForged=="BAD_SIGNATURE",
              "double-proposal evidence → proposer removed and key banned, evidence with a forged signature refused ("+wForged+")");
    }

    // ═══════════════════════════════════════
    sec("20. Censorship resistance — the hub quietly leaves out one user's transfers while making blocks");
    {
        // imitating a censoring hub: alice's transfer never enters the hub's mempool (the tx heading to the hub is dropped).
        //   Otherwise the hub is perfect — it even produces empty blocks before the edges' proposal timeout (so it isn't caught for being slow).
        struct R { bool aliceDone=false, bobOk=false, fork=false, hubLeadsAfter=false; string who; uint64_t h=0; };
        auto runCensor=[&](int64_t censor_ms){
            R r;
            Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
            for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
            T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
            auto al=sign::generate(), bo=sign::generate();
            State& tg=T.genesis;
            tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
            for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
            tg.params.evict_after=1000; tg.params.hub_probe_every=5;
            tg.keys["alice"]=al.public_hex; tg.keys["bob"]=bo.public_hex;
            tg.bal["alice"]["USD"]=100000; tg.bal["bob"]["USD"]=100000; tg.bal["@bank"]["USD"]=-200000;
            T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
            T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
            T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30; T.base.censor_after_ms=censor_ms;
            for(int i=1;i<T.n;i++) T.boot(i);
            T.base.idle_block_ms=40; T.boot(0); T.base.idle_block_ms=500;
            T.filter=[](int, int to, const Json& m){
                return !(to==0 && m.get_str("t")=="tx" && m.has("cmd") && m.obj.at("cmd").get_str("signer")=="alice");
            };
            T.run(1500);
            auto ta=transfer("alice","bob",100,1,al.secret_hex), tb=transfer("bob","alice",100,1,bo.secret_hex);
            T.nodes[1]->submit(ta); T.collect(1); T.nodes[2]->submit(tb); T.collect(2);
            vector<int> ed={1,2,3};
            r.aliceDone=T.runUntil(15000,[&]{ return T.allHave(ed, ta.id()); });
            Outcome ob; r.bobOk=T.receipt(1,tb.id(),&ob) && ob.ok;
            r.who=T.proposerOf(1, ta.id());
            auto hubBlocks=[&]{ int n=0; for(uint64_t k=1;k<=T.h(1);k++) if(T.nodes[1]->cert(k).block.proposer=="hub") n++; return n; };
            int hb=hubBlocks(); T.run(5000);
            r.hubLeadsAfter=hubBlocks()>hb; r.fork=!T.noFork(); r.h=T.h(1);
            return r;
        };
        R off=runCensor(0), on=runCensor(1000);
        CHECK(!off.aliceDone && off.bobOk,
              "control (rule off): bob's transfer commits but alice's doesn't for 15 seconds — censorship works (height "+to_string(off.h)+")");
        CHECK(on.aliceDone && on.who!="hub" && !on.who.empty() && !on.fork && on.hubLeadsAfter,
              "censorship resistance: edges refuse that proposal → an edge proposer ("+on.who+") includes and commits it, and the hub keeps leading afterwards");
    }

    // ═══════════════════════════════════════
    sec("21. User keys really protect — a hub signature alone can't move money in an account with a key");
    {
        auto hk=sign::generate(), al=sign::generate(), al2=sign::generate();
        State g5; g5.hub_id="hub"; g5.hub_key=hk.public_hex; g5.members["hub"]=hk.public_hex;
        g5.keys["alice"]=al.public_hex;                              // alice = own key, carol = custodial account with no key
        g5.bal["alice"]["USD"]=10000; g5.bal["carol"]["USD"]=10000; g5.bal["@bank"]["USD"]=-20000;
        auto hubCmd=[&](const string& type, Json body){ Command c; c.type=type; c.signer="hub"; c.body=body; c.signWith(hk.secret_hex); return c; };
        auto E=[&](const Command& c){ Outcome o=g5.check(c,1); return o.ok ? string("ok") : o.error; };
        auto J=[](std::initializer_list<std::pair<const char*,Json>> kv){ Json j=Json::object(); for(auto& p : kv) j[p.first]=p.second; return j; };
        string steal=E(hubCmd("hub_transfer", J({{"from","alice"},{"to","mallory"},{"amount",(int64_t)5000},{"ref","x1"}})));
        string cust =E(hubCmd("hub_transfer", J({{"from","carol"},{"to","bob"},{"amount",(int64_t)100},{"ref","x2"}})));
        string swap =E(hubCmd("register_key", J({{"account","alice"},{"pubkey",hk.public_hex}})));
        string same =E(hubCmd("register_key", J({{"account","alice"},{"pubkey",al.public_hex}})));
        string first=E(hubCmd("register_key", J({{"account","carol"},{"pubkey",al2.public_hex}})));
        string wNo  =E(hubCmd("withdraw", J({{"account","alice"},{"amount",(int64_t)5000},{"ref","w1"}})));
        string usig =sign::signMessage(withdrawAuthMsg("alice",5000,"w1"), al.secret_hex);
        string wYes =E(hubCmd("withdraw", J({{"account","alice"},{"amount",(int64_t)5000},{"ref","w1"},{"user_sig",usig}})));
        string wMore=E(hubCmd("withdraw", J({{"account","alice"},{"amount",(int64_t)9000},{"ref","w1"},{"user_sig",usig}})));   // more than approved
        string wRef =E(hubCmd("withdraw", J({{"account","alice"},{"amount",(int64_t)5000},{"ref","w2"},{"user_sig",usig}})));   // reusing the approval
        string wCust=E(hubCmd("withdraw", J({{"account","carol"},{"amount",(int64_t)100},{"ref","w3"}})));
        CHECK(steal=="BAD_KEYED_ACCOUNT" && cust=="ok" && swap=="BAD_KEY_EXISTS" && same=="ok" && first=="ok"
              && wNo=="BAD_USER_AUTH" && wYes=="ok" && wMore=="BAD_USER_AUTH" && wRef=="BAD_USER_AUTH" && wCust=="ok",
              "with a hub signature alone: transfer from an account with a key "+steal+" · key swap "+swap+" · withdrawal without approval "+wNo
              +" (custodial account and owner-approved withdrawal: "+cust+"/"+wYes+")");

        // key changes are owner-only — after the change the old key doesn't work
        State st=g5; st.root();                                          // build the root cache (to watch incremental updates)
        string hubRot=st.check(hubCmd("rotate_key", J({{"account","alice"},{"pubkey",hk.public_hex},{"nonce",(int64_t)1}})),1).error;
        Command rot; rot.type="rotate_key"; rot.signer="alice"; rot.body=J({{"account","alice"},{"pubkey",al2.public_hex},{"nonce",(int64_t)1}});
        rot.signWith(al.secret_hex);
        Outcome ro=st.apply(rot,1);
        string oldKey=st.check(transfer("alice","bob",10,2,al.secret_hex),2).error;
        bool newKey=st.check(transfer("alice","bob",10,2,al2.secret_hex),2).ok;
        bool rootOk = st.root()==State::fromJson(st.toJson()).root();      // the change is reflected in the state root too
        CHECK(hubRot=="BAD_USER_SIGNATURE" && ro.ok && oldKey=="BAD_USER_SIGNATURE" && newKey && rootOk,
              "key change: the hub can't ("+hubRot+"), the owner can → old key refused, new key passes");
    }

    // ═══════════════════════════════════════
    sec("22. GOLD target supply — the amount stays near the target · hub commands are usable only once");
    {
        auto hk=sign::generate(), al=sign::generate();
        State st; st.hub_id="hub"; st.hub_key=hk.public_hex; st.members["hub"]=hk.public_hex; st.keys["alice"]=al.public_hex;
        int refN=0; uint64_t bn=0;
        auto J=[](std::initializer_list<std::pair<const char*,Json>> kv){ Json j=Json::object(); for(auto& p : kv) j[p.first]=p.second; return j; };
        auto hubCmd=[&](const string& type, Json body){ Command c; c.type=type; c.signer="hub"; c.body=body; c.signWith(hk.secret_hex); return c; };
        auto A=[&](const Command& c){ Outcome o=st.apply(c,1); return o.ok ? string("ok") : o.error; };
        auto mint=[&](int64_t amt){ return A(hubCmd("mint_gold", J({{"account","alice"},{"amount",amt},{"ref","m"+to_string(refN++)}}))); };
        auto burn=[&](int64_t amt){
            Command c; c.type="burn_gold"; c.signer="alice"; c.body=J({{"account","alice"},{"amount",amt},{"nonce",(int64_t)(bn+1)}});
            c.signWith(al.secret_hex); string r=A(c); if(r=="ok") bn++; return r;
        };
        const int64_t T=1000000;
        Command pA=hubCmd("set_params", J({{"gold_target",T},{"ref","p1"}}));
        Command pB=hubCmd("set_params", J({{"gold_target",T},{"fee_bps",(int64_t)200},{"ref","p2"}}));
        st.root();                                                  // check the incremental root keeps up too
        string s1=A(pA);
        string m1=mint(500000); int64_t c1=st.circulating();        // circulation 0 → burn rate 0
        int64_t bps2=st.effBurnBps(); string m2=mint(400000); int64_t c2=st.circulating();   // circulation half → burn rate half
        string m3=mint(200000);                                     // exceeds the room
        int64_t room=st.mintRoom(); string m4=mint(room); int64_t c4=st.circulating();       // exactly the room → exactly the target
        string m5=mint(1);                                          // target reached
        string b1=burn(10000), m6=mint(5000);                       // once someone burns, issuance is possible again
        CHECK(s1=="ok" && m1=="ok" && c1==500000 && bps2==50 && m2=="ok" && c2==898000 && m3=="EXCEEDS_TARGET_SUPPLY"
              && m4=="ok" && c4==T && m5=="SUPPLY_AT_TARGET" && b1=="ok" && m6=="ok" && st.circulating()<=T,
              "circulation 0→burn 0bp, half→"+to_string(bps2)+"bp, over the room "+m3+", issuing the room ("+to_string(room)+") → exactly the target, after that "+m5+", re-issue after burn "+m6);

        // 3,000 random issues and burns — circulation never exceeds the target once. Holdings total == circulation, overall total 0
        mt19937 rg(99); uniform_real_distribution<double> U(0,1);
        int over=0, atTarget=0; int64_t minC=T;
        for(int i=0;i<3000;i++){
            if(U(rg)<0.7){ string r=mint(1+(int64_t)(U(rg)*30000)); if(r=="SUPPLY_AT_TARGET"||r=="EXCEEDS_TARGET_SUPPLY") atTarget++; }
            else burn(1+(int64_t)(U(rg)*20000));
            int64_t c=st.circulating(); if(c>T) over++; if(i>500 && c<minC) minC=c;
        }
        auto sums=st.sums(); int64_t held=0;
        for(auto&[a,m] : st.bal) if(a[0]!='@'){ auto g=m.find("GOLD"); if(g!=m.end()) held+=g->second; }
        bool rootOk = st.root()==State::fromJson(st.toJson()).root();
        CHECK(over==0 && atTarget>0 && minC>T*7/10 && sums["GOLD"]==0 && held==st.circulating() && rootOk,
              "3,000 random: over target "+to_string(over)+" times, refused at target "+to_string(atTarget)+" times, circulation kept within "+to_string(minC)+"~"+to_string(T)+", holdings total == circulation");

        // resubmitting old hub commands doesn't work — reverting parameters, reviving expelled members
        string s2=A(pB), replayA=A(pA); int64_t feeAfter=st.params.fee_bps;
        auto e1=sign::generate();
        Command add=hubCmd("add_member", J({{"id","e1"},{"pubkey",e1.public_hex},{"ref","j1"}}));
        string a1=A(add); st.members.erase("e1"); st.last_active.erase("e1");
        string a2=A(add);
        string noRef=st.check(hubCmd("set_params", J({{"fee_bps",(int64_t)100}})),1).error;
        CHECK(s2=="ok" && replayA=="DUPLICATE_REF" && feeAfter==200 && a1=="ok" && a2=="DUPLICATE_REF" && !st.isMember("e1") && noRef=="DUPLICATE_REF",
              "reusing an old set_params "+replayA+" (fee stays "+to_string(feeAfter)+"), reusing an old add_member "+a2+", hub command without ref "+noRef);
    }

    // ═══════════════════════════════════════
    sec("23. Mempool resending — commands whose first propagation was lost still spread eventually");
    {
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        auto al=sign::generate(), bo=sign::generate(), ca=sign::generate();
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000;
        tg.keys["alice"]=al.public_hex; tg.keys["bob"]=bo.public_hex; tg.keys["carol"]=ca.public_hex;
        tg.bal["alice"]["USD"]=100000; tg.bal["bob"]["USD"]=100000; tg.bal["carol"]["USD"]=100000; tg.bal["@bank"]["USD"]=-300000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        // 120 commands that can't execute take up the front of e1's mempool (an earlier nonce is missing)
        for(uint64_t k=2;k<=61;k++){
            T.nodes[1]->submit(transfer("alice","bob",1,k,al.secret_hex));
            T.nodes[1]->submit(transfer("bob","alice",1,k,bo.secret_hex));
        }
        T.collect(1); T.run(500);
        // carol's normal transfer — its first propagation was lost (the outgoing message is dropped). Before, only the first 50 were ever resent,
        //   so this transfer never reached other nodes (confirmed in the simulator control).
        auto tc=transfer("carol","alice",100,1,ca.secret_hex);
        string w=T.nodes[1]->submit(tc); T.nodes[1]->takeOutbox();
        vector<int> all4={0,1,2,3};
        bool done=T.runUntil(10000,[&]{ return T.allHave(all4, tc.id()); });
        Outcome oc; T.receipt(0, tc.id(), &oc);
        CHECK(w.empty() && done && oc.ok, "a transfer whose first propagation was lost spreads via continuing resends and commits (e1 mempool "+to_string(T.nodes[1]->mempoolSize())+")");
    }

    // ═══════════════════════════════════════
    sec("24. Amount cap — money can't be created through overflow");
    {
        // Before: if a user with balance 100 transferred 9.2×10^18, "amount+fee" overflowed int64 into a negative number,
        //   passed the balance check, and then subtracting a negative from the sender's balance created money (reproduced in JS simulator section 24).
        auto hk=sign::generate(), al=sign::generate();
        State g7; g7.hub_id="hub"; g7.hub_key=hk.public_hex; g7.members["hub"]=hk.public_hex; g7.keys["alice"]=al.public_hex;
        g7.bal["alice"]["USD"]=100; g7.bal["@bank"]["USD"]=-100;
        auto J=[](std::initializer_list<std::pair<const char*,Json>> kv){ Json j=Json::object(); for(auto& p : kv) j[p.first]=p.second; return j; };
        auto hubCmd=[&](const string& type, Json body){ Command c; c.type=type; c.signer="hub"; c.body=body; c.signWith(hk.secret_hex); return c; };
        auto userTx=[&](Json amount){
            Command c; c.type="transfer"; c.signer="alice"; c.body=Json::object();
            c.body["from"]="alice"; c.body["to"]="bob"; c.body["amount"]=amount; c.body["nonce"]=(int64_t)1;
            c.signWith(al.secret_hex); return c;
        };
        auto E=[&](const State& s, const Command& c){ Outcome o=s.check(c,1); return o.ok ? string("ok") : o.error; };
        string big =E(g7, userTx(Json(9.2e18)));                              // within int64, but adding the fee overflows
        string edge=E(g7, userTx(Json((double)MAX_AMOUNT+1.0)));              // 2^53
        string huge=E(g7, userTx(Json(1e300)));                               // a value whose int64 conversion itself was undefined behavior
        string normal=E(g7, userTx(Json((int64_t)50)));
        State st=g7; st.root();
        bool d1=st.apply(hubCmd("deposit", J({{"account","alice"},{"amount",MAX_AMOUNT-100},{"ref","d1"}})),1).ok;   // total deposits exactly at the cap
        string d2=E(st, hubCmd("deposit", J({{"account","alice"},{"amount",(int64_t)1},{"ref","d2"}})));
        bool m1=st.apply(hubCmd("mint_gold", J({{"account","alice"},{"amount",MAX_AMOUNT},{"ref","m1"}})),1).ok;
        string m2=E(st, hubCmd("mint_gold", J({{"account","alice"},{"amount",(int64_t)1},{"ref","m2"}})));
        string pT=E(st, hubCmd("set_params", J({{"gold_target",Json((double)MAX_AMOUNT+1.0)},{"ref","p1"}})));
        int64_t maxBal=0; for(auto&[a,m] : st.bal) for(auto&[k,v] : m){ int64_t x = v<0 ? -v : v; if(x>maxBal) maxBal=x; }
        // a balance at the cap reads back unchanged after saving (within JSON number precision) — the root is the same after restart
        bool roundTrip = State::fromJson(st.toJson()).root()==st.root() && State::fromJson(st.toJson()).balance("alice","USD")==MAX_AMOUNT;
        CHECK(big=="BAD_AMOUNT" && edge=="BAD_AMOUNT" && huge=="BAD_AMOUNT" && normal=="ok"
              && d1 && d2=="BAD_AMOUNT_OVERFLOW" && m1 && m2=="BAD_AMOUNT_OVERFLOW" && pT=="BAD_ARGS" && maxBal<=MAX_AMOUNT && roundTrip,
              "9.2e18 transfer "+big+", 2^53 "+edge+", 1e300 "+huge+" / total deposits and issuance only up to the cap ("+d2+"), a balance at the cap has the same root after save/restore");
    }

    // ═══════════════════════════════════════
    sec("25. Store write failure — a half-changed node isn't kept in use; a freshly built node takes over");
    {
        ExpectedFailure expect;     // the storage failures in this section are caused on purpose by the test (only the output wording changes, v170)
        // a committee of just the hub (the default before edges join). The certificate write fails midway through applying a block.
        auto kp=sign::generate(); string ksk=kp.secret_hex;
        State g1; g1.hub_id="hub"; g1.hub_key=kp.public_hex; g1.members["hub"]=kp.public_hex; g1.last_proposer="hub";
        g1.keys["alice"]=alice.public_hex; g1.bal["alice"]["USD"]=1000; g1.bal["@bank"]["USD"]=-1000;
        auto fs=std::make_shared<FlakyStore>();
        Database fdb(fs);
        Config c; c.id="hub"; c.idle_block_ms=30; c.min_block_gap_ms=10; c.propose_timeout_ms=100; c.vote_timeout_ms=100;
        c.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };
        WebRuntime::Options wo; wo.tick_ms=5;
        auto waitFor=[](int ms, const function<bool()>& f){
            for(int i=0;i<ms/10;i++){ if(f()) return true; this_thread::sleep_for(chrono::milliseconds(10)); }
            return f();
        };
        auto savedHeight=[&]{ auto j=fdb.get("mesh","state_meta"); return j.type==Json::OBJ ? (uint64_t)j.get_int("height") : (uint64_t)0; };
        bool ran=false, faulted=false; string afterFault="-"; uint64_t hSaved=0, hSavedLater=0;
        {
            WebRuntime rt(c, g1, &fdb, wo); rt.start();
            ran=waitFor(5000,[&]{ return rt.height()>=3; });
            fs->failBlocks=true;                                     // the next block's certificate write fails
            faulted=waitFor(5000,[&]{ return rt.faulted(); });
            hSaved=savedHeight();
            afterFault=rt.submit(transfer("alice","bob",1,1,alice.secret_hex));
            this_thread::sleep_for(chrono::milliseconds(300));       // after stopping, the store isn't touched any more
            hSavedLater=savedHeight();
            rt.stop();
        }
        CHECK(ran && faulted && afterFault=="HALTED" && hSavedLater==hSaved,
              "write failed → that instance stopped permanently ("+afterFault+"), saved state stays at the last intact height "+to_string(hSaved)+"");

        // the store is back. A new runtime is built on the same store — it restores the votes already signed and their block and carries on.
        //   (Before, it remembered only the votes and lost the block, so a committee of just the hub stalled here forever)
        fs->failBlocks=false;
        bool recovered=false, rootOk=false, certOk=false; uint64_t hNow=0;
        {
            WebRuntime rt2(c, g1, &fdb, wo); rt2.start();
            recovered=waitFor(8000,[&]{ return rt2.height()>=hSaved+3; });
            hNow=rt2.height();
            State s2=rt2.stateCopy();
            rootOk = s2.root()==State::fromJson(s2.toJson()).root();
            Cert c1=rt2.cert(hSaved+1);
            certOk = c1.block.height==hSaved+1 && c1.block.hash==c1.block.computeHash() && !c1.precommits.empty();
            rt2.stop();
        }
        CHECK(recovered && rootOk && certOk,
              "the newly built runtime carries on committing from height "+to_string(hSaved)+" → "+to_string(hNow)+" (including the stalled block, state root matches)");
    }

    // ═══════════════════════════════════════
    sec("26. Size caps — one big command can't stop the network");
    {
        // Before: when a few valid transfers carrying 300KB of useless fields gathered in one block, the proposal message exceeded the transport layer's
        //   body limit (1MB) so nobody received it, and those transfers stayed valid so the next proposer included them too — permanent stall
        //   (reproduced in JS simulator section 26 control).
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        auto al=sign::generate();
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000;
        tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=100000000; tg.bal["@bank"]["USD"]=-100000000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30; T.base.max_per_signer=1000;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1500);
        auto withMemo=[&](uint64_t n, size_t memoLen, char ch){
            Command c; c.type="transfer"; c.signer="alice"; c.body=Json::object();
            c.body["from"]="alice"; c.body["to"]="bob"; c.body["amount"]=(int64_t)1; c.body["nonce"]=(int64_t)n;
            c.body["memo"]=string(memoLen, ch);
            c.signWith(al.secret_hex); return c;
        };
        string wBig=T.nodes[0]->submit(withMemo(1, 300000, 'x'));
        // a proposal that puts a big command directly in the block (a betraying proposer) — honest nodes don't vote for that block (nil)
        Database odb=Database::memory();
        Config oc=T.cfgFor(1); Node obs(oc, T.genesis, &odb); obs.tick(10); obs.takeOutbox();
        Block bb; bb.height=1; bb.prev=T.genesis.last_hash; bb.proposer="hub"; bb.ts=1; bb.app_hash=T.genesis.root();
        bb.cmds.push_back(withMemo(1, 20000, 'z')); bb.hash=bb.computeHash();
        Proposal bp; bp.height=1; bp.round=0; bp.pol_round=-1; bp.block=bb; bp.proposer="hub"; bp.sig=sign::signMessage(bp.msg(), T.keys[0].secret_hex);
        Json pm=Json::object(); pm["t"]="proposal"; pm["p"]=bp.toJson(); pm["pol"]=Json::array();
        obs.onMessage(pm, 20);
        string votedFor="-";
        for(auto& o : obs.takeOutbox()) if(o.get_str("t")=="vote") votedFor=o.obj.at("v").get_str("block");
        // votes with a long string in the hash position are not accepted (even with a valid signature)
        Vote lv; lv.type=PREVOTE; lv.height=1; lv.round=0; lv.block=string(5000,'q'); lv.voter="hub";
        lv.sig=sign::signMessage(lv.msg(), T.keys[0].secret_hex);
        Json vm=Json::object(); vm["t"]="vote"; vm["v"]=lv.toJson();
        bool relayedLong=obs.onMessage(vm, 30);
        CHECK(wBig=="BAD_TOO_LARGE" && votedFor.empty() && !relayedLong,
              "big transfer "+wBig+" · nil votes for a block containing a big command · votes with a long string in the hash position dropped");

        // 150 normal-size (about 6KB) transfers = 900KB — split across blocks rather than all in one
        uint64_t cur=0; { auto& ns=T.nodes[0]->state().nonces; auto it=ns.find("alice"); if(it!=ns.end()) cur=it->second; }
        vector<Command> txs; for(uint64_t k=1;k<=150;k++){ txs.push_back(withMemo(cur+k, 6000, 'y')); T.nodes[0]->submit(txs.back()); }
        T.collect(0);
        size_t maxMsg=0; T.tap=[&](int, const Json& m){ size_t n=m.dump().size(); if(n>maxMsg) maxMsg=n; };
        bool all=T.runUntil(60000,[&]{ for(auto& c : txs) if(!T.receipt(0,c.id())) return false; return true; });
        size_t maxBlock=0; int blocksUsed=0;
        for(uint64_t k=1;k<=T.h(0);k++){
            Cert ce=T.nodes[0]->cert(k); size_t bytes=0; bool mine=false;
            for(auto& c : ce.block.cmds){ bytes+=cmdBytes(c); if(c.body.get_str("memo").size()==6000) mine=true; }
            if(mine) blocksUsed++;
            if(bytes>maxBlock) maxBlock=bytes;
        }
        CHECK(all && maxBlock<=MAX_BLOCK_BYTES && maxBlock>300000 && blocksUsed>=3 && maxMsg<1000000 && T.noFork(),
              "150 transfers worth 900KB committed split across "+to_string(blocksUsed)+" blocks (largest block "+to_string(maxBlock)+" bytes, largest message "+to_string(maxMsg)+" bytes < 1MB)");
    }

    // ═══════════════════════════════════════
    sec("27. Records don't pile up even when rounds keep failing to reach agreement");
    {
        // a height where the quorum is alive but no agreement forms — every round brings a new proposal (block) and votes. 300 rounds are pushed in directly.
        //   Before, nothing was dropped until the height changed (JS control: 300 proposals, 300 blocks, 300 vote sets).
        vector<sign::SignKeyPair> ks; for(int i=0;i<4;i++) ks.push_back(sign::generate());
        vector<string> ids={"hub","e1","e2","e3"};
        State g4; g4.hub_id="hub"; g4.hub_key=ks[0].public_hex; g4.last_proposer="hub";
        for(int i=0;i<4;i++) g4.members[ids[i]]=ks[i].public_hex;
        Config c; c.id="e1"; c.propose_timeout_ms=1000000000; c.vote_timeout_ms=1000000000; c.round_step_ms=1;
        c.idle_block_ms=1000000000; c.rebroadcast_ms=1000000000; c.status_ms=1000000000; c.min_block_gap_ms=1000000000;
        string sk1=ks[1].secret_hex; c.sign=[sk1](const string& m){ return sign::signMessage(m, sk1); };
        Database rdb=Database::memory();
        Node nd(c, g4, &rdb); nd.tick(10); nd.takeOutbox();
        int64_t t=10;
        for(int r=1;r<=300;r++){
            t+=10;
            string who=nd.proposer(1, r);
            int wi=0; for(int i=0;i<4;i++) if(ids[i]==who) wi=i;
            Block b; b.height=1; b.prev=g4.last_hash; b.proposer=who; b.ts=r; b.app_hash=g4.root(); b.hash=b.computeHash();
            Proposal p; p.height=1; p.round=r; p.pol_round=-1; p.block=b; p.proposer=who; p.sig=sign::signMessage(p.msg(), ks[wi].secret_hex);
            Json pm=Json::object(); pm["t"]="proposal"; pm["p"]=p.toJson(); pm["pol"]=Json::array();
            nd.onMessage(pm, t);
            for(int vi : {2,3}){                                   // f+1 votes → follow to that round
                Vote v; v.type=PREVOTE; v.height=1; v.round=r; v.block=""; v.voter=ids[vi];
                v.sig=sign::signMessage(v.msg(), ks[vi].secret_hex);
                Json vm=Json::object(); vm["t"]="vote"; vm["v"]=v.toJson();
                nd.onMessage(vm, t);
            }
            nd.takeOutbox();
        }
        // at most 4 records per round (proposal, block, prevote set, precommit set). Only keep_rounds (40) remain
        CHECK(nd.round()==300 && nd.roundRecords()<=(size_t)(Config{}.keep_rounds+5)*4 && nd.height()==0,
              "after 300 rounds, "+to_string(nd.roundRecords())+" round records (900+ without dropping)");
    }

    // ═══════════════════════════════════════
    sec("28. Saving state — writes only what changed, and stays intact if cut off mid-write");
    {
        ExpectedFailure expect;     // the storage failures in this section are caused on purpose by the test (only the output wording changes, v170)
        auto kp=sign::generate(), al=sign::generate(); string ksk=kp.secret_hex;
        auto mkG=[&](int extra){
            State g; g.hub_id="hub"; g.hub_key=kp.public_hex; g.members["hub"]=kp.public_hex; g.last_proposer="hub";
            g.keys["alice"]=al.public_hex; g.bal["alice"]["USD"]=1000000; int64_t tot=1000000;
            for(int i=0;i<extra;i++){ g.bal["acct"+to_string(i)]["USD"]=1000; tot+=1000; }
            g.bal["@bank"]["USD"]=-tot; return g;
        };
        Config c; c.id="hub"; c.idle_block_ms=50; c.min_block_gap_ms=10; c.propose_timeout_ms=100; c.vote_timeout_ms=100;
        c.rebroadcast_ms=1000000000; c.status_ms=1000000000;
        c.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };

        // (1) volume written — 2,000 accounts, 50 idle blocks. Before, the whole state (about 100KB) was rewritten every block
        uint64_t perBlock=0; size_t fullSize=0;
        {
            auto fs=std::make_shared<FlakyStore>(); Database db(fs);
            State g=mkG(2000); fullSize=g.toJson().dump().size();
            Node n(c, g, &db); int64_t t=0;
            while(n.height()<2){ t+=20; n.tick(t); n.takeOutbox(); }
            uint64_t b0=fs->bytes.load(), h0=n.height();
            while(n.height()<h0+50){ t+=20; n.tick(t); n.takeOutbox(); }
            perBlock=(fs->bytes.load()-b0)/50;
        }
        //   (the size of the whole state depends on serialization — about 47KB measured. The threshold just means "big enough"; the point is perBlock*4 < fullSize)
        CHECK(fullSize>40000 && perBlock<20000 && perBlock*4<fullSize,
              "2,000 accounts · "+to_string(perBlock)+" bytes saved per empty block (the whole state is "+to_string(fullSize)+" bytes — what used to be written every time)");

        // (2) cut off while saving — fails after writing k changed account rows. The restarted node has store and memory in agreement and each transfer applied once
        bool allOk=true; string detail;
        for(int k=0;k<=4;k++){
            auto fs=std::make_shared<FlakyStore>(); Database db(fs);
            State g=mkG(3); int64_t t=0; uint64_t nonce=0; bool threw=false;
            auto n=make_unique<Node>(c, g, &db);
            auto send=[&]{ nonce++; n->submit(transfer("alice","acct"+to_string((nonce-1)%3),100,nonce,al.secret_hex)); };
            for(int i=0;i<60;i++){ if(i%20==0) send(); t+=20; n->tick(t); n->takeOutbox(); }      // a few normal blocks
            fs->failAcctAfter=k; send();
            for(int i=0;i<100 && !threw;i++){ t+=20; try{ n->tick(t); n->takeOutbox(); }catch(const std::exception&){ threw=true; } }
            fs->failAcctAfter=-1;
            n=make_unique<Node>(c, g, &db);                                                         // restart
            for(int i=0;i<60;i++){ t+=20; n->tick(t); n->takeOutbox(); }
            send(); for(int i=0;i<60;i++){ t+=20; n->tick(t); n->takeOutbox(); }
            const State& s=n->state(); auto sums=s.sums();
            int64_t paid=1000000-s.balance("alice","USD"), fees=s.balance("@fee_revenue","USD"), got=0;
            for(int i=0;i<3;i++) got+=s.balance("acct"+to_string(i),"USD")-1000;
            uint64_t an=0; { auto it=s.nonces.find("alice"); if(it!=s.nonces.end()) an=it->second; }
            Node reloaded(c, g, &db);
            //   one transfer changes only a few account rows (4 measured). If k is larger than that no cut-off happens and the save completes —
            //   all the consistency checks below must still hold then. A cut-off itself must happen at k=0.
            bool ok = (threw || k>0) && sums["USD"]==0 && an==nonce && got==(int64_t)(100*nonce) && paid==got+fees
                      && reloaded.state().root()==s.root() && reloaded.state().hash()==s.hash();
            if(!ok) allOk=false;
            detail+=to_string(k)+(ok?(threw?":ok ":":full ") : ":X ");
        }
        CHECK(allOk, "saving cut off at account rows 0–4 and restarted — total 0 · each transfer once · store and memory agree ("+detail+")");
    }

    // ═══════════════════════════════════════
    sec("29. Unreadable records — not mistaken for 'absent' and voted on");
    {
        ExpectedFailure expect;     // the storage failures in this section are caused on purpose by the test (only the output wording changes, v170)
        // the store's get returns null even on failure. If a corrupt signing record (WAL) is read as "not voted yet",
        //   a vote different from one already cast could be cast. If it exists but can't be read, the consensus node must refuse to start.
        auto kp=sign::generate(); string ksk=kp.secret_hex;
        State g; g.hub_id="hub"; g.hub_key=kp.public_hex; g.members["hub"]=kp.public_hex; g.last_proposer="hub";
        Config c; c.id="hub"; c.idle_block_ms=50; c.min_block_gap_ms=10; c.propose_timeout_ms=100; c.vote_timeout_ms=100;
        c.sign=[ksk](const string& m){ return sign::signMessage(m, ksk); };
        auto fs=std::make_shared<FlakyStore>(); Database db(fs);
        int64_t t=0; uint64_t h1=0;
        { Node n(c, g, &db); while(n.height()<3){ t+=20; n.tick(t); n.takeOutbox(); } h1=n.height(); }
        auto tryStart=[&](const string& what){
            fs->unreadable=what;
            try { Node n(c, g, &db); (void)n; fs->unreadable.clear(); return string("started"); }
            catch(const std::exception& e){ fs->unreadable.clear(); return string("refused"); }
        };
        string rWal=tryStart("mesh/wal"), rMeta=tryStart("mesh/state_meta"), rNone=tryStart("mesh/does_not_exist");
        // when the store comes back it carries on as is
        Node n2(c, g, &db); uint64_t h2=n2.height();
        for(int i=0;i<200 && n2.height()<h1+3;i++){ t+=20; n2.tick(t); n2.takeOutbox(); }
        CHECK(rWal=="refused" && rMeta=="refused" && rNone=="started" && h2==h1 && n2.height()>=h1+3,
              "signing record read failure → "+rWal+", state read failure → "+rMeta+", missing record is "+rNone+" · after recovery height "+to_string(h1)+" → "+to_string(n2.height()));
    }

    // ═══════════════════════════════════════
    sec("30. Chain identifier — what was signed on another ledger can't be used here");
    {
        auto hk=sign::generate(), e1=sign::generate(), al=sign::generate();
        auto mkG=[&](const string& chain){
            State g; g.chain_id=chain; g.hub_id="hub"; g.hub_key=hk.public_hex;
            g.members["hub"]=hk.public_hex; g.members["e1"]=e1.public_hex;
            g.keys["alice"]=al.public_hex; g.bal["alice"]["USD"]=1000; g.bal["@bank"]["USD"]=-1000; return g;
        };
        auto vote=[&](const string& chain, char blk){
            Vote v; v.type=PREVOTE; v.height=1; v.round=0; v.block=string(64,blk); v.voter="e1";
            v.sig=sign::signMessage(v.msgFor(chain), e1.secret_hex); return v;
        };
        auto ev=[&](const Vote& a, const Vote& b){ Command c; c.type="evidence"; c.body=Json::object(); c.body["a"]=a.toJson(); c.body["b"]=b.toJson(); return c; };
        auto E=[&](const State& g, const Command& c){ Outcome o=g.check(c,1); return o.ok ? string("ok") : o.error; };
        auto tx=[&](const string& chain){
            Command c; c.type="transfer"; c.signer="alice"; c.body=Json::object();
            c.body["from"]="alice"; c.body["to"]="bob"; c.body["amount"]=(int64_t)100; c.body["nonce"]=(int64_t)1;
            if(!chain.empty()) c.body["chain"]=chain;
            c.signWith(al.secret_hex); return c;
        };
        // honest member e1 taking part in two ledgers (A, B) with the same key — at the same height and round it voted for a different block on each ledger (naturally).
        //   Without the identifier those two votes would be double-vote evidence as is (JS simulator section 29 control)
        State g0=mkG(""), gA=mkG("chain-A");
        string ctl  =E(g0, ev(vote("",'c'), vote("",'d')));
        string cross=E(gA, ev(vote("chain-A",'c'), vote("chain-B",'d')));
        string real =E(gA, ev(vote("chain-A",'c'), vote("chain-A",'d')));
        // commands and withdrawal approvals
        string tB=E(gA, tx("chain-B")), tNone=E(gA, tx("")), tA=E(gA, tx("chain-A"));
        Command wd; wd.type="withdraw"; wd.signer="hub"; wd.body=Json::object();
        wd.body["account"]="alice"; wd.body["amount"]=(int64_t)50; wd.body["ref"]="w1"; wd.body["chain"]="chain-A";
        wd.body["user_sig"]=sign::signMessage(withdrawAuthMsg("alice",50,"w1","chain-B"), al.secret_hex);     // an approval meant for another ledger
        wd.signWith(hk.secret_hex);
        string wOther=E(gA, wd);
        CHECK(ctl=="ok" && cross=="BAD_SIGNATURE" && real=="ok" && tB=="BAD_CHAIN" && tNone=="BAD_CHAIN" && tA=="ok" && wOther=="BAD_USER_AUTH",
              "evidence built from another ledger's votes "+cross+" (without identifier "+ctl+"), double vote on the same ledger "+real+" · another ledger's transfer "+tB+" · another ledger's withdrawal approval "+wOther);

        // a network with an identifier runs as usual — signing, verification, restart replay and light proofs all in chain format
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.chain_id="chain-live"; tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=100000; tg.bal["@bank"]["USD"]=-100000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        Command t1=tx("chain-live"); T.nodes[1]->submit(t1); T.collect(1);
        vector<int> all4={0,1,2,3};
        bool okTx=T.runUntil(10000,[&]{ return T.allHave(all4, t1.id()); });
        Outcome o1; T.receipt(0, t1.id(), &o1);
        T.nodes[2].reset(); T.down[2]=true; T.run(1000); T.boot(2); T.down[2]=false;          // restart — carries on with the saved identifier
        bool back=T.runUntil(10000,[&]{ return T.h(2)==T.h(0); })
                  && T.nodes[2]->state().chain_id=="chain-live" && T.sameState(all4);
        // light proof — votes are checked with the identifier from the proven committee leaf
        State snap=T.nodes[1]->state(); Json proof=snap.proveAccount("alice"); uint64_t ph=snap.height;
        T.runUntil(10000,[&]{ return T.h(0)>=ph+1; });
        std::map<string,string> trusted=snap.members; string why;
        bool light=verifyLightProofFor("alice", proof, T.nodes[0]->cert(ph+1), &trusted, why);
        CHECK(okTx && o1.ok && back && light && T.noFork(),
              "network with identifier: transfer committed, restarted node caught up, light proof verified ("+why+"), no fork");
        // trust anchor — extract the committee from a proof (gwwallet committee). A proof with one committee key changed isn't accepted.
        std::map<string,string> com; string cw;
        bool okCom=committeeFromProof(proof, T.nodes[0]->cert(ph+1), com, cw);
        Json forged=proof; Json& fm=forged["members"]["value"]["members"]; fm["e1"]=sign::generate().public_hex;
        std::map<string,string> com2; string cw2;
        bool badCom=committeeFromProof(forged, T.nodes[0]->cert(ph+1), com2, cw2);
        CHECK(okCom && com==snap.members && !badCom,
              "proven committee of "+to_string(com.size())+" = the ledger's committee · proof with one key changed refused ("+cw2+")");
    }

    // ═══════════════════════════════════════
    sec("31. Block hashes bind command signatures — changing signatures in transit can't split nodes apart");
    {
        auto al=sign::generate();
        // unit: two blocks differing only in signature bytes have different hashes (same command ID)
        Block b1; b1.height=1; b1.prev=ZERO(); b1.proposer="hub"; b1.app_hash=ZERO();
        b1.cmds.push_back(transfer("alice","bob",10,1,al.secret_hex));
        Block b2=b1; b2.cmds[0].sig[0]=(b2.cmds[0].sig[0]=='0'?'1':'0');
        CHECK(b1.cmds[0].id()==b2.cmds[0].id() && b1.computeHash()!=b2.computeHash(),
              "block with only signatures changed: same command ID, different block hash");

        // network: an attacker on the path to e3 changes the signatures of commands inside proposals and certificates. e3 sees that transfer only in blocks.
        //   (JS simulator section 30 control: if the hash doesn't bind signatures, only e3 fails to apply the transfer and never recovers)
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=100000; tg.bal["@bank"]["USD"]=-100000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        int tampered=0;
        T.filter=[&](int, int to, const Json& m){ return !(to==3 && m.get_str("t")=="tx"); };
        T.mutate=[&](int, int to, Json& m){
            if(to!=3) return;
            string t=m.get_str("t"); const char* k= t=="proposal" ? "p" : (t=="cert" ? "c" : nullptr);
            if(!k || !m.has(k)) return;
            Json& inner=m[k]; if(inner.type!=Json::OBJ || !inner.has("block")) return;
            Json& blk=inner["block"]; if(blk.type!=Json::OBJ || !blk.has("cmds")) return;
            Json& cs=blk["cmds"]; if(cs.type!=Json::ARR) return;
            for(auto& c : cs.arr){
                string s=c.get_str("sig"); if(s.empty()) continue;
                s[0]=(s[0]=='0'?'1':'0'); c["sig"]=s; tampered++;
            }
        };
        Command t1=transfer("alice","bob",1000,1,al.secret_hex);
        T.nodes[1]->submit(t1); T.collect(1);
        vector<int> three={0,1,2}, all4={0,1,2,3};
        bool okTx=T.runUntil(10000,[&]{ return T.allHave(three, t1.id()); });
        T.run(2000);
        bool e3Refused = T.nodes[3]->state().balance("bob","USD")==0 && !T.receipt(3, t1.id());     // didn't accept the altered block
        T.mutate=nullptr; T.filter=nullptr;                                                        // the attack is over
        bool healed=T.runUntil(30000,[&]{ return T.h(3)==T.h(0) && T.sameState(all4); });
        CHECK(okTx && tampered>0 && e3Refused && healed && T.nodes[3]->state().balance("bob","USD")==1000 && T.noFork(),
              ""+to_string(tampered)+" blocks with altered signatures: e3 doesn't accept them, and catches up once the attack ends with matching state (height "+to_string(T.h(3))+")");
    }

    // ═══════════════════════════════════════
    sec("32. A lying proposer can't kill someone else's command by including a 'bad signature' copy");
    {
        // an attacker with the hub key: changes the signature of a user transfer inside the hub's proposal, recomputes the block hash,
        //   and re-signs the proposal with the hub key — format, hash and proposal signature are all valid. Only the command's signature is wrong.
        //   (JS simulator section 31 control: without the check this block commits, the transfer gets a BAD_USER_SIGNATURE result,
        //    the real one is removed from every mempool, and resubmitting it is refused)
        auto al=sign::generate();
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=100000; tg.bal["@bank"]["USD"]=-100000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        int forgedN=0; string hubSk=T.keys[0].secret_hex;
        T.mutate=[&](int from, int, Json& m){
            if(from!=0 || m.get_str("t")!="proposal" || !m.has("p")) return;
            Proposal p=Proposal::fromJson(m["p"]);
            if(p.proposer!="hub") return;
            bool changed=false;
            for(auto& c : p.block.cmds) if(c.type=="transfer" && !c.sig.empty()){ c.sig[0]=(c.sig[0]=='0'?'1':'0'); changed=true; }
            if(!changed) return;
            p.block.hash=p.block.computeHash();
            p.sig=sign::signMessage(p.msgFor(""), hubSk);
            m["p"]=p.toJson(); forgedN++;
        };
        Command t1=transfer("alice","bob",1000,1,al.secret_hex);
        T.nodes[1]->submit(t1); T.collect(1);
        vector<int> edges={1,2,3};
        bool badReceipt=false;
        bool okTx=T.runUntil(20000,[&]{
            for(int i : edges){ Outcome o; if(T.receipt(i, t1.id(), &o) && !o.ok) badReceipt=true; }
            return T.allHave(edges, t1.id());
        });
        Outcome o1; T.receipt(1, t1.id(), &o1);
        CHECK(forgedN>0 && okTx && o1.ok && T.nodes[1]->state().balance("bob","USD")==1000 && T.proposerOf(1, t1.id())!="hub",
              "no votes for the "+to_string(forgedN)+" blocks carrying a command with a bad signature → the next proposer ("+T.proposerOf(1, t1.id())+") includes the real one and commits");
        T.run(2000);
        CHECK(!badReceipt && T.sameState(edges) && T.noFork(),
              "that transfer never got a 'refused' result · edges' states match · no fork");
    }
    // ═══════════════════════════════════════
    sec("33. Even if a lying proposer flips the order, a valid command doesn't end up 'refused'");
    {
        // an attacker with the hub key: reverses alice's two transfers (nonce 1, 2) inside the hub's proposal and rebuilds the hash and proposal signature.
        //   All signatures are valid — they pass section 32's check (cmdSigsOk). nonce 2 comes first, so it fails with BAD_NONCE.
        //   (JS simulator section 32 control: that failure remains as the final result, and resubmitting is refused)
        auto al=sign::generate();
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=100000; tg.bal["@bank"]["USD"]=-100000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        int flipped=0; string hubSk=T.keys[0].secret_hex;
        T.mutate=[&](int from, int, Json& m){
            if(from!=0 || m.get_str("t")!="proposal" || !m.has("p")) return;
            Proposal p=Proposal::fromJson(m["p"]);
            int ntx=0; for(auto& c : p.block.cmds) if(c.type=="transfer") ntx++;
            if(p.proposer!="hub" || ntx<2) return;
            std::reverse(p.block.cmds.begin(), p.block.cmds.end());
            p.block.hash=p.block.computeHash();
            p.sig=sign::signMessage(p.msgFor(""), hubSk);
            m["p"]=p.toJson(); flipped++;
        };
        Command t1=transfer("alice","bob",1000,1,al.secret_hex), t2=transfer("alice","carol",500,2,al.secret_hex);
        T.nodes[1]->submit(t1); T.nodes[1]->submit(t2); T.collect(1);
        vector<int> edges={1,2,3};
        bool badReceipt=false;
        bool both=T.runUntil(20000,[&]{
            for(int i : edges){ Outcome o; if(T.receipt(i, t2.id(), &o) && !o.ok) badReceipt=true; }
            return T.allHave(edges, t1.id()) && T.allHave(edges, t2.id());
        });
        Outcome o1, o2; T.receipt(1, t1.id(), &o1); T.receipt(1, t2.id(), &o2);
        CHECK(flipped>0 && both && o1.ok && o2.ok && T.nodes[1]->state().balance("bob","USD")==1000 && T.nodes[1]->state().balance("carol","USD")==500,
              ""+to_string(flipped)+" flipped blocks: the failed second transfer stays in the mempool and commits in the next block (carol "+to_string((long long)T.nodes[1]->state().balance("carol","USD"))+")");
        T.run(2000);
        CHECK(!badReceipt && T.sameState(edges) && T.noFork(),
              "the second transfer never got a 'refused' result · edges' states match · no fork");
    }
    // ═══════════════════════════════════════
    sec("34. GOLD transfers — part burns every time it moves");
    {
        // web mode had no way to move GOLD between accounts (only issuance and burning). And a transfer signed with {asset:"GOLD"}
        //   had that field ignored and moved USD (JS simulator section 33 control).
        auto hk=sign::generate(), al=sign::generate();
        auto gtx=[&](const string& to, int64_t amt, uint64_t nonce, const char* asset){
            Command c; c.type="transfer"; c.signer="alice"; c.body=Json::object();
            c.body["from"]="alice"; c.body["to"]=to; c.body["amount"]=(int64_t)amt; c.body["nonce"]=(int64_t)nonce;
            if(asset) c.body["asset"]=string(asset);
            c.signWith(al.secret_hex); return c;
        };
        State st; st.hub_id="hub"; st.hub_key=hk.public_hex; st.members["hub"]=hk.public_hex;
        st.keys["alice"]=al.public_hex; st.params.trade_burn_bps=100;                       // 1%
        st.bal["alice"]["USD"]=50000; st.bal["@bank"]["USD"]=-50000;
        auto E=[&](const Command& c){ Outcome o=st.apply(c,1); return o.ok ? string("ok") : o.error; };
        Command mint; mint.type="mint_gold"; mint.signer="hub"; mint.body=Json::object();
        mint.body["account"]="alice"; mint.body["amount"]=(int64_t)1000000; mint.body["ref"]="m1"; mint.signWith(hk.secret_hex);
        E(mint);                                                                             // 1% burns, 990000
        int64_t c0=st.circulating(), usd0=st.balance("alice","USD");
        // no transfers by default (option A — internal credit). Must be turned on with a hub-signed set_params
        string rOff=E(gtx("bob",100000,1,"GOLD"));
        Command on; on.type="set_params"; on.signer="hub"; on.body=Json::object();
        on.body["gold_transfer"]=(int64_t)1; on.body["ref"]="p1"; on.signWith(hk.secret_hex);
        string rOn=E(on);
        string r1=E(gtx("bob",100000,1,"GOLD"));
        int64_t bobG=st.balance("bob","GOLD"), alG=st.balance("alice","GOLD"), c1=st.circulating();
        string rBad=E(gtx("bob",1,2,"BTC")), rMuch=E(gtx("bob",10000000,2,"GOLD"));
        Command num=gtx("bob",1,2,nullptr); num.body["asset"]=(int64_t)5; num.signWith(al.secret_hex);
        string rNum=E(num);
        string rUsd=E(gtx("bob",1000,2,nullptr)), rUsd2=E(gtx("bob",1000,3,"USD"));
        auto sums=st.sums();
        CHECK(rOff=="BAD_GOLD_TRANSFER_DISABLED" && rOn=="ok" && r1=="ok" && bobG==99000 && alG==890000 && c0-c1==1000 && st.balance("alice","USD")<=usd0-2000 && sums["GOLD"]==0 && sums["USD"]==0
              && rBad=="BAD_ASSET" && rNum=="BAD_ASSET" && rMuch=="INSUFFICIENT_GOLD" && rUsd=="ok" && rUsd2=="ok"
              && st.balance("bob","USD")==2000 && st.balance("alice","GOLD")==890000,
              "default is "+rOff+" · after the hub turns it on, GOLD 100000 transfer → recipient "+to_string((long long)bobG)+", burned "+to_string((long long)(c0-c1))+" · unknown asset "+rBad+" · over balance "+rMuch+" · USD transfers unchanged · total 0");

        // on the network — four nodes commit with the same result, and it's reflected in the state root (light proof)
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.params.trade_burn_bps=100; tg.params.gold_transfer=1; tg.keys["alice"]=al.public_hex;
        tg.bal["alice"]["GOLD"]=500000; tg.bal["@gold_issuance"]["GOLD"]=-500000; tg.gold_minted=500000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=500; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        Command g1=gtx("bob",200000,1,"GOLD");
        T.nodes[2]->submit(g1); T.collect(2);
        vector<int> all4={0,1,2,3};
        bool done=T.runUntil(10000,[&]{ return T.allHave(all4, g1.id()); });
        T.run(1000);
        Outcome og; T.receipt(0, g1.id(), &og);
        T.nodes[3].reset(); T.down[3]=true; T.run(500); T.boot(3); T.down[3]=false;            // restart — carries on with saved balances and burn totals
        bool back=T.runUntil(10000,[&]{ return T.h(3)==T.h(0); }) && T.sameState(all4);
        State snap=T.nodes[1]->state(); Json proof=snap.proveAccount("bob"); uint64_t ph=snap.height;
        T.runUntil(10000,[&]{ return T.h(0)>=ph+1; });
        std::map<string,string> trusted=snap.members; string why;
        bool light=verifyLightProofFor("bob", proof, T.nodes[0]->cert(ph+1), &trusted, why);
        const State& n0=T.nodes[0]->state();
        CHECK(done && og.ok && n0.balance("bob","GOLD")==198000 && n0.circulating()==498000 && back && light && T.noFork(),
              "network: GOLD 200000 transfer committed — bob "+to_string((long long)n0.balance("bob","GOLD"))+", circulation "+to_string((long long)n0.circulating())+", state matches after restart, light proof verified");
    }
    // ═══════════════════════════════════════
    sec("35. Peer exchange — no requests to internal services at addresses others report · not a neighbor until checked");
    {
        // scope rule (meshnet.h peerScopeOk) — learned addresses only within the same scope as my address
        struct Case { const char* self; const char* host; bool want; };
        vector<Case> cases={
            {"203.0.113.5","198.51.100.7",true},   {"203.0.113.5","node.example.com",true},
            {"203.0.113.5","127.0.0.1",false},     {"203.0.113.5","localhost",false},
            {"203.0.113.5","10.0.0.8",false},      {"203.0.113.5","192.168.1.2",false},
            {"203.0.113.5","169.254.169.254",false},{"10.0.0.2","169.254.169.254",false},
            {"203.0.113.5","2130706433",false},    {"203.0.113.5","127.1",false},
            {"203.0.113.5","0x7f.0.0.1",false},    {"203.0.113.5","::1",false},
            {"203.0.113.5","0.0.0.0",false},       {"203.0.113.5","224.0.0.1",false},
            {"203.0.113.5","a b",false},           {"","127.0.0.1",false},
            {"10.0.0.2","10.0.0.8",true},          {"10.0.0.2","127.0.0.1",false},
            {"127.0.0.1","127.0.0.1",true},        {"127.0.0.1","10.0.0.8",true},
        };
        int bad=0; string first;
        for(auto& k : cases) if(peerScopeOk(k.self,k.host)!=k.want){ bad++; if(first.empty()) first=string(k.self)+" → "+k.host; }
        CHECK(bad==0, "address scope, "+to_string(cases.size())+" cases: a public node doesn't send requests to loopback, private, metadata or numeric variants"+(bad?" (wrong: "+first+")":""));

        // runtime — a reported address is only a candidate, not an immediate neighbor (transport isn't started)
        auto k=sign::generate();
        State g; g.hub_id="hub"; g.hub_key=k.public_hex; g.members["hub"]=k.public_hex;
        Config mc; mc.id="hub"; string sk=k.secret_hex; mc.sign=[sk](const string& m){ return sign::signMessage(m, sk); };
        WebRuntime::Options wo; wo.self="203.0.113.5:9100";
        WebRuntime rt(mc, g, nullptr, wo);
        bool r1=rt.offerPeer("169.254.169.254:80"), r2=rt.offerPeer("127.0.0.1:6379"), r3=rt.offerPeer("10.1.2.3:9100");
        bool r4=rt.offerPeer("198.51.100.7:9100"), r5=rt.offerPeer("198.51.100.7:9100"), r6=rt.offerPeer("198.51.100.7:0");
        int junk=0; for(int i=0;i<200;i++) if(rt.offerPeer("198.51.100."+to_string(i%250)+":"+to_string(10000+i))) junk++;
        WebRuntime::Options lo; lo.self="127.0.0.1:9100";
        WebRuntime rl(mc, g, nullptr, lo);
        bool l1=rl.offerPeer("127.0.0.1:9101");
        // startup warning — joining neighbors on other machines with a loopback address forms no net (the default is 127.0.0.1)
        bool w1=!selfAddressWarning("127.0.0.1:9100", {"10.0.0.3","hub.example.com"}).empty();
        bool w2= selfAddressWarning("127.0.0.1:9100", {"127.0.0.1","localhost"}).empty();      // single-machine test
        bool w3= selfAddressWarning("10.0.0.2:9100",  {"10.0.0.3"}).empty();
        CHECK(w1 && w2 && w3, "startup warning: loopback self address + neighbors on other machines requires --web-self (single-machine tests and proper addresses stay quiet)");
        // v171: TLS neighbor addresses — with the hub behind a TLS proxy, it's reachable only as https://name. Scope rules apply unchanged to the host without the prefix.
        {
            bool s1= peerScopeOk("203.0.113.5","https://hub.example.com"), s2=!peerScopeOk("203.0.113.5","https://127.0.0.1"),
                 s3=!peerScopeOk("203.0.113.5","https://169.254.169.254"), s4=!peerScopeOk("https://hub.example.org","10.0.0.8"),
                 s5=!peerScopeOk("203.0.113.5","http://hub.example.com");
            WebRuntime rh(mc, g, nullptr, wo);
            bool o1= rh.offerPeer("https://hub.example.com:443"), o2=!rh.offerPeer("https://127.0.0.1:443"),
                 o3=!rh.offerPeer("http://hub.example.com:80"), o4=!rh.offerPeer("https://10.0.0.8:443");
            bool w4= selfAddressWarning("https://hub.example.org:443", {"10.0.0.3"}).empty()
                 && !selfAddressWarning("127.0.0.1:9100", {"https://hub.example.org"}).empty();
            CHECK(s1&&s2&&s3&&s4&&s5 && o1&&o2&&o3&&o4 && w4 && rh.candidateCount()==1,
                  "\033[1mhttps:// neighbor addresses (hub behind a TLS proxy)\033[0m — public names become candidates, https://loopback, metadata, private and http:// refused, same rules for the startup warning");
        }
        CHECK(!r1 && !r2 && !r3 && r4 && !r5 && !r6 && rt.peerCount()==0 && rt.candidateCount()==64 && junk==63 && l1,
              "public node: metadata, loopback and private refused, public addresses only as candidates (neighbors "+to_string(rt.peerCount())+", candidates "+to_string(rt.candidateCount())+"/64 cap) · loopback test nodes allow loopback neighbors");
    }
    // ═══════════════════════════════════════
    sec("36. A lying hub can't expel a member by repeatedly leaving its votes out of last_commit");
    {
        // the hub (proposer) leaves e3's precommits out of last_commit every block (the quorum remains), and once e3's last_active
        //   passes evict_after it includes an eviction of e3. e3 is alive and votes every time.
        //   (JS simulator section 34 control: without this rule e3 is expelled around height 31)
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=20;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=300; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=1;i<T.n;i++) T.boot(i);
        int tried=0;
        Config hc=T.cfgFor(0);
        hc.byz_block=[&](Block& b){
            std::vector<Vote> keep; for(auto& v : b.last_commit) if(v.voter!="e3") keep.push_back(v);
            b.last_commit=keep;
            std::vector<Vote> lk; for(auto& v : b.late_commit) if(v.voter!="e3") lk.push_back(v);
            b.late_commit=lk;                                                                  // so they can't be included as late votes either
            bool has=false; for(auto& c : b.cmds) if(c.type=="evict_member") has=true;
            Command e; e.type="evict_member"; e.body=Json::object(); e.body["id"]="e3";
            if(!has && T.nodes[0]->state().check(e, T.h(0)+1).ok){ b.cmds.push_back(e); tried++; }
        };
        T.nodes[0]=make_unique<Node>(hc, T.genesis, T.dbs[0].get());
        T.run(40000);
        vector<int> all4={0,1,2,3};
        bool still=T.nodes[1]->state().isMember("e3") && T.nodes[0]->state().isMember("e3");
        // since v91 the omission rule (section 38) blocks this first, so e3's last_active never gets stale — the hub rarely even gets a chance to include an eviction (may be 0).
        //   Results for the eviction rule alone are in JS simulator section 34 (with the omission rule turned off).
        CHECK(still && T.h(1)>40,
              "even when the hub leaves out e3's votes and aims for eviction (included "+to_string(tried)+" times), e3 stays (height "+to_string(T.h(1))+")");
        CHECK(T.sameState(all4) && T.noFork(), "no fork meanwhile · four nodes' states match");
    }
    // ═══════════════════════════════════════
    sec("37. Operator fee payout — the ledger splits by work done; the hub can't pick the amounts");
    {
        auto hk=sign::generate(), al=sign::generate();
        auto hubCmd=[&](const string& type, Json body){ Command c; c.type=type; c.signer="hub"; c.body=body; c.signWith(hk.secret_hex); return c; };
        State st; st.hub_id="hub"; st.hub_key=hk.public_hex; st.members["hub"]=hk.public_hex;
        st.keys["alice"]=al.public_hex; st.bal["alice"]["USD"]=10000000; st.bal["@bank"]["USD"]=-10000000;
        auto E=[&](const Command& c){ Outcome o=st.apply(c,1); return o.ok ? string("ok") : o.error; };
        Json r0=Json::object(); r0["ref"]="pay0";
        string early=E(hubCmd("fee_payout", r0));                                         // nothing accumulated
        // joining — with a payout account. Invalid accounts and accounts for members not on the list are refused
        auto k1=sign::generate(), k2=sign::generate();
        Json am=Json::object(); Json ms=Json::object(); ms["e1"]=k1.public_hex; ms["e2"]=k2.public_hex;
        Json po=Json::object(); po["e1"]="op1"; po["e2"]="op2"; am["members"]=ms; am["payouts"]=po; am["ref"]="j1";
        Json bad=am; Json pb=po; pb["e9"]="op9"; bad["payouts"]=pb; bad["ref"]="j0";
        string rBad=E(hubCmd("add_members", bad)), rJoin=E(hubCmd("add_members", am));
        for(int k=1;k<=10;k++){ Command t=transfer("alice","bob",100000,k,al.secret_hex); E(t); }
        st.work["e1"]=30; st.work["e2"]=10; st.work["hub"]=40;                               // signing record (the consensus layer raises it every block)
        int64_t acc=st.fee_accrued, fr0=st.balance("@fee_revenue","USD");
        Json r1=Json::object(); r1["ref"]="pay1";
        string rPay=E(hubCmd("fee_payout", r1)), rAgain=E(hubCmd("fee_payout", r1));
        int64_t o1=st.balance("op1","USD"), o2=st.balance("op2","USD");
        Json ps=Json::object(); ps["operator_share_bps"]=(int64_t)10001; ps["ref"]="p1";
        string rShare=E(hubCmd("set_params", ps));
        auto sums=st.sums();
        CHECK(early=="BAD_NOTHING_TO_PAY" && rBad=="BAD_ARGS" && rJoin=="ok" && rPay=="ok" && rAgain=="DUPLICATE_REF" && rShare=="BAD_ARGS"
              && acc>0 && o1==acc/2*3/4 && o2==acc/2/4 && st.balance("@fee_revenue","USD")==fr0-o1-o2 && st.fee_accrued==0 && st.work.empty() && sums["USD"]==0,
              "50% of accumulated fees "+to_string((long long)acc)+" split 30:10 by signature count → op1 "+to_string((long long)o1)+", op2 "+to_string((long long)o2)
              +" (the hub has no payout account, so no share) · at first "+early+" · reuse "+rAgain+" · total 0");

        // on the network — signing records accumulate every block, and the payout commits identically on four nodes
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=al.public_hex; tg.bal["alice"]["USD"]=10000000; tg.bal["@bank"]["USD"]=-10000000;
        tg.payout["e1"]="op1"; tg.payout["e2"]="op2"; tg.payout["e3"]="op3";
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=300; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        Command last;
        for(int k=1;k<=20;k++){ last=transfer("alice","bob",100000,k,al.secret_hex); T.nodes[1]->submit(last); T.collect(1); T.run(150); }
        vector<int> all4={0,1,2,3};
        T.runUntil(20000,[&]{ return T.allHave(all4, last.id()); }); T.run(2000);
        int64_t nacc=T.nodes[0]->state().fee_accrued;
        Command pay; pay.type="fee_payout"; pay.signer="hub"; pay.body=Json::object(); pay.body["ref"]="np1"; pay.signWith(T.keys[0].secret_hex);
        T.nodes[0]->submit(pay); T.collect(0);
        bool paid=T.runUntil(10000,[&]{ return T.allHave(all4, pay.id()); }); T.run(1000);
        Outcome op; T.receipt(1, pay.id(), &op);
        const State& n1=T.nodes[1]->state();
        int64_t tot=n1.balance("op1","USD")+n1.balance("op2","USD")+n1.balance("op3","USD");
        T.nodes[2].reset(); T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false;          // restart — signing records and payout accounts carry over
        bool back=T.runUntil(10000,[&]{ return T.h(2)==T.h(0); }) && T.sameState(all4);
        CHECK(paid && op.ok && nacc>0 && tot>0 && tot<=nacc/2 && tot>=nacc/2-3 && back && T.noFork(),
              "network: accumulated fees "+to_string((long long)nacc)+" → payout of "+to_string((long long)tot)+" to three operators committed, state matches after restart too");
    }
    // ═══════════════════════════════════════
    sec("38. A lying hub can't cut one edge's share by leaving only that edge's votes out of last_commit");
    {
        auto mk=[&](Sim& T, bool byz){
            T.ids={"hub","e1","e2","e3"}; T.n=4;
            for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
            T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
            State& tg=T.genesis;
            tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
            for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
            tg.params.evict_after=1000;
            T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
            T.base.idle_block_ms=300; T.base.rebroadcast_ms=200; T.base.status_ms=400;
            T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
            for(int i=1;i<T.n;i++) T.boot(i);
            Config hc=T.cfgFor(0);
            if(byz) hc.byz_block=[](Block& b){
                std::vector<Vote> k; for(auto& v : b.last_commit) if(v.voter!="e3") k.push_back(v); b.last_commit=k;
                std::vector<Vote> l; for(auto& v : b.late_commit) if(v.voter!="e3") l.push_back(v); b.late_commit=l;   // so they can't be included as late votes either
            };
            T.nodes[0]=make_unique<Node>(hc, T.genesis, T.dbs[0].get());
            T.run(30000);
        };
        Sim A; mk(A, true);
        auto wOf=[](const State& s, const string& m)->uint64_t{ auto it=s.work.find(m); return it==s.work.end()?0:it->second; };
        uint64_t e1=wOf(A.nodes[1]->state(),"e1"), e3=wOf(A.nodes[1]->state(),"e3");
        vector<int> all4={0,1,2,3};
        CHECK(e3*100 >= e1*45 && A.noFork() && A.sameState(all4) && A.h(1)>30,
              "even if the hub leaves out e3's votes every time, two blocks in a row are refused → signing record e3 "+to_string(e3)+" / e1 "+to_string(e1)+" (height "+to_string(A.h(1))+")");
        Sim B; mk(B, false);
        uint64_t seen=0, hub=0;
        for(uint64_t k=1;k<=B.h(1);k++){ Cert c=B.nodes[1]->cert(k); if(c.block.hash.empty()) continue; seen++; if(c.block.proposer=="hub") hub++; }
        CHECK(seen>0 && hub*100>=seen*90, "no needless refusals on an honest network — the hub makes "+to_string(seen?hub*100/seen:0)+"% of blocks");
    }
    // ═══════════════════════════════════════
    sec("39. Distant edges — get a signing record (operator share) even though their precommits always arrive late");
    {
        // e3 is 300ms one way. When an honest hub makes the next block right after a commit (100ms), e3's precommits always arrive after that.
        //   (JS simulator section 37 control: without late_commit, e3 0 / e1 195)
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000;
        T.base.propose_timeout_ms=1500; T.base.vote_timeout_ms=1000; T.base.round_step_ms=500;
        T.base.idle_block_ms=300; T.base.rebroadcast_ms=1000; T.base.status_ms=2000;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=100;
        T.lat=[](int a,int b)->int64_t{ return (a==3||b==3) ? 300 : 5; };
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(60000);
        T.nodes[2].reset(); T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false; T.run(5000);   // restart — late votes verified with the previous certificate
        auto wOf=[](const State& s, const string& m)->uint64_t{ auto it=s.work.find(m); return it==s.work.end()?0:it->second; };
        uint64_t e1=wOf(T.nodes[1]->state(),"e1"), e3=wOf(T.nodes[1]->state(),"e3");
        vector<int> near={0,1,2};
        CHECK(e1>50 && e3*100>=e1*90, "late precommits from e3 at 300ms one way are included in the next block → signing record e3 "+to_string(e3)+" / e1 "+to_string(e1));
        CHECK(T.noFork() && T.sameState(near), "no fork meanwhile · states match, including the restarted node");
    }
    // ═══════════════════════════════════════
    sec("40. A distant edge isn't expelled as 'dead' — that edge is the quorum when the hub dies");
    {
        // e3 is 700ms one way — its votes are always more than two blocks late and fit in neither last_commit nor late_commit. evict_after is the default 20.
        //   (JS simulator section 38 control: e3 is expelled, and when the hub dies the remaining two can't form a quorum and stall)
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        T.base.propose_timeout_ms=1500; T.base.vote_timeout_ms=1000; T.base.round_step_ms=500;
        T.base.idle_block_ms=300; T.base.rebroadcast_ms=1000; T.base.status_ms=2000;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=100;
        T.lat=[](int a,int b)->int64_t{ return (a==3||b==3) ? 700 : 5; };
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(40000);
        bool member=T.nodes[1]->state().isMember("e3");
        uint64_t h0=T.h(1);
        T.down[0]=true; T.run(40000);                                                       // the hub dies
        uint64_t h1=T.h(1);
        CHECK(member && h0>30, "distant e3 (700ms one way), voting every time, stays in the committee (height "+to_string(h0)+")");
        CHECK(h1>h0+5 && T.noFork(), "even with the hub dead, e1, e2 and e3 carry on committing (height "+to_string(h0)+" → "+to_string(h1)+"), no fork");
    }
    // ═══════════════════════════════════════
    sec("41. Unauthenticated /web/msg — batches of forged signatures can't force signature checks inside the consensus lock");
    {
        // 1000 votes bearing member e1's name, with only the signatures garbage. Before, all were checked inside the consensus lock.
        auto hk=sign::generate(), k1=sign::generate();
        State g; g.hub_id="hub"; g.hub_key=hk.public_hex; g.members["hub"]=hk.public_hex; g.members["e1"]=k1.public_hex;
        Config mc; mc.id="hub"; string sk=hk.secret_hex; mc.sign=[sk](const string& m){ return sign::signMessage(m, sk); };
        WebRuntime::Options wo; wo.self="127.0.0.1:9100";
        WebRuntime rt(mc, g, nullptr, wo);
        Json junk=Json::object(); Json arr=Json::array();
        for(int i=0;i<1000;i++){
            Vote v; v.type=PREVOTE; v.height=1; v.round=i; v.block=""; v.voter="e1"; v.sig=crypto::random_hex(64);
            Json m=Json::object(); m["t"]="vote"; m["v"]=v.toJson(); arr.push(m);
        }
        junk["from"]="127.0.0.1:9101"; junk["msgs"]=arr;
        auto t0=std::chrono::steady_clock::now();
        Json r1=rt.handleIncoming(junk);
        auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count();
        // normal votes are still accepted
        Vote ok; ok.type=PREVOTE; ok.height=1; ok.round=0; ok.block=""; ok.voter="e1"; ok.sig=sign::signMessage(ok.msgFor(""), k1.secret_hex);
        Json good=Json::object(); Json ga=Json::array(); Json gm=Json::object(); gm["t"]="vote"; gm["v"]=ok.toJson(); ga.push(gm);
        good["from"]="127.0.0.1:9101"; good["msgs"]=ga;
        Json r2=rt.handleIncoming(good);
        CHECK(r1.get_int("accepted")==0 && rt.badSigs()==64 && r2.get_int("accepted")==1,
              "1000 forged votes: signatures checked (outside the lock) for only 64 and the rest dropped ("+to_string((long long)ms)+"ms) · normal votes accepted");
        Json st=rt.statusJson();
        CHECK(st.get_int("bad_sigs")==64 && st.get_int("height")==0, "visible as bad_sigs in status · node state unchanged");

        // other shapes — certificates with forged precommits, a real proposal with forged POL votes attached, forged emergency reconfigurations
        WebRuntime rt2(mc, g, nullptr, wo);
        Json mix=Json::array();
        auto fake=[&](int type, int round){ Vote v; v.type=type; v.height=1; v.round=round; v.block=string(64,'a'); v.voter="e1"; v.sig=crypto::random_hex(64); return v; };
        for(int i=0;i<40;i++){
            Cert cf; cf.block.height=1; cf.block.prev=ZERO(); cf.block.proposer="hub"; cf.block.ts=i; cf.block.hash=cf.block.computeHash();
            for(int j=0;j<20;j++){ Vote v=fake(PRECOMMIT,j); v.block=cf.block.hash; cf.precommits.push_back(v); }
            Json m=Json::object(); m["t"]="cert"; m["c"]=cf.toJson(); mix.push(m);
        }
        Proposal pr; pr.height=1; pr.round=0; pr.block.height=1; pr.block.prev=ZERO(); pr.block.proposer="hub"; pr.block.hash=pr.block.computeHash();
        pr.proposer="hub"; pr.sig=sign::signMessage(pr.msgFor(""), hk.secret_hex);
        for(int i=0;i<40;i++){
            Json m=Json::object(); m["t"]="proposal"; m["p"]=pr.toJson(); m["rb"]=(int64_t)i;
            Json pol=Json::array(); for(int j=0;j<16;j++) pol.push(fake(PREVOTE,j).toJson()); m["pol"]=pol; mix.push(m);
        }
        for(int i=0;i<40;i++){
            Json m=Json::object(); m["t"]="reconfig"; m["height"]=(int64_t)0; m["state_hash"]=crypto::random_hex(32);
            Json ms=Json::object(); ms["x"]=k1.public_hex; m["members"]=ms; m["sig"]=crypto::random_hex(64); mix.push(m);
        }
        Json mb=Json::object(); mb["from"]="127.0.0.1:9101"; mb["msgs"]=mix;
        Json r3=rt2.handleIncoming(mb);
        CHECK(r3.get_int("accepted")==0 && rt2.badSigs()==64 && rt2.statusJson().get_int("height")==0,
              "120 forged certificates, proposals with forged POL and forged reconfigurations are also filtered outside the lock (stops at 64 failed checks)");
    }
    // ═══════════════════════════════════════
    sec("42. Garbage commands can't make the store be read and written inside the consensus lock");
    {
        auto hk=sign::generate(), al=sign::generate(), rnd=sign::generate();
        auto cs=std::make_shared<CountStore>(); Database db(cs);
        State g; g.hub_id="hub"; g.hub_key=hk.public_hex; g.members["hub"]=hk.public_hex;
        g.keys["alice"]=al.public_hex; g.bal["alice"]["USD"]=100000; g.bal["@bank"]["USD"]=-100000; g.nonces["alice"]=5;
        Config mc; mc.id="hub"; string sk=hk.secret_hex; mc.sign=[sk](const string& m){ return sign::signMessage(m, sk); };
        Node n(mc, g, &db);
        int g0=cs->rget.load();
        for(int i=0;i<1000;i++){
            Command bad=transfer("alice","bob",1+i,6,rnd.secret_hex);                 // signed with another key — not alice's signature
            Json m=Json::object(); m["t"]="tx"; m["cmd"]=bad.toJson(); n.onMessage(m, 1000);
            Command nobody=transfer("nobody","bob",1+i,1,rnd.secret_hex);              // an account with no key
            Json m2=Json::object(); m2["t"]="tx"; m2["cmd"]=nobody.toJson(); n.onMessage(m2, 1000);
        }
        int reads=cs->rget.load()-g0;
        Command good=transfer("alice","bob",100,6,al.secret_hex);
        string w=n.submit(good);
        CHECK(reads==0 && w.empty() && n.mempoolSize()==1,
              "2000 commands with bad signatures or no key: "+to_string(reads)+" result-record store reads · normal commands accepted");
        // a user with a key endlessly sends commands signed with past nonces — "lost double spend" result writes only within the per-second limit
        int p0=cs->rput.load();
        for(int i=0;i<1000;i++){ Command old=transfer("alice","bob",1+i,1+(i%5),al.secret_hex); n.submit(old); }
        int writes=cs->rput.load()-p0;
        CHECK(writes<=200 && writes>0, "1000 past-nonce commands → "+to_string(writes)+" result-record writes (limit 200)");

        // light proofs — unauthenticated path, overall per-second limit (default 50, accumulating up to 100)
        WebRuntime::Options po; po.self="127.0.0.1:9100";
        WebRuntime prt(mc, g, nullptr, po);
        int okN=0, limited=0;
        for(int i=0;i<300;i++){ Json pr=prt.proof("alice"); if(pr.has("error")) limited++; else if(pr.has("root")) okN++; }
        CHECK(okN>=90 && okN<=110 && limited==300-okN, "300 light proofs in a row → "+to_string(okN)+" answered and the rest RATE_LIMITED (429)");
    }
    // ═══════════════════════════════════════
    sec("43. Very distant edges — even votes several blocks late are credited if within the last 8 heights (without duplicates)");
    {
        // (JS simulator section 39 control: looking only at the block before last, 700ms one way gives e3 1 / e1 194)
        auto runFar=[&](int64_t lat, uint64_t& e1, uint64_t& e3, int& dup, bool& ok){
            Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
            for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
            T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
            State& tg=T.genesis;
            tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
            for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
            T.base.propose_timeout_ms=1500; T.base.vote_timeout_ms=1000; T.base.round_step_ms=500;
            T.base.idle_block_ms=300; T.base.rebroadcast_ms=1000; T.base.status_ms=2000;
            T.base.stall_ms=1000000000; T.base.min_block_gap_ms=100;
            T.lat=[lat](int a,int b)->int64_t{ return (a==3||b==3) ? lat : 5; };
            for(int i=0;i<T.n;i++) T.boot(i);
            T.run(60000);
            T.nodes[2].reset(); T.down[2]=true; T.run(500); T.boot(2); T.down[2]=false; T.run(5000);   // restart — verification data rebuilt from certificates
            auto wOf=[](const State& s, const string& m)->uint64_t{ auto it=s.work.find(m); return it==s.work.end()?0:it->second; };
            e1=wOf(T.nodes[1]->state(),"e1"); e3=wOf(T.nodes[1]->state(),"e3");
            std::set<uint64_t> seenH; dup=0;
            for(uint64_t k=1;k<=T.h(1);k++){
                Cert c=T.nodes[1]->cert(k); if(c.block.hash.empty()) continue;
                for(auto& v : c.block.last_commit) if(v.voter=="e3"){ if(!seenH.insert(v.height).second) dup++; }
                for(auto& v : c.block.late_commit) if(v.voter=="e3"){ if(!seenH.insert(v.height).second) dup++; }
            }
            vector<int> near={0,1,2};
            ok=T.noFork() && T.sameState(near);
        };
        uint64_t a1,a3,b1,b3; int ad,bd; bool aok,bok;
        runFar(700, a1,a3,ad,aok); runFar(1200, b1,b3,bd,bok);
        CHECK(a1>50 && a3*100>=a1*90 && ad==0 && aok, "700ms one way: e3 "+to_string(a3)+" / e1 "+to_string(a1)+" · same vote recorded twice "+to_string(ad)+" · state matches after restart");
        CHECK(b1>50 && b3*100>=b1*85 && bd==0 && bok, "1200ms one way: e3 "+to_string(b3)+" / e1 "+to_string(b1)+" · duplicates "+to_string(bd));
    }
    // ═══════════════════════════════════════
    sec("44. Recovery key (optional) — if you lose your key, with a recovery key you chose, after a wait, so the owner can block it");
    {
        auto ak=sign::generate(), rk=sign::generate(), nk=sign::generate(), nk2=sign::generate(), hk=sign::generate();
        auto sc=[&](const string& type, const string& signer, Json body, const string& sk){ Command c; c.type=type; c.signer=signer; c.body=body; c.signWith(sk); return c; };
        auto B=[&](const string& pk, int64_t n){ Json b=Json::object(); b["account"]="alice"; if(!pk.empty() || pk=="") b["pubkey"]=pk; b["nonce"]=n; return b; };
        State st; st.hub_id="hub"; st.hub_key=hk.public_hex; st.members["hub"]=hk.public_hex;
        st.keys["alice"]=ak.public_hex; st.keys["carol"]=nk2.public_hex; st.bal["alice"]["USD"]=100000; st.bal["@bank"]["USD"]=-100000;
        auto E=[&](const Command& cmd, uint64_t h){ Outcome o=st.apply(cmd,h); return o.ok ? string("ok") : o.error; };
        int64_t n=0;
        Json sb=B(rk.public_hex,n+1); sb["delay"]=(int64_t)999;
        string shortD=E(sc("set_recovery","alice",sb,ak.secret_hex),10);
        Json sb2=B(rk.public_hex,++n); sb2["delay"]=(int64_t)1000;
        string set=E(sc("set_recovery","alice",sb2,ak.secret_hex),10);
        string wrongKey=E(sc("recover_key","alice",B(nk.public_hex,n+1),ak.secret_hex),20);
        string start=E(sc("recover_key","alice",B(nk.public_hex,++n),rk.secret_hex),20);
        bool stillOld=st.keys["alice"]==ak.public_hex;
        string early=E(sc("recover_key","alice",B(nk.public_hex,n+1),rk.secret_hex),500);
        Json cb=Json::object(); cb["account"]="alice"; cb["nonce"]=++n;
        string cancel=E(sc("cancel_recovery","alice",cb,ak.secret_hex),510);
        string restart=E(sc("recover_key","alice",B(nk.public_hex,++n),rk.secret_hex),1100);
        bool keyStill=st.keys["alice"]==ak.public_hex;
        string rot=E(sc("rotate_key","alice",B(nk2.public_hex,++n),ak.secret_hex),1200);
        bool pendGone=!st.pending_rec.count("alice");
        string s2=E(sc("recover_key","alice",B(nk.public_hex,++n),rk.secret_hex),2000);
        string fin=E(sc("recover_key","alice",B(nk.public_hex,++n),rk.secret_hex),3000);
        string oldDead=E(transfer("alice","bob",100,n+1,nk2.secret_hex),3001), newOk=E(transfer("alice","bob",100,n+1,nk.secret_hex),3001);
        Json carol=Json::object(); carol["account"]="carol"; carol["pubkey"]=nk.public_hex; carol["nonce"]=(int64_t)1;
        string none=E(sc("recover_key","carol",carol,rk.secret_hex),10);
        // the recovery key is carried in the account leaf (light proof)
        Json leaf=st.leafValue("a:alice");
        CHECK(shortD=="BAD_ARGS" && set=="ok" && wrongKey=="BAD_RECOVERY_SIGNATURE" && start=="ok" && stillOld && early=="BAD_RECOVERY_NOT_DUE"
              && cancel=="ok" && restart=="ok" && keyStill && rot=="ok" && pendGone && s2=="ok" && fin=="ok" && st.keys["alice"]==nk.public_hex
              && oldDead=="BAD_USER_SIGNATURE" && newOk=="ok" && none=="BAD_NO_RECOVERY" && leaf.has("rec"),
              "below the wait "+shortD+" · with another key "+wrongKey+" · before the deadline "+early+" · the owner's cancel or key change ends the recovery · new key after the wait "+fin+" · old key "+oldDead+" · account without a recovery key "+none);

        // on the network — the recovery start commits (block verification cmdSigsOk accepts recovery-key signatures), and the recovery in progress survives a restart
        Sim T; T.ids={"hub","e1","e2","e3"}; T.n=4;
        for(int i=0;i<T.n;i++){ T.keys.push_back(sign::generate()); T.dbs.push_back(make_unique<Database>(Database::memory())); }
        T.nodes.resize(T.n); T.down.assign(T.n,false); T.seen.resize(T.n);
        State& tg=T.genesis;
        tg.hub_id="hub"; tg.hub_key=T.keys[0].public_hex; tg.last_proposer="hub";
        for(int i=0;i<T.n;i++) tg.members[T.ids[i]]=T.keys[i].public_hex;
        tg.params.evict_after=1000; tg.keys["alice"]=ak.public_hex; tg.bal["alice"]["USD"]=100000; tg.bal["@bank"]["USD"]=-100000;
        T.base.propose_timeout_ms=300; T.base.vote_timeout_ms=200; T.base.round_step_ms=100;
        T.base.idle_block_ms=300; T.base.rebroadcast_ms=200; T.base.status_ms=400;
        T.base.stall_ms=1000000000; T.base.min_block_gap_ms=30;
        for(int i=0;i<T.n;i++) T.boot(i);
        T.run(1000);
        vector<int> all4={0,1,2,3};
        Json r1=B(rk.public_hex,1); r1["delay"]=(int64_t)1000;
        Command c1=sc("set_recovery","alice",r1,ak.secret_hex);
        T.nodes[1]->submit(c1); T.collect(1); T.runUntil(10000,[&]{ return T.allHave(all4, c1.id()); });
        Command c2=sc("recover_key","alice",B(nk.public_hex,2),rk.secret_hex);
        T.nodes[2]->submit(c2); T.collect(2);
        bool ok2=T.runUntil(10000,[&]{ return T.allHave(all4, c2.id()); }); T.run(1000);
        Outcome o2; T.receipt(0, c2.id(), &o2);
        T.nodes[3].reset(); T.down[3]=true; T.run(500); T.boot(3); T.down[3]=false;
        bool back=T.runUntil(10000,[&]{ return T.h(3)==T.h(0) && T.sameState(all4); });
        const State& s3=T.nodes[3]->state();
        auto pd=s3.pending_rec.find("alice");
        CHECK(ok2 && o2.ok && back && pd!=s3.pending_rec.end() && pd->second.first==nk.public_hex && s3.keys.at("alice")==ak.public_hex && T.noFork(),
              "network: recovery start committed on four nodes, the restarted node also remembers the recovery in progress (still the old key)");
        // so the owner can notice — the recovery in progress shows in balance lookups (recoveryJson) and the proven account leaf
        Json rj=s3.recoveryJson("alice", s3.height+1);
        Json lf=s3.leafValue("a:alice");
        bool shown = rj.has("pending") && rj.obj.at("pending").get_str("pub")==nk.public_hex
                  && rj.obj.at("pending").get_int("due_at")==rj.obj.at("pending").get_int("started_at")+1000
                  && rj.obj.at("pending").get_int("blocks_left")>900 && lf.has("prec") && lf.obj.at("prec").get_str("pub")==nk.public_hex;
        Json noRec=s3.recoveryJson("bob", s3.height+1);
        CHECK(shown && noRec.obj.empty(), "the recovery in progress shows in balance lookups and the proven account leaf ("+to_string((long long)rj.obj.at("pending").get_int("blocks_left"))+" blocks left) — the wallet warns and exits with code 5");
    }
    cout<<"\n╔══════════════════════════════════════════════╗\n";
    printf("║   PASS: %-3d   FAIL: %-3d                      ║\n",PASS,FAIL);
    cout<<"╚══════════════════════════════════════════════╝\n";
    cout<<(FAIL==0?"\033[32mweb consensus verification passed\033[0m\n\n":"\033[31msome checks failed\033[0m\n\n");
    return FAIL==0?0:1;
}
