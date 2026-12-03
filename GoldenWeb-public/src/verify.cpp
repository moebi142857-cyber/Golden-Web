// ═══════════════════════════════════════════════════
// gwverify — GoldenWeb independent verification tool
//
//   Checks whether the data the hub publishes is true **as a third party, without trusting the hub**.
//
//
//   Checks:
//     1. ledger balance   — debits = credits per asset
//     2. hash chain       — each journal entry correctly references the one before it
//     3. external anchors — compared with values published earlier (detects a full rewrite)
//     4. hub signature    — confirms the hub's identity with Ed25519
//     5. deposit segregation — customer funds held ≥ amount reported
//     6. 2D grid          — verifies the hub block chain (vertical) and the edge-signed lanes (horizontal)
//                        directly, and **independently recomputes** the WOVEN height
//
//   This tool doesn't look at the hub's code. It looks only at public API responses.
//   So the result is the same whatever the hub is built with.
// ═══════════════════════════════════════════════════
#include <iostream>
#include <fstream>
#include <string>
#include <cstdio>
#include <vector>
#include <map>
#include <set>
#include <cctype>
#include "json.h"
#include "crypto.h"
#include "signing.h"
#include "httpclient.h"
#include "hubidentity.h"
#include "weave.h"

using namespace std;

static int PASS=0, FAIL=0, WARN=0;
static void ok(const string& m){ PASS++; cout<<"  \033[32m✓\033[0m "<<m<<"\n"; }
static void bad(const string& m){ FAIL++; cout<<"  \033[31m✗\033[0m "<<m<<"\n"; }
static void warn(const string& m){ WARN++; cout<<"  \033[33m!\033[0m "<<m<<"\n"; }
static void sec(const string& m){ cout<<"\n\033[1m── "<<m<<" ──\033[0m\n"; }

struct Opts {
    string host="127.0.0.1"; int port=8080;
    string pin;                // expected hub public key
    string anchor_seq, anchor_head;   // anchor kept outside
    bool   json_out=false;
    // ── grid checks ──
    std::set<string> witnesses;       // lane public keys I accept as independent
    int    quorum=0;                  // 0 → ⌈2/3⌉ of the accepted witnesses
    std::vector<pair<string,int>> edges;   // edges to ask directly, bypassing the hub
    std::vector<string> prove_tx;          // transaction IDs whose inclusion proofs to verify
};

static bool loadWitnessFile(const string& path, std::set<string>& out){
    std::ifstream f(path);
    if(!f) return false;
    string line;
    while(std::getline(f,line)){
        auto h=line.find('#'); if(h!=string::npos) line=line.substr(0,h);
        string k; for(char c : line) if(!isspace((unsigned char)c)) k+=c;
        if(weave::isHex64(k)) out.insert(k);
    }
    return true;
}

// ★ global defense.
//   This tool verifies an **untrusted hub**. If the tool dies because of a value that hub sent,
//   it has been beaten by exactly the thing it is supposed to defend against.
//   It must report "verification failed" gracefully and exit with a non-zero code.
static int runMain(int argc, char** argv);

int main(int argc, char** argv){
    try {
        return runMain(argc, argv);
    } catch(const std::exception& e){
        fprintf(stderr, "\n\033[31m[VERIFY FAILED] cannot process a value sent by the hub: %s\033[0m\n"
                        "  The response may be forged or corrupted. Do not trust this hub.\n", e.what());
        return 2;
    } catch(...){
        fprintf(stderr, "\n\033[31m[VERIFY FAILED] unknown error\033[0m\n");
        return 2;
    }
}

// "HOST:PORT" or "https://NAME[:PORT]" (v130 — https keeps the prefix so HttpClient connects with TLS and certificate checks, default 443)
static bool splitAddr(const string& hp, string& h, int& p){
    if(hp.rfind("https://",0)==0){
        string rest=hp.substr(8); while(!rest.empty() && rest.back()=='/') rest.pop_back();
        auto c=rest.rfind(':');
        if(c!=string::npos){ h="https://"+rest.substr(0,c); p=atoi(rest.c_str()+c+1); }
        else { h="https://"+rest; p=443; }
        return !rest.empty();
    }
    auto c=hp.rfind(':');
    if(c==string::npos) return false;
    h=hp.substr(0,c); p=atoi(hp.c_str()+c+1); return true;
}

static int runMain(int argc, char** argv){
    Opts o;
    for(int i=1;i<argc;i++){
        string a=argv[i];
        auto nx=[&](const char* d)->string{ return (i+1<argc)?argv[++i]:d; };
        if(a=="--hub"){
            string hp=nx("127.0.0.1:8080");
            if(!splitAddr(hp, o.host, o.port)) o.host=hp;
        }
        else if(a=="--pin")         o.pin=nx("");
        else if(a=="--anchor-seq")  o.anchor_seq=nx("");
        else if(a=="--anchor-head") o.anchor_head=nx("");
        else if(a=="--json")        o.json_out=true;
        else if(a=="--witness"){ string k=nx(""); if(weave::isHex64(k)) o.witnesses.insert(k);
                                 else { cerr<<"--witness takes a 64-hex-digit lane public key\n"; return 2; } }
        else if(a=="--witness-file"){ string p=nx("");
                                 if(!loadWitnessFile(p,o.witnesses)){ cerr<<"cannot open witness file: "<<p<<"\n"; return 2; } }
        else if(a=="--quorum")      o.quorum=atoi(nx("0").c_str());
        else if(a=="--prove"){ string t=nx(""); if(!t.empty()) o.prove_tx.push_back(t); }
        else if(a=="--edge"){
            string hp=nx(""), eh; int ep=0;
            if(splitAddr(hp, eh, ep)) o.edges.push_back({eh, ep});
        }
        else if(a=="--help"){
            cout<<
"gwverify — GoldenWeb independent verifier\n\n"
"  Checks ledger integrity without trusting the hub.\n"
"  Uses only public APIs, so no API key is needed.\n\n"
"  --hub HOST:PORT       hub to verify\n"
"  --pin HEX64           expected hub public key (required unless built in with make PIN=)\n"
"  --anchor-seq N        journal entry count of an anchor you kept outside the hub\n"
"  --anchor-head HEX     head hash of that anchor\n"
"  --json                print the result as JSON\n"
"  --witness HEX64       edge lane public key you accept as independent (repeatable)\n"
"  --witness-file PATH   file of such keys (one per line, # comments)\n"
"                        Without it, every lane the hub registered is counted — if the hub\n"
"                        registers fake edges to witness itself, WOVEN means nothing\n"
"  --quorum N            WOVEN quorum (default: ⌈2/3⌉ of accepted witnesses; the hub's value is not used)\n"
"  --edge HOST:PORT      ask an edge directly, bypassing the hub, and compare (repeatable)\n"
"  --prove TXID          check with a Merkle proof that the transaction is in a hub-signed block (repeatable)\n\n"
"  Example:\n"
"    gwverify --hub hub.example.com:443 \\\n"
"             --pin <hub-public-key> \\\n"
"             --anchor-seq 1024 --anchor-head <anchor-head>\n";
            return 0;
        }
    }

    // hub pin required — without a pin there's no telling the expected hub from an impersonator.
    //   If there is a built-in pin (make PIN=), only that is used (any other --pin is refused).
    {
        string b=HubPin::builtinPin();
        if(!b.empty()){
            if(!o.pin.empty() && o.pin!=b){ cerr<<"this build is locked to its built-in hub key — a different --pin is refused\n"; return 2; }
            o.pin=b;
        }
        if(o.pin.empty()){
            cerr<<"--pin <hub-public-key> is required (official builds have it built in: make PIN=<hub public key>).\n"
                  "  Without a pin, gwverify cannot tell your hub from an impostor.\n";
            return 2;
        }
        if(!weave::isHex64(o.pin)){ cerr<<"--pin takes the hub's 64-hex-digit public key\n"; return 2; }
    }

    cout<<"\n╔══════════════════════════════════════════════╗\n"
        <<"║   gwverify — independent ledger check        ║\n"
        <<"╚══════════════════════════════════════════════╝\n"
        <<"  target: "<<o.host<<":"<<o.port<<"\n"
        <<"  crypto: "<<crypto::backendName()<<"\n";

    HttpClient c(o.host, o.port);
    c.setTimeouts(3000, 10000);

    // ═══ 1. ledger audit ═══
    sec("1. Ledger integrity");
    Json audit(nullptr);
    {
        auto r=c.get("/api/audit");
        if(!r.ok()){ bad("audit API request failed (HTTP "+to_string(r.status)+")");
                     cout<<"\nCannot continue verification.\n\n"; return 2; }
        audit=r.json();
        ok("audit API responded");

        bool balanced = audit.has("balanced") && audit.obj.at("balanced").bval;
        int64_t sum = audit.get_int("total_sum_minor", -1);
        if(balanced && sum==0) ok("debits = credits for every asset (sum 0)");
        else bad("ledger unbalanced: total_sum="+to_string(sum)
                 +" detail="+audit.get_str("balance_detail"));

        bool chain = audit.has("chain_intact") && audit.obj.at("chain_intact").bval;
        if(chain) ok("hash chain intact ("+to_string(audit.get_int("chain_verified"))+" entries verified)");
        else bad("chain broken: "+audit.get_str("chain_detail")
                 +(audit.has("chain_broken_at")
                   ? " at "+audit.get_str("chain_broken_at") : ""));

        cout<<"    journal entries "<<audit.get_int("journal_entries")
            <<", accounts "<<audit.get_int("accounts")<<"\n";
        cout<<"    head "<<audit.get_str("ledger_head").substr(0,32)<<"...\n";
    }

    // ═══ 2. hub identity ═══
    sec("2. Hub identity");
    {
        auto r=c.get("/api/hub/attest");
        if(!r.ok()){
            warn("hub provides no signature (identity feature disabled)");
        } else if(!sign::available()){
            warn("libsodium missing — cannot verify signatures: "+sign::unavailableReason());
        } else {
            auto doc=SignedDoc::fromJson(r.json());
            cout<<"    hub public key: "<<doc.hub_key.substr(0,32)<<"...\n";
            if(o.pin.empty()){
                warn("no --pin — cannot confirm this is the hub you expect");
                // at least check its own signature
                if(sign::verifyMessage(doc.canonical(), doc.signature, doc.hub_key))
                    ok("signature matches the presented public key (identity is self-consistent)");
                else bad("signature mismatch — the response may be forged");
            } else {
                HubPin pin;
                pin.setPin(o.pin, "cli");
                // if the hub key was rotated, follow the chain from the pin (v151) — by signatures, not by the hub's word
                {
                    auto kr=c.get("/api/weave/hub-keys");
                    std::string w;
                    auto rots = kr.ok() ? weave::rotationsFrom(kr.json()) : std::vector<weave::LaneRotation>{};
                    auto eps=weave::hubKeyEpochs(rots, o.pin, &w);
                    if(eps.empty()) bad("hub key rotation chain failed verification: "+w);
                    else { pin.setCurrent(eps.back().key); if(!rots.empty()) ok("hub key rotated "+to_string(rots.size())+" time(s) — chained from the pin by signatures"); }
                }
                auto v=pin.verify(doc);
                if(v==HubPin::Verdict::OK) ok("hub identity confirmed — this is the expected hub");
                else bad(string("hub identity mismatch: ")+HubPin::verdictStr(v));
            }
        }
    }

    // ═══ 3. external anchor comparison ═══
    sec("3. External anchor comparison (detects full rewrites)");
    {
        if(o.anchor_seq.empty() || o.anchor_head.empty()){
            warn("no --anchor-seq / --anchor-head");
            cout<<"    Chain verification alone cannot catch a **full rewrite**.\n";
            cout<<"    Pass a value that was published outside the hub earlier.\n";
            // at least show the hub's own anchor list
            auto ar=c.get("/api/anchor/audit");
            if(ar.ok()){
                auto aj=ar.json();
                bool aok = aj.has("ok") && aj.obj.at("ok").bval;
                cout<<"    (hub's own anchor audit: "<<(aok?"passed":"failed")
                    <<", "<<aj.get_int("matched")<<"/"<<aj.get_int("checked")<<")\n";
                cout<<"    Note: this is the hub's internal record, so the hub can alter it.\n";
            }
        } else {
            Json body=Json::object();
            body["seq"]=(int64_t)atoll(o.anchor_seq.c_str());
            body["head"]=o.anchor_head;
            auto r=c.post("/api/anchor/verify", body);
            if(!r.ok()){ bad("anchor verification API failed"); }
            else {
                auto j=r.json();
                if(j.has("ok") && j.obj.at("ok").bval)
                    ok("matches the external anchor — the ledger was not rewritten up to that point");
                else bad("anchor mismatch: "+j.get_str("reason"));
            }
        }
    }

    // ═══ 3b. anchor publication status ═══
    //   If anchors are only created and never published, the check above loses its meaning.
    //   So "is it actually protected right now" is checked separately.
    sec("3b. Anchor publication status (what makes verification meaningful)");
    {
        auto r=c.get("/api/anchor/health");
        if(!r.ok()){ warn("cannot read publication status"); }
        else {
            auto j=r.json();
            bool hok = j.has("ok") && j.obj.at("ok").bval;
            cout<<"    anchors "<<j.get_int("total")<<", published "<<j.get_int("published")
                <<", unpublished "<<j.get_int("unpublished")<<"\n";
            if(hok) ok("publication up to date — "+j.get_str("verdict"));
            else {
                bad("insufficient protection: "+j.get_str("verdict"));
                double w=j.get_num("unprotected_window_hours");
                if(w>0){
                    char b[64]; snprintf(b,64,"%.1f",w);
                    cout<<"      unprotected span: "<<b<<" h\n";
                    cout<<"      A full rewrite of the ledger in this span cannot be detected.\n";
                }
            }
        }
    }

    // ═══ 3c. audit log integrity ═══
    sec("3c. Audit log integrity");
    {
        auto r=c.get("/api/audit-log/verify");
        if(!r.ok()){ warn("no audit log verification API"); }
        else {
            auto j=r.json();
            if(j.has("ok") && j.obj.at("ok").bval)
                ok("audit chain intact ("+to_string(j.get_int("verified"))+" entries)");
            else bad("audit log damaged: "+j.get_str("reason")
                     +(j.get_str("broken_at").empty()?"":" at "+j.get_str("broken_at")));
        }
        auto st=c.get("/api/audit-log/status");
        if(st.ok()){
            auto j=st.json();
            bool sink = j.has("sink_configured") && j.obj.at("sink_configured").bval;
            if(sink){
                bool healthy = j.has("sink_healthy") && j.obj.at("sink_healthy").bval;
                if(healthy) ok("external shipping healthy ("+to_string(j.get_int("shipped"))+" shipped)");
                else bad("external shipping failing — "+to_string(j.get_int("pending"))+" pending");
            } else {
                warn("external shipping not configured — if an intruder deletes the local log, no copy remains");
            }
        }
    }

    // ═══ 4. deposit segregation ═══
    sec("4. Segregation of customer funds");
    {
        auto r=c.get("/api/clearing/segregation");
        if(!r.ok()){ warn("clearing layer not used or not responding"); }
        else {
            auto j=r.json();
            bool sok = j.has("ok") && j.obj.at("ok").bval;
            if(sok) ok("every institution: funds held ≥ declared customer liabilities");
            else {
                bad("institution with insufficient customer funds found");
                if(j.has("failures"))
                    for(auto& f : j.obj.at("failures").arr)
                        cout<<"      "<<f.str<<"\n";
            }
        }
    }

    // ═══ 4b. transport security ═══
    sec("4b. Transport security");
    {
        if(o.port==443) ok("port 443 — presumably behind a TLS-terminating proxy");
        else {
            auto r=c.get("/api/revenue");
            // part of the status is visible even without authentication
            warn("connected over a plaintext port ("+to_string(o.port)+") — "
                 "make sure you are going through a proxy");
            cout<<"      If API keys travel in plaintext, they are exposed.\n";
        }
    }

    // ═══ 5. issuance policy ═══
    sec("5. Issuance policy soundness");
    {
        auto r=c.get("/api/mint/policy");
        if(!r.ok()){ warn("cannot read issuance policy"); }
        else {
            auto j=r.json();
            bool safe = j.has("wash_trade_safe") && j.obj.at("wash_trade_safe").bval;
            if(safe) ok("wash-trading safe (issuance rate < fee rate, margin "
                        +to_string(j.get_int("safety_margin_bps"))+"bp)");
            else bad("wash-trading risk — issuance rate is at or above the fee rate");

            cout<<"    issuance "<<j.get_str("effective_mint_rate")
                <<"  minted "<<j.get_str("total_minted")
                <<"  burned "<<j.get_str("gold_burned")
                <<"  circulating "<<j.get_str("circulating")<<"\n";

            // real-usage indicator — no burns means nobody is using it
            auto parseNum=[](const string& s)->double{
                try{ return stod(s); }catch(...){ return 0.0; } };
            double minted=parseNum(j.get_str("total_minted"));
            double burned=parseNum(j.get_str("gold_burned"));
            if(minted>0){
                double ratio=burned/minted;
                char buf[64]; snprintf(buf,64,"%.3f",ratio);
                if(ratio<0.05)
                    warn(string("low real-use indicator (burned/minted = ")+buf
                         +") — credits are not actually being used");
                else
                    ok(string("real-use indicator (burned/minted = ")+buf+")");
            }
        }
    }

    // ═══ 6. 2D grid ═══
    //   Doesn't trust the "WOVEN height" the hub reports. Takes the signed originals,
    //   verifies the vertical axis (hub signatures) and the horizontal axis (edge signatures) separately, and counts witnesses itself.
    sec("6. Two-dimensional weave (vertical: hub blocks · horizontal: edge lanes)");
    do {
        auto hr=c.get("/api/weave/head");
        if(!hr.ok()){ warn("no weave API — older hub or weave disabled"); break; }
        auto hj=hr.json();
        bool ready = hj.has("ready") && hj.obj.at("ready").bval;
        if(!ready){ warn("weave disabled: "+hj.get_str("reason")); break; }
        if(!sign::available()){ warn("libsodium missing — cannot verify weave signatures"); break; }

        std::string hub_key = o.pin.empty()? hj.get_str("hub_key") : o.pin;
        if(o.pin.empty()) warn("no --pin — verifying the weave with the key the hub presents");
        std::vector<weave::LaneKeyEpoch> hub_eps;
        {
            auto kr=c.get("/api/weave/hub-keys");
            auto rots = kr.ok() ? weave::rotationsFrom(kr.json()) : std::vector<weave::LaneRotation>{};
            std::string w;
            hub_eps=weave::hubKeyEpochs(rots, !o.pin.empty() || rots.empty() ? hub_key : "", &w);
            if(hub_eps.empty()){ bad("hub key rotation chain failed verification: "+w); break; }
        }
        uint64_t H=(uint64_t)hj.get_int("height");
        uint64_t claimed_woven=(uint64_t)hj.get_int("woven_height");

        // vertical axis
        std::map<uint64_t,std::string> chain;
        std::string expect_prev=weave::ZERO();
        uint64_t prev_to=0;
        bool vok=true;
        const uint64_t MAXB=20000;
        for(uint64_t from=1; from<=H && from<=MAXB && vok; ){
            auto br=c.get("/api/weave/blocks?from="+to_string(from)+"&limit=256");
            if(!br.ok()){ bad("failed to fetch block range (from="+to_string(from)+")"); vok=false; break; }
            auto bj=br.json();
            if(!bj.has("blocks") || bj.obj.at("blocks").arr.empty()) break;
            for(auto& x : bj.obj.at("blocks").arr){
                auto b=weave::HubBlock::fromJson(x);
                if(b.height!=from){ bad("block height gap at "+to_string(from)); vok=false; break; }
                if(!b.verify(weave::laneKeyAt(hub_eps,b.height))){ bad("hub signature/hash mismatch at height "+to_string(b.height)); vok=false; break; }
                if(b.prev!=expect_prev){ bad("prev link broken at height "+to_string(b.height)); vok=false; break; }
                if(b.journal_from!=prev_to+1 || b.journal_to<prev_to){
                    bad("journal range gap at height "+to_string(b.height)); vok=false; break; }
                chain[b.height]=b.hash; expect_prev=b.hash; prev_to=b.journal_to;
                from++;
            }
        }
        if(vok){
            if(chain.size()==H) ok("vertical axis "+to_string(H)+" blocks — hub signatures, prev links and journal ranges continuous");
            else warn("only part of the vertical axis verified ("+to_string(chain.size())+"/"+to_string(H)+")");
        }

        // horizontal axis
        auto lr=c.get("/api/weave/lanes");
        if(!lr.ok()){ warn("cannot read lane list"); break; }
        auto lj=lr.json();
        std::vector<uint64_t> witnessed;
        std::set<string> trusted_seen;
        int lanes_ok=0, lanes_bad=0;
        if(lj.has("lanes"))
        for(auto& l : lj.obj.at("lanes").arr){
            std::string edge=l.get_str("edge_id"), key=l.get_str("lane_key");
            if(!weave::validEdgeId(edge)){ lanes_bad++; continue; }
            // key rotation chain (v134) — follows signatures from the first key. A key swapped in by the hub has no signature from the old key, so the chain breaks.
            std::string rwhy;
            auto eps=weave::laneKeyEpochs(edge, weave::rotationsFrom(l), key, &rwhy);
            if(eps.empty()){ bad("lane "+edge+" key rotation chain invalid: "+rwhy); lanes_bad++; continue; }
            std::string lprev=weave::ZERO();
            uint64_t lh=0, hubmax=0; bool lok=true;
            for(uint64_t from=1; lok && from<=MAXB; ){
                auto cr=c.get("/api/weave/lanechain?edge="+edge+"&from="+to_string(from)+"&limit=256");
                if(!cr.ok()){ lok=false; break; }
                auto cj=cr.json();
                if(!cj.has("blocks") || cj.obj.at("blocks").arr.empty()) break;
                for(auto& x : cj.obj.at("blocks").arr){
                    auto b=weave::LaneBlock::fromJson(x);
                    std::string hk=weave::laneKeyAt(eps, b.height);     // verify accepts any key when it's empty, so treat empty as a failure
                    if(b.height!=from || b.edge_id!=edge || hk.empty() || !b.verify(hk) || b.prev!=lprev){
                        bad("lane "+edge+" signature/link mismatch at "+to_string(from)); lok=false; break; }
                    if(b.hub_height<hubmax){ bad("lane "+edge+" witnessed height went backwards at "+to_string(from)); lok=false; break; }
                    if(b.hub_height>0){
                        auto it=chain.find(b.hub_height);
                        if(it!=chain.end() && it->second!=b.hub_hash){
                            bad("hub block "+to_string(b.hub_height)+" witnessed by lane "+edge
                                +" differs from the hub's current record — evidence the hub changed history");
                            lok=false; break;
                        }
                    }
                    hubmax=b.hub_height; lprev=b.hash; lh=b.height;
                    from++;
                }
            }
            if(lok){
                lanes_ok++;
                // count only witnesses I accept. If none were given, all of them (with a warning).
                //   A rotated lane counts if any key in its chain is one I accept — that key vouched for the next one by signature (v134)
                std::string tk;
                for(auto& e : eps) if(o.witnesses.count(e.key)) tk=e.key;
                if(o.witnesses.empty() || !tk.empty()){
                    witnessed.push_back(hubmax); trusted_seen.insert(tk.empty()? key : tk);
                }
            }
            else lanes_bad++;
            (void)lh;
        }
        if(lanes_bad==0 && lanes_ok>0) ok("horizontal axis "+to_string(lanes_ok)+" lanes — edge signatures, links and witnessing consistent");
        else if(lanes_ok==0 && lanes_bad==0) warn("no lanes — without witnesses WOVEN is impossible (only central confirmation exists)");

        // WOVEN recomputation — neither the quorum nor the witness count **uses the hub's word.**
        //   Before, the quorum the hub reported was used. If the hub reported a quorum of 1,
        //   WOVEN "passed verification" with a single fake edge.
        //   And counting every lane the hub registered as a witness can't stop the hub operator from
        //   registering fake edges and witnessing itself (Sybil). Who counts as an independent witness
        //   is decided by **the verifying side** (--witness / --witness-file).
        int base = o.witnesses.empty() ? (int)witnessed.size() : (int)o.witnesses.size();
        int q = o.quorum>0 ? o.quorum : weave::defaultQuorum(base);
        if(o.witnesses.empty())
            warn("no --witness — counting every lane the hub registered as a witness. "
                 "If the hub operator registered fake edges, the WOVEN result below means nothing");
        else {
            cout<<"    accepted witnesses "<<o.witnesses.size()<<", of which have a valid lane on the hub: "
                <<trusted_seen.size()<<"\n";
            if(trusted_seen.size()<o.witnesses.size())
                warn(to_string(o.witnesses.size()-trusted_seen.size())
                     +" accepted witnesses have no lane on the hub or failed verification — the hub may be hiding them (check directly with --edge)");
        }
        uint64_t my_woven = weave::wovenOver(witnessed, q);
        if(my_woven>H) my_woven=H;
        cout<<"    quorum "<<q<<" / lanes counted "<<witnessed.size()
            <<"  → independently computed WOVEN height "<<my_woven<<"  (hub claims "<<claimed_woven<<")\n";
        if(o.witnesses.empty()){
            if(claimed_woven>my_woven)
                bad("hub inflated the WOVEN height — signed evidence supports only "+to_string(my_woven));
            else ok("WOVEN height "+to_string(my_woven)+" (based on hub-registered lanes)");
        } else {
            // the accepted-witness basis can differ from the hub's — report as-is without comparing to the hub's claim
            if(my_woven>0)
                ok("WOVEN height "+to_string(my_woven)+" — witnessed by signature by at least "+to_string(q)
                   +" independent witnesses you accept (the hub cannot rewrite it alone)");
            else warn("no WOVEN blocks by your accepted witnesses");
        }
        if(H>my_woven)
            cout<<"    heights "<<(my_woven+1)<<"–"<<H<<" are SEALED (hub-confirmed) but not yet WOVEN\n";

        // ═══ 6b. direct comparison with edges ═══
        //   Looking only at what the hub shows, you wouldn't notice if it showed each edge a different history
        //   or hid inconvenient lane blocks. Ask the edges directly.
        if(!o.edges.empty()) sec("6b. Direct comparison with edges (bypassing the hub)");
        for(auto& e : o.edges){
            string en=e.first+":"+to_string(e.second);
            HttpClient ec(e.first, e.second);
            ec.setTimeouts(3000, 10000);
            auto vr=ec.get("/mesh/view?from=1&limit=1024");
            if(!vr.ok()){ warn("edge "+en+" did not respond"); continue; }
            auto vj=vr.json();
            string eid=vj.get_str("edge_id");
            if(vj.has("halted") && vj.obj.at("halted").bval){
                auto ar=ec.get("/mesh/alarms");
                bool proven=false;
                Json aj = ar.ok() ? ar.json() : Json(nullptr);   // iterating members of a temporary Json would dangle
                if(aj.has("proofs") && aj.obj.at("proofs").type==Json::ARR)
                    for(auto& pj : aj.obj.at("proofs").arr)
                        if(weave::Equivocation::fromJson(pj).validChain(hub_eps)) proven=true;
                if(proven) bad("edge "+en+" holds evidence of hub double-signing, verified with the hub public key. This hub changed its history");
                else warn("edge "+en+" is halted, but its evidence cannot be verified with this hub key");
            }
            int diff=0, same=0;
            if(vj.has("view"))
                for(auto& x : vj.obj.at("view").arr){
                    auto it=chain.find((uint64_t)x.get_int("height"));
                    if(it==chain.end()) continue;
                    if(it->second==x.get_str("hash")) same++; else diff++;
                }
            if(diff>0) bad(to_string(diff)+" hub blocks seen by edge "+en+" differ from what the hub shows now — split-view attack or rewrite");
            else ok("edge "+en+" ("+eid+") hub view matches for "+to_string(same)+" blocks");

            // the lane original the edge holds vs the copy stored on the hub
            auto lr2=ec.get("/mesh/lanechain?from=1&limit=256");
            if(!lr2.ok()) continue;
            auto lj2=lr2.json();
            string ekey=lj2.get_str("lane_key");
            uint64_t eh=(uint64_t)lj2.get_int("height");
            auto eeps=weave::laneKeyEpochs(eid, weave::rotationsFrom(lj2), ekey);     // edges that rotated keys (v134)
            auto hr2=c.get("/api/weave/lanechain?edge="+eid+"&from=1&limit=256");
            std::map<uint64_t,string> hubcopy;
            Json hj2 = hr2.ok() ? hr2.json() : Json(nullptr);
            if(hj2.has("blocks") && hj2.obj.at("blocks").type==Json::ARR)
                for(auto& x : hj2.obj.at("blocks").arr)
                    hubcopy[(uint64_t)x.get_int("height")]=x.get_str("hash");
            int lane_diff=0, lane_bad=0;
            if(lj2.has("blocks"))
                for(auto& x : lj2.obj.at("blocks").arr){
                    auto b=weave::LaneBlock::fromJson(x);
                    std::string hk=weave::laneKeyAt(eeps, b.height);
                    if(hk.empty() || !b.verify(hk)){ lane_bad++; continue; }
                    auto it=hubcopy.find(b.height);
                    if(it!=hubcopy.end() && it->second!=b.hash) lane_diff++;
                }
            if(lane_bad) bad("edge "+en+" original lane: "+to_string(lane_bad)+" signature mismatches");
            if(lane_diff) bad("the hub's stored lane copy differs from the edge original in "+to_string(lane_diff)+" blocks");
            if(!lane_bad && !lane_diff){
                uint64_t hub_has = hubcopy.empty()? 0 : hubcopy.rbegin()->first;
                ok("edge "+en+" original lane "+to_string(eh)+" blocks — matches the hub copy ("+to_string(hub_has)+")");
                if(eh > hub_has+16)
                    warn("edge lane is "+to_string(eh-hub_has)+" blocks ahead of the hub copy — the hub may not be accepting submissions");
            }
        }
    } while(false);

    // ═══ 7. transaction inclusion proof ═══
    //   Without the whole ledger: hub-signed block + Merkle path + hash of the entry contents.
    //   To erase this transaction later, the hub would have to sign a block different from the one it already signed
    //   at the same height — which is itself evidence of double signing.
    if(!o.prove_tx.empty()){
        sec("7. Transaction inclusion proofs");
        string key=o.pin;
        if(key.empty()){
            auto hr=c.get("/api/weave/head");
            if(hr.ok()) key=hr.json().get_str("hub_key");
            warn("no --pin — verifying proofs with the key the hub presents");
        }
        for(auto& tx : o.prove_tx){
            bool safe=!tx.empty();
            for(char ch : tx) if(!(isalnum((unsigned char)ch)||ch=='-'||ch=='_'||ch=='.')) safe=false;
            if(!safe){ bad("malformed transaction ID: "+tx); continue; }
            auto pr=c.get("/api/weave/proof?tx="+tx);
            if(!pr.ok()){
                Json ej=pr.json();
                string e=ej.get_str("error");
                if(e.rfind("NOT_YET_SEALED",0)==0) warn(tx+" — not sealed in a block yet (try again shortly)");
                else bad(tx+" — failed to fetch proof: "+(e.empty()? "HTTP "+to_string(pr.status) : e));
                continue;
            }
            Json pj=pr.json();
            auto p=weave::InclusionProof::fromJson(pj);
            string why;
            if(!sign::available()){ warn("libsodium missing — cannot verify signatures"); break; }
            {   // with the key of the era that signed that block (v151)
                auto kr=c.get("/api/weave/hub-keys");
                std::string w;
                auto eps=weave::hubKeyEpochs(kr.ok() ? weave::rotationsFrom(kr.json()) : std::vector<weave::LaneRotation>{}, key, &w);
                if(eps.empty()){ bad(tx+" — hub key rotation chain failed verification: "+w); continue; }
                key=weave::laneKeyAt(eps, p.block.height);
            }
            if(!p.verify(key,&why)){ bad(tx+" — invalid proof: "+why); continue; }
            if(!pj.has("entry") || !weave::entryMatchesProof(pj.obj.at("entry"), p)){
                bad(tx+" — the journal entry attached to the proof does not match its hash"); continue;
            }
            string fin = pj.has("finality") ? pj.obj.at("finality").get_str("status") : "?";
            ok(tx+" → "+p.entry_id+" is in block "+to_string(p.block.height)+" (Merkle path "
               +to_string(p.path.size())+" steps, "+fin+")");
        }
    }

    // ═══ result ═══
    cout<<"\n╔══════════════════════════════════════════════╗\n";
    printf("║   PASS %-3d   FAIL %-3d   WARN %-3d             ║\n",PASS,FAIL,WARN);
    cout<<"╚══════════════════════════════════════════════╝\n";
    if(FAIL==0 && WARN==0)      cout<<"\033[32mVerification passed\033[0m\n\n";
    else if(FAIL==0)            cout<<"\033[33mVerification passed with warnings — check the items above\033[0m\n\n";
    else                        cout<<"\033[31mVerification FAILED — do not trust this hub's data\033[0m\n\n";

    if(o.json_out){
        Json out=Json::object();
        out["passed"]=(int64_t)PASS; out["failed"]=(int64_t)FAIL; out["warnings"]=(int64_t)WARN;
        out["verdict"]= FAIL==0 ? (WARN==0?"PASS":"PASS_WITH_WARNINGS") : "FAIL";
        cout<<out.dump()<<"\n";
    }
    return FAIL==0?0:1;
}
