// ═══════════════════════════════════════════════════
// gwwallet — web-mode user wallet (signs with your own key)
//
//   In web mode a transfer is committed only if it is **signed with the user's own key**. Neither edges nor the hub
//   can sign on the user's behalf — so you can send it to any node, and it's fine if the hub is down.
//
//   gwwallet keygen   --out alice.key
//   (registered by the hub admin)  POST /api/web/register_key {"account":"alice","pubkey":"<pub>"}
//   gwwallet transfer --key alice.key --from alice --to bob --amount 12.50 --node 10.0.0.2:9100 --chain <chain ID>
//   (official builds have the chain ID built in — make CHAIN=. Then --chain is left out)
//   gwwallet balance  --node 10.0.0.2:9100 --account alice
//   gwwallet receipt  --node 10.0.0.2:9100 --id <command ID>
//   gwwallet burn-gold --key alice.key --account alice --amount 1.5 --node …
//   gwwallet verify-balance --account alice --node 10.0.0.2:9100 --cert-node 10.0.0.3:9100 [--members m.json]
//     checks a balance without trusting nodes: proof (one node) + commit certificate (another node) → state root → committee signatures.
//     --members is the committee you know {id: public key} (the trust anchor; more than 1/3 of them must have signed)
//
//   --node can be any node in the web, hub or edge.
//
//   ── hub-mode edge relay (v141) — the edge never gets an API key ──
//   gwwallet keygen --out relay.key
//   GW_API_KEY=… gwwallet relay-key add --key relay.key --hub https://hub.example.com   (directly to the hub, once)
//   gwwallet pay --key relay.key --from alice --to shop --amount 12.50 --idem order-123 --node https://edge.example.com
//   The edge sees only the signature for that one transfer. The signature must reach the hub within an hour.
// ═══════════════════════════════════════════════════
#include <iostream>
#include <fstream>
#include <algorithm>
#include <thread>
#include <chrono>
#include <fcntl.h>
#include <unistd.h>
#include "money.h"
#include "asset.h"
#include "json.h"
#include "crypto.h"
#include "signing.h"
#include "httpclient.h"
#include "meshledger.h"
#include "meshbft.h"
#include "relaysig.h"

using namespace std;

static map<string,string> args(int argc, char** argv, int from){
    map<string,string> m;
    for(int i=from;i<argc;i++){
        string a=argv[i];
        if(a.rfind("--",0)==0){ string v = (i+1<argc && string(argv[i+1]).rfind("--",0)!=0) ? argv[++i] : "1"; m[a.substr(2)]=v; }
    }
    return m;
}
// "HOST:PORT" or "https://NAME[:PORT]" (v130 — https keeps the prefix so HttpClient connects with TLS, default 443)
static bool splitNode(const string& hp, string& h, int& p){
    if(hp.rfind("https://",0)==0){
        string rest=hp.substr(8); while(!rest.empty() && rest.back()=='/') rest.pop_back();
        auto c=rest.rfind(':');
        if(c!=string::npos){ h="https://"+rest.substr(0,c); p=atoi(rest.c_str()+c+1); }
        else { h="https://"+rest; p=443; }
        return !rest.empty() && p>0;
    }
    auto c=hp.rfind(':'); if(c==string::npos) return false;
    h=hp.substr(0,c); p=atoi(hp.c_str()+c+1); return p>0;
}
static bool loadKey(const string& path, string& pub, string& sec){
    ifstream f(path); if(!f) return false;
    string s((istreambuf_iterator<char>(f)), {});
    auto j=Json::tryParse(s);
    pub=j.get_str("pub"); sec=j.get_str("sec");
    return mesh::hex64(pub) && sec.size()==128;
}

// ── chain pin ──
//   Signed commands and withdrawal approvals are bound to the chain identifier. If we used whatever identifier a node reports, a lying node
//   could give another ledger's identifier and obtain signatures usable on that ledger — so the wallet decides the identifier.
//   Official builds embed it with make CHAIN=<chain ID> (a built-in value can't be changed with --chain).
//   Without a built-in value, --chain is required. --trust-node-chain is for development — it uses the identifier the node reports.
static const char* builtinChain(){
#ifdef GW_CHAIN_ID
    return GW_CHAIN_ID;
#else
    return "";
#endif
}
static string g_pin_chain;   // if non-empty, the pin — WRONG_CHAIN if a node or proof names a different chain
static bool chainMatches(const string& got, const string& where){
    if(g_pin_chain.empty() || got==g_pin_chain) return true;
    cerr<<"WRONG_CHAIN — "<<where<<" is on chain "<<(got.empty()?string("(none)"):got)
        <<", but this wallet is pinned to "<<g_pin_chain<<"\n";
    return false;
}
// checks the chain a node reports against the pin. If it can't connect, skip — the command itself will report the connection error.
static bool nodeChainOk(const string& node){
    if(g_pin_chain.empty()) return true;
    string h; int p; if(!splitNode(node,h,p)) return true;
    HttpClient c(h,p); c.setTimeouts(3000,8000);
    auto r=c.get("/web/status");
    if(!r.ok()) return true;
    return chainMatches(r.json().get_str("chain"), node);
}
// chain of the proven committee leaf — the state the committee signed, not the node's word (call only on proofs that passed verification)
static bool proofChainOk(const Json& proof, const string& node){
    return chainMatches(proof.obj.at("members").obj.at("value").get_str("chain"), node+" (proven committee leaf)");
}
static int usage(){
    cout<<"gwwallet — web-mode wallet\n\n"
          "  keygen    --out FILE\n"
          "  transfer  --key FILE --from A --to B --amount 12.50 --node HOST:PORT [--asset GOLD] [--nonce N] [--no-wait]\n"
          "  burn-gold --key FILE --account A --amount 1.5 --node HOST:PORT [--nonce N]\n"
          "  set-recovery --key FILE --account A --recovery RECOVERY.key [--delay BLOCKS] --node HOST:PORT   (set a recovery key; --recovery \"\" removes it)\n"
          "  recover --key RECOVERY.key --account A --new NEW.key --node HOST:PORT   (first run starts; run again after the delay to finish)\n"
          "  cancel-recovery --key FILE --account A --node HOST:PORT   (stop a recovery in progress)\n"
          "  (verify-balance warns and exits with code 5 if a recovery is in progress on the proven account — run it periodically as a monitor)\n"
          "  committee --nodes H1:P1,H2:P2,H3:P3 --out committee.json   (trusted committee file — written only when several nodes prove the same committee)\n"
          "  check-anchor --node HOST:PORT --height H --block HASH [--members m.json] [--chain ID]   (compare a published anchor with any node's certificate)\n"
          "  balance   --node HOST:PORT --account A\n"
          "  receipt   --node HOST:PORT --id ID\n"
          "  verify-balance --account A --node HOST:PORT [--cert-node HOST:PORT] [--members FILE] [--max-lag 20]\n"
          "  rotate-key    --key OLD --new NEW --account A --node HOST:PORT      (replace your key — only the owner can)\n"
          "\n  Hub mode — relaying through an edge without giving it an API key (v141):\n"
          "  relay-key add|revoke|list --key FILE --hub HOST:PORT   (API key from the GW_API_KEY environment variable, sent directly to the hub)\n"
          "  pay --key FILE --from A --to B --amount 12.50 --idem ID [--memo M] --node EDGE   (signed per request; retrying with the same --idem pays only once)\n\n"
          "  withdraw-auth --key FILE --account A --amount 12.50 --ref R [--node HOST:PORT | --chain ID]   (print a signed withdrawal authorization)\n"
          "\n  Chain pin: every web-mode command above (not keygen, relay-key or pay) is bound to one chain.\n"
          "  Official builds have it built in (make CHAIN=<chain ID>) and refuse any other --chain.\n"
          "  Otherwise --chain ID is required; --trust-node-chain (development only) uses the chain the node reports.\n"
          "  A node or proof on a different chain is refused with WRONG_CHAIN.\n";
    return 2;
}

// light verification — checks a balance without downloading the whole ledger and without trusting nodes
// building the trust anchor (committee file) — have several nodes **prove** the committee and use it only if they all agree.
//   For each node: does /web/proof's committee leaf check out up to the state root, and did more than 2/3 of that committee sign the next height's certificate (committeeFromProof).
//   If nodes prove different committees, it isn't used (right after a join or removal, try again shortly).
static int committee(map<string,string>& a){
    if(!a.count("nodes") || !a.count("out")) return usage();
    vector<string> nodes; { string s=a["nodes"]; size_t i=0; while(i<=s.size()){ size_t j=s.find(',',i); if(j==string::npos) j=s.size(); if(j>i) nodes.push_back(s.substr(i,j-i)); i=j+1; } }
    if(nodes.size()<2) cerr<<"warning: with only one node, the committee could be made up by that node — give several independent nodes\n";
    map<string,string> agreed; bool first=true;
    for(auto& nd : nodes){
        string h; int p; if(!splitNode(nd,h,p)){ cerr<<"invalid node address: "<<nd<<"\n"; return 2; }
        HttpClient c(h,p); c.setTimeouts(3000,8000);
        auto rp=c.get("/web/proof?account=committee-probe");
        if(!rp.ok()){ cerr<<nd<<": did not receive a proof\n"; return 3; }
        Json proof=rp.json(); uint64_t ph=(uint64_t)proof.get_int("height");
        mesh::Cert cert; bool got=false;
        for(int i=0;i<40 && !got;i++){
            auto rc=c.get("/web/cert?h="+to_string(ph+1));
            if(rc.ok()){ cert=mesh::Cert::fromJson(rc.json()); got=true; break; }
            this_thread::sleep_for(chrono::milliseconds(500));
        }
        if(!got){ cerr<<nd<<": did not receive the certificate for height "<<ph+1<<"\n"; return 3; }
        map<string,string> m; string why;
        if(!mesh::committeeFromProof(proof, cert, m, why)){ cout<<"verification failed ✗  "<<nd<<" — "<<why<<"\n"; return 1; }
        if(!proofChainOk(proof, nd)) return 1;
        cout<<"  "<<nd<<"  height "<<ph<<"  committee of "<<m.size()<<" proven\n";
        if(first){ agreed=m; first=false; }
        else if(m!=agreed){ cout<<"mismatch ✗  "<<nd<<" proves a different committee — if a member just joined or left, retry shortly; otherwise suspect the node\n"; return 1; }
    }
    Json out=Json::object(); for(auto&[k,v] : agreed) out[k]=v;
    ofstream f(a["out"]); if(!f){ cerr<<"cannot write: "<<a["out"]<<"\n"; return 2; }
    f<<out.dump()<<"\n";
    cout<<"trust anchor saved ✓  "<<a["out"]<<" — committee of "<<agreed.size()<<", the same committee proven by "<<nodes.size()<<" nodes\n";
    return 0;
}

// anchor check — compares a "block hash at height H" published outside with any node's commit certificate (doesn't trust the hub).
//   With --members it also counts whether more than 2/3 of that committee cast commit votes for that block.
static int checkAnchor(map<string,string>& a){
    string h; int p;
    if(!a.count("node") || !splitNode(a.at("node"),h,p) || !a.count("height") || !a.count("block")) return usage();
    uint64_t height=(uint64_t)atoll(a["height"].c_str()); string want=a["block"];
    HttpClient c(h,p); c.setTimeouts(3000,8000);
    auto r=c.get("/web/cert?h="+to_string(height));
    if(!r.ok()){ cerr<<"did not receive the certificate for height "<<height<<"\n"; return 3; }
    mesh::Cert cert=mesh::Cert::fromJson(r.json());
    if(cert.block.height!=height || cert.block.hash!=cert.block.computeHash()){ cout<<"verification failed ✗  the certificate is not self-consistent (height/hash)\n"; return 1; }
    if(cert.block.hash!=want){
        cout<<"\033[31mmismatch ✗  published block "<<want.substr(0,16)<<"… ≠ node's committed block "<<cert.block.hash.substr(0,16)<<"…\n"
            <<"   This node (or network) holds a different history at height "<<height<<". Ask other nodes too.\033[0m\n";
        return 1;
    }
    string note=" (committee signatures not checked — give the committee with --members to count up to the quorum)";
    if(a.count("members")){
        ifstream f(a["members"]); if(!f){ cerr<<"cannot read the committee file\n"; return 2; }
        string s((istreambuf_iterator<char>(f)),{}); Json j=Json::tryParse(s);
        map<string,string> com; if(j.type==Json::OBJ) for(auto&[k,v] : j.obj) if(mesh::hex64(v.str)) com[k]=v.str;
        string chain=a.count("chain") ? a["chain"] : "";
        if(!a.count("chain")){ auto st=c.get("/web/status"); if(st.ok()) chain=st.json().get_str("chain"); }
        set<string> ok;
        for(auto& v : cert.precommits){
            auto k=com.find(v.voter);
            if(v.type==mesh::PRECOMMIT && v.height==height && v.block==cert.block.hash && k!=com.end()
               && sign::verifyMessage(v.msgFor(chain), v.sig, k->second)) ok.insert(v.voter);
        }
        int need=(int)com.size()*2/3+1;
        if((int)ok.size()<need){ cout<<"verification failed ✗  committee signatures "<<ok.size()<<" / required "<<need<<"\n"; return 1; }
        note=" · committee signatures "+to_string(ok.size())+"/"+to_string(com.size());
    }
    cout<<"match ✓  height "<<height<<" block "<<want.substr(0,16)<<"…"<<note<<"\n";
    return 0;
}

static int verifyBalance(map<string,string>& a){
    string h; int p;
    if(!a.count("account") || !a.count("node") || !splitNode(a["node"],h,p)) return usage();
    string ch=h; int cp=p;
    if(a.count("cert-node") && !splitNode(a["cert-node"],ch,cp)) return usage();
    std::map<string,string> trusted; bool have_trust=false;
    if(a.count("members")){
        ifstream f(a["members"]); if(!f){ cerr<<"cannot read the committee file\n"; return 2; }
        string s((istreambuf_iterator<char>(f)), {});
        auto j=Json::tryParse(s);
        if(j.type!=Json::OBJ){ cerr<<"committee file format: {\"id\":\"public key\",…}\n"; return 2; }
        for(auto&[k,v] : j.obj) if(mesh::hex64(v.str)) trusted[k]=v.str;
        have_trust=!trusted.empty();
    }
    if(!sign::available()){ cerr<<"libsodium is missing, so signatures cannot be checked\n"; return 2; }
    HttpClient c(h,p); c.setTimeouts(3000,8000);
    auto r=c.get("/web/proof?account="+a["account"]);
    if(!r.ok()){ cerr<<"cannot get a proof: "<<a["node"]<<"\n"; return 1; }
    Json proof=r.json();
    uint64_t ph=(uint64_t)proof.get_int("height");
    // the root is signed only once the next block commits it — empty blocks come every idle_block_ms too, so wait a little
    HttpClient cc(ch,cp); cc.setTimeouts(3000,8000);
    mesh::Cert cert; bool got=false;
    for(int i=0;i<40 && !got;i++){
        auto rc=cc.get("/web/cert?h="+to_string(ph+1));
        if(rc.ok()){ cert=mesh::Cert::fromJson(rc.json()); got=true; break; }
        this_thread::sleep_for(chrono::milliseconds(500));
    }
    if(!got){ cerr<<"did not receive the certificate for height "<<ph+1<<" (the network may be stalled)\n"; return 3; }
    string why;
    // also checks that the proof is for the account asked about — filters out nodes that answer with a valid proof for another account
    if(!mesh::verifyLightProofFor(a["account"], proof, cert, have_trust?&trusted:nullptr, why)){
        cout<<"verification failed ✗  "<<why<<"\n"; return 1;
    }
    if(!proofChainOk(proof, a["node"])) return 1;
    // freshness — even if the proof and certificate are both genuine, they may be **old** (a node showing an earlier balance).
    //   Compared with the certificate node's current height, it is refused if it lags by more than max-lag blocks.
    int64_t max_lag = a.count("max-lag") ? atoll(a["max-lag"].c_str()) : 20;
    int64_t lag=-1;
    {
        auto rs=cc.get("/web/status");
        if(rs.ok()) lag=rs.json().get_int("height")-(int64_t)ph;
    }
    if(lag<0){ cerr<<"cannot tell the certificate node's current height, so freshness was not checked\n"; return 3; }
    if(lag>max_lag){ cout<<"verification failed ✗  STALE_PROOF — the proof is "<<lag<<" blocks behind (allowed "<<max_lag<<")\n"; return 1; }
    const Json& v=proof.obj.at("acct").obj.at("value");
    int64_t usd=0, gold=0, nonce=0;
    if(v.type==Json::OBJ){
        if(v.has("bal")){ usd=v.obj.at("bal").get_int("USD"); gold=v.obj.at("bal").get_int("GOLD"); }
        nonce=v.get_int("nonce");
    }
    cout<<"verified ✓  "<<a["account"]<<"  height "<<ph<<" ("<<lag<<" blocks behind the tip)\n"
        <<"  USD  "<<Money(usd).str()<<"\n"
        <<"  GOLD "<<Assets::format("GOLD",gold)<<"\n"
        <<"  nonce "<<nonce<<(v.type==Json::NUL?"  (no such account — absence proven)":"")<<"\n"
        <<"  state root "<<proof.get_str("root")<<"\n"
        <<"  committee signatures checked: "<<cert.precommits.size()
        <<(have_trust?" (passed against the trusted committee)":" — no trust anchor: pinning the committee with --members is stronger")<<"\n";
    // recovery key — read from the proven account leaf (the state the committee signed, not the node's word)
    if(v.type==Json::OBJ && v.has("rec")){
        const Json& rec=v.obj.at("rec");
        cout<<"  recovery key "<<rec.get_str("pub").substr(0,16)<<"…  delay "<<rec.get_int("delay")<<" blocks\n";
        if(v.has("prec")){
            const Json& prec=v.obj.at("prec");
            int64_t due=prec.get_int("at")+rec.get_int("delay");
            cout<<"\033[31m  ⚠ recovery in progress — new key "<<prec.get_str("pub").substr(0,16)<<"…, started at height "<<prec.get_int("at")<<", can complete at height "<<due
                <<" (blocks left "<<std::max<int64_t>(0, due-(int64_t)ph)<<")\n"
                <<"    If you did not start it, run now: gwwallet cancel-recovery --key CURRENT.key --account "<<a["account"]<<" --node …\033[0m\n";
            return 5;                                   // verified, but take note — so monitoring scripts can notice
        }
    }
    return 0;
}

// waits until committed — accepted is not committed
static int waitReceipt(HttpClient& c, const string& id, int seconds){
    for(int i=0;i<seconds*2;i++){
        auto r=c.get("/web/receipt?id="+id);
        if(r.ok()){
            auto j=r.json(); string st=j.get_str("status");
            if(st=="COMMITTED"){ cout<<"committed ✓  "<<id<<"\n"; return 0; }
            if(st=="REJECTED"){ cout<<"rejected ✗  "<<j.get_str("error")<<"\n"; return 1; }
        }
        this_thread::sleep_for(chrono::milliseconds(500));
    }
    cout<<"not committed yet (the network may be stalled, or this side is partitioned). The request is kept: "<<id<<"\n";
    return 3;
}

static int sendSigned(const map<string,string>& a, const string& type, Json body, const string& signer){
    string h; int p;
    if(!a.count("node") || !splitNode(a.at("node"),h,p)) return usage();
    string pub, sec;
    if(!a.count("key") || !loadKey(a.at("key"),pub,sec)){ cerr<<"cannot read the key file\n"; return 2; }
    HttpClient c(h,p); c.setTimeouts(3000,8000);
    // nonce and chain identifier — if either isn't given, ask the node.
    //   The chain identifier goes into the signed body: a command signed for this ledger can't be reused on another ledger.
    //   (If a node gives a false identifier, the command is just refused on this ledger as BAD_CHAIN — but it could give another ledger's
    //    identifier and get it used there, so in environments that matter, pin it with --chain.)
    uint64_t nonce=0; string chain = a.count("chain") ? a.at("chain") : "";
    if(a.count("nonce")) nonce=strtoull(a.at("nonce").c_str(),nullptr,10);
    if(!a.count("nonce") || !a.count("chain")){
        auto r=c.get("/web/balance?account="+signer);
        if(!r.ok()){ cerr<<"cannot reach the node: "<<a.at("node")<<"\n"; return 1; }
        auto bj=r.json();
        if(!a.count("nonce")) nonce=(uint64_t)bj.get_int("nonce")+1;
        if(!a.count("chain")) chain=bj.get_str("chain");
        else if(!chainMatches(bj.get_str("chain"), a.at("node"))) return 1;
    }
    body["nonce"]=(int64_t)nonce;
    if(!chain.empty()) body["chain"]=chain;
    mesh::Command cmd; cmd.type=type; cmd.signer=signer; cmd.body=body;
    if(!sign::available()){ cerr<<"libsodium is missing, so cannot sign\n"; return 2; }
    cmd.signWith(sec);
    Json req=Json::object(); req["cmd"]=cmd.toJson();
    auto r=c.post("/web/submit", req);
    auto j=r.json();
    if(!r.transport_ok){ cerr<<"cannot reach the node\n"; return 1; }
    if(!(j.has("accepted") && j.obj.at("accepted").bval)){ cerr<<"rejected: "<<j.get_str("error")<<"\n"; return 1; }
    cout<<"accepted (nonce "<<nonce<<")  id "<<cmd.id()<<"\n";
    if(a.count("no-wait")) return 0;
    return waitReceipt(c, cmd.id(), 30);
}

// ── hub-mode relay key (v141) ──
//   Registration and revocation go **directly** to the hub — only those requests carry the API key. The key comes from an environment variable, not the command line (visible in ps).
static int relayKey(const string& sub, map<string,string>& a){
    string h; int p;
    if(!a.count("hub") || !splitNode(a["hub"],h,p)) return usage();
    const char* ak=getenv("GW_API_KEY");
    if(!ak || !*ak){ cerr<<"put the account's API key in the GW_API_KEY environment variable (not on the command line)\n"; return 2; }
    HttpClient c(h,p); c.setTimeouts(3000,8000); c.setBearer(ak);
    if(sub=="list"){
        auto r=c.get("/api/relay-keys");
        if(!r.transport_ok){ cerr<<"cannot reach the hub\n"; return 1; }
        cout<<r.body<<"\n"; return r.ok()?0:1;
    }
    string pub, sec;
    if(!a.count("key") || !loadKey(a["key"],pub,sec)){ cerr<<"cannot read the key file\n"; return 2; }
    Json b=Json::object(); b["public_key"]=pub;
    auto r=c.post(sub=="add" ? "/api/relay-keys" : "/api/relay-keys/revoke", b);
    if(!r.transport_ok){ cerr<<"cannot reach the hub\n"; return 1; }
    if(!r.ok()){ cerr<<"rejected: "<<r.json().get_str("error")<<"\n"; return 1; }
    cout<<(sub=="add" ? "registered ✓  " : "revoked ✓  ")<<pub.substr(0,16)<<"…\n";
    return 0;
}
static int pay(map<string,string>& a){
    string h; int p;
    if(!a.count("node") || !splitNode(a["node"],h,p) || !a.count("from") || !a.count("to") || !a.count("amount") || !a.count("idem")) return usage();
    string pub, sec;
    if(!a.count("key") || !loadKey(a["key"],pub,sec)){ cerr<<"cannot read the key file\n"; return 2; }
    if(!sign::available()){ cerr<<"libsodium is missing, so cannot sign\n"; return 2; }
    Json b=relaysig::make(a["from"], a["to"], a["amount"], a.count("memo")?a["memo"]:"", a["idem"], crypto::now_ms(), pub, sec);
    HttpClient c(h,p); c.setTimeouts(3000,15000);
    auto r=c.post("/tx", b);                         // no Authorization — the edge sees only the signature for this one transfer
    if(!r.transport_ok){ cerr<<"cannot reach the edge — resending with the same --idem pays only once\n"; return 1; }
    auto j=r.json();
    if(r.status==202){ cout<<"queued — not committed yet. The edge will send it when the hub returns (within 1 hour). Check with the same --idem\n"; return 3; }
    if(!r.ok()){ cout<<"rejected ✗  "<<j.get_str("error")<<"\n"; return 1; }
    cout<<(j.has("replayed") && j.obj.at("replayed").bval ? "already processed ✓  " : "committed ✓  ")<<j.get_str("tx_id")<<"\n";
    return 0;
}

int main(int argc, char** argv){
    if(argc<2) return usage();
    string cmd=argv[1];
    auto a=args(argc,argv,2);
    // commands that touch the web ledger fix the chain pin first (keygen doesn't need it; pay and relay-key are hub mode and have no chain)
    static const set<string> CHAIN_CMDS={"transfer","burn-gold","rotate-key","set-recovery","recover","cancel-recovery",
                                         "withdraw-auth","check-anchor","verify-balance","committee","balance","receipt"};
    if(CHAIN_CMDS.count(cmd)){
        string b=builtinChain();
        bool given = a.count("chain") && a["chain"]!="1";       // --chain written without a value arrives as "1"
        if(!b.empty()){
            if(given && a["chain"]!=b){ cerr<<"WRONG_CHAIN — this build is locked to chain "<<b<<"; --chain "<<a["chain"]<<" is refused\n"; return 2; }
            a["chain"]=b;
        } else if(!given){
            if(!a.count("trust-node-chain")){
                cerr<<"--chain ID is required: this build has no built-in chain (official builds use make CHAIN=<chain ID>).\n"
                      "  For development only, --trust-node-chain uses whatever chain the node reports.\n";
                return 2;
            }
            a.erase("chain");
            cerr<<"warning: --trust-node-chain — using the chain the node reports (development only)\n";
        }
        if(a.count("chain")) g_pin_chain=a["chain"];
        for(const char* k : {"node","cert-node"}) if(a.count(k) && !nodeChainOk(a[k])) return 1;
        if(a.count("nodes")){
            string s=a["nodes"]; size_t i=0;
            while(i<=s.size()){ size_t j=s.find(',',i); if(j==string::npos) j=s.size(); if(j>i && !nodeChainOk(s.substr(i,j-i))) return 1; i=j+1; }
        }
    }
    try {
        if(cmd=="keygen"){
            if(!a.count("out")) return usage();
            if(!sign::available()){ cerr<<"libsodium is required\n"; return 2; }
            auto kp=sign::generate();
            Json j=Json::object(); j["pub"]=kp.public_hex; j["sec"]=kp.secret_hex;
            string s=j.dump()+"\n";
            int fd=::open(a["out"].c_str(), O_WRONLY|O_CREAT|O_EXCL, 0600);   // never overwrites, mode 600
            if(fd<0){ cerr<<"cannot create the file (if it already exists, delete it and retry): "<<a["out"]<<"\n"; return 1; }
            ssize_t w=::write(fd,s.data(),s.size()); (void)w; ::close(fd);
            cout<<"public key "<<kp.public_hex<<"\nAsk the hub administrator to register this public key as your account key.\n"
                  "The private key exists only in "<<a["out"]<<". If you lose it, it cannot be recovered.\n";
            return 0;
        }
        if(cmd=="transfer"){
            if(!a.count("from")||!a.count("to")||!a.count("amount")) return usage();
            Json b=Json::object(); b["from"]=a["from"]; b["to"]=a["to"];
            // --asset GOLD — moves GOLD (the transaction burn comes off before it reaches the recipient). Otherwise USD.
            if(a.count("asset") && a["asset"]!="USD"){
                if(a["asset"]!="GOLD"){ cerr<<"--asset must be USD or GOLD\n"; return 2; }
                b["asset"]="GOLD"; b["amount"]=(int64_t)Assets::parse("GOLD", a["amount"]);
            }
            else b["amount"]=(int64_t)Money::parse(a["amount"]).minor();
            return sendSigned(a, "transfer", b, a["from"]);
        }
        if(cmd=="burn-gold"){
            if(!a.count("account")||!a.count("amount")) return usage();
            Json b=Json::object(); b["account"]=a["account"];
            b["amount"]=(int64_t)Assets::parse("GOLD", a["amount"]);
            return sendSigned(a, "burn_gold", b, a["account"]);
        }
        if(cmd=="pay")            return pay(a);
        if(cmd=="relay-key"){
            if(argc<3) return usage();
            string sub=argv[2];
            if(sub!="add" && sub!="revoke" && sub!="list") return usage();
            auto a3=args(argc,argv,3);
            return relayKey(sub, a3);
        }
        if(cmd=="verify-balance") return verifyBalance(a);
        if(cmd=="check-anchor")   return checkAnchor(a);
        if(cmd=="committee")      return committee(a);
        // key change — signed with the current key. The hub can't change a registered key.
        if(cmd=="rotate-key"){
            if(!a.count("account")||!a.count("new")) return usage();
            string npub, nsec;
            if(!loadKey(a["new"],npub,nsec)){ cerr<<"cannot read the new key file\n"; return 2; }
            Json b=Json::object(); b["account"]=a["account"]; b["pubkey"]=npub;
            int rc=sendSigned(a, "rotate_key", b, a["account"]);
            if(rc==0) cout<<"From now on sign with "<<a["new"]<<". The old key no longer works.\n";
            return rc;
        }
        // withdrawal approval — withdrawals from an account with a key are accepted by the ledger only with the owner's signature.
        //   Submit the printed user_sig along with the withdrawal request to the hub (a ref can be used only once).
        // recovery key (optional) — set it in advance in case you lose your key. During the waiting blocks it can be blocked with the current key.
        if(cmd=="set-recovery"){                    // --key current key, --recovery recovery key file (empty = remove), --delay blocks
            if(!a.count("account")) return usage();
            Json b=Json::object(); b["account"]=a["account"];
            if(a.count("recovery") && !a["recovery"].empty()){
                string rpub, rsec; if(!loadKey(a["recovery"],rpub,rsec)){ cerr<<"cannot read the recovery key file\n"; return 2; }
                b["pubkey"]=rpub; b["delay"]=(int64_t)(a.count("delay") ? atoll(a["delay"].c_str()) : (long long)mesh::RECOVERY_MIN_DELAY*10);
            } else b["pubkey"]="";
            return sendSigned(a, "set_recovery", b, a["account"]);
        }
        if(cmd=="recover"){                         // --key recovery key, --new new key file. Submit twice: start, then finish after the wait
            if(!a.count("account")||!a.count("new")) return usage();
            string npub, nsec; if(!loadKey(a["new"],npub,nsec)){ cerr<<"cannot read the new key file\n"; return 2; }
            Json b=Json::object(); b["account"]=a["account"]; b["pubkey"]=npub;
            int rc=sendSigned(a, "recover_key", b, a["account"]);
            if(rc==0) cout<<"Recovery started or finished. If it started, run the same command again after the delay has passed.\n";
            return rc;
        }
        if(cmd=="cancel-recovery"){                 // --key current key — blocks a recovery in progress
            if(!a.count("account")) return usage();
            Json b=Json::object(); b["account"]=a["account"];
            return sendSigned(a, "cancel_recovery", b, a["account"]);
        }
        if(cmd=="withdraw-auth"){
            if(!a.count("account")||!a.count("amount")||!a.count("ref")||!a.count("key")) return usage();
            string pub, sec;
            if(!loadKey(a["key"],pub,sec)){ cerr<<"cannot read the key file\n"; return 2; }
            if(!sign::available()){ cerr<<"libsodium is missing, so cannot sign\n"; return 2; }
            int64_t minor=Money::parse(a["amount"]).minor();
            Json j=Json::object(); j["account"]=a["account"]; j["amount"]=a["amount"]; j["ref"]=a["ref"];
            // approvals are bound to the chain identifier too — give it with --chain, or ask the node if --node is given
            string chain = a.count("chain") ? a["chain"] : "";
            if(chain.empty() && a.count("node")){
                string h; int p;
                if(!splitNode(a["node"],h,p)) return usage();
                HttpClient c(h,p); c.setTimeouts(3000,8000);
                auto r=c.get("/web/status");
                if(!r.ok()){ cerr<<"cannot reach the node (give the chain ID with --chain)\n"; return 1; }
                chain=r.json().get_str("chain");
            }
            j["chain"]=chain;
            j["user_sig"]=sign::signMessage(mesh::withdrawAuthMsg(a["account"], minor, a["ref"], chain), sec);
            cout<<j.dump()<<"\n";
            return 0;
        }
        if(cmd=="balance" || cmd=="receipt"){
            string h; int p;
            if(!a.count("node") || !splitNode(a["node"],h,p)) return usage();
            HttpClient c(h,p); c.setTimeouts(3000,8000);
            auto r = cmd=="balance" ? c.get("/web/balance?account="+a["account"]) : c.get("/web/receipt?id="+a["id"]);
            if(!r.transport_ok){ cerr<<"cannot reach the node\n"; return 1; }
            cout<<r.body<<"\n";
            return r.ok()?0:1;
        }
    } catch(const exception& e){ cerr<<"error: "<<e.what()<<"\n"; return 1; }
    return usage();
}
