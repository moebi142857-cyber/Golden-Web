// ═══════════════════════════════════════════════════
// nodemain.cpp — GoldenWeb edge node (standalone)
//
//   build: make gwnode
//   run:   ./gwnode --hub <host:port> --key <edge_key> --port 9100
//
//   What it does:
//     1. accepts users' transaction requests locally (POST /tx)
//     2. relays them to the hub (POST /api/edge/relay)
//     3. if the hub is down, keeps them on disk and resends when it comes back
//     4. sends heartbeats periodically
//     5. GOLD arrives in the operator account according to relay work
//
//     6. (horizontal axis) builds its own signed lane and witnesses hub blocks   ← weave.h
//     7. (web) gossips hub views, lane heads and fraud evidence with neighbor edges
//     8. (web) if it can't reach the hub directly, relays through neighbor edges
//
//   Committing transactions:
//     · central mode — the hub does it
//     · web mode — the hub leads; without the hub, committee nodes commit by a 2/3 vote
//       (no single node can commit on its own)
//
//   What it doesn't do (impossible by design):
//     · act on behalf of user accounts — the user's key must come along
//   So anyone can run a node and funds stay safe.
//
//   Watching the hub (decentralization):
//     If the hub signs two blocks at the same height (rewriting history), those two blocks are the evidence.
//     An edge that catches the evidence stops relaying and spreads it to neighbors. Neighbors stop too once it
//     verifies against their own pin. A single hub can't fool the whole network.
// ═══════════════════════════════════════════════════
#include <csignal>
#include <cstdlib>
#include "edgenode.h"
#include "transport.h"

// address parsing: "HOST:PORT", "https://NAME[:PORT]", "http://HOST:PORT" (v130)
//   https keeps the prefix in the host string — HttpClient sees it and connects over TLS (certificate and host name verified).
static bool parseAddr(const string& s, int defPort, pair<string,int>& out){
    if(s.empty()) return false;
    if(s.rfind("https://",0)==0){
        string rest=s.substr(8); while(!rest.empty() && rest.back()=='/') rest.pop_back();
        auto c=rest.rfind(':');
        if(c!=string::npos){ out={"https://"+rest.substr(0,c), atoi(rest.c_str()+c+1)}; }
        else out={"https://"+rest, 443};
        return !rest.empty();
    }
    string hp = s.rfind("http://",0)==0 ? s.substr(7) : s;
    while(!hp.empty() && hp.back()=='/') hp.pop_back();
    auto c=hp.rfind(':');
    if(c!=string::npos) out={hp.substr(0,c), atoi(hp.c_str()+c+1)};
    else out={hp, defPort};
    return !out.first.empty();
}

static atomic<bool> g_run{true};
static HttpServer*  g_srv=nullptr;
static void onsig(int){ g_run=false; if(g_srv) g_srv->stop(); }

int main(int argc, char** argv){
    NodeConfig cfg;
    bool rotate_lane_key=false;     // v134
    int  web_choice=-1;             // v169: -1 automatic (default), 1 --web, 0 --no-web
    for(int i=1;i<argc;i++){
        string a=argv[i];
        auto next=[&](const char* d)->string{ return (i+1<argc)?argv[++i]:d; };
        if(a=="--hub"){
            pair<string,int> a2; cfg.hubs.clear();
            if(parseAddr(next("127.0.0.1:8080"), 8080, a2)) cfg.hubs.push_back(a2);
        }
        else if(a=="--key")   cfg.edge_key=next("");
        else if(a=="--port")  cfg.listen_port=atoi(next("9100").c_str());
        else if(a=="--spool") cfg.spool_dir=next("./node_spool");
        else if(a=="--heartbeat") cfg.heartbeat_sec=atoi(next("20").c_str());
        else if(a=="--hub-alt"){
            // additional hub address. --hub is the first, --hub-alt a spare.
            pair<string,int> a2;
            if(parseAddr(next(""), 8080, a2)) cfg.hubs.push_back(a2);
        }
        else if(a=="--peer"){
            // neighbor edge address (can be given several times) — for gossip and indirect relay
            pair<string,int> a3;
            if(parseAddr(next(""), 9100, a3)) cfg.peers.push_back(a3);
        }
        else if(a=="--weave-sec"){ int v=atoi(next("5").c_str()); if(v>0) cfg.weave_sec=v; }
        else if(a=="--no-weave") cfg.weave_on=false;
        else if(a=="--web")      { web_choice=1; cfg.web_on=true; }
        else if(a=="--no-web")   { web_choice=0; cfg.web_on=false; }
        else if(a=="--web-self") cfg.web_self=next("");
        else if(a=="--pin")   cfg.pin_override=next("");
        else if(a=="--rotate-lane-key") rotate_lane_key=true;
        else if(a=="--trust-on-first-use") cfg.allow_tofu=true;
        else if(a=="--help"){
            cout<<"gwnode — GoldenWeb edge node\n\n"
                <<"  --hub ADDR        hub address: HOST:PORT (default 127.0.0.1:8080) or https://NAME[:PORT] (TLS, verified)\n"
                <<"                    private CA for https: GW_TLS_CA_FILE=/path/ca.pem\n"
                <<"  --key EDGE_KEY    edge api key from /api/edge/register\n"
                <<"  --port N          local listen port (default 9100)\n"
                <<"  --spool DIR       spool directory (default ./node_spool)\n"
                <<"  --heartbeat SEC   heartbeat interval (default 20)\n"
                <<"  --hub-alt H:P     backup hub address (repeatable)\n"
                <<"                    switches automatically when the current hub does not respond.\n"
                <<"                    ★ In central mode only the hub confirms — this changes only where requests go.\n"
                <<"                      Pinning still applies, so no arbitrary hub is accepted.\n"
                <<"  --pin HEX64       trusted hub public key (required unless built in; a built-in pin cannot be changed)\n"
                <<"  --trust-on-first-use   pin the first hub key seen (dev only)\n"
                <<"  --rotate-lane-key      rotate the lane key to a new key and exit (co-signed by old and new key). Run with the node stopped;\n"
                <<"                         the next normal start announces it to the hub and neighbors\n"
                <<"  --peer ADDR       neighbor edge (repeatable; HOST:PORT or https://NAME). Hub-view gossip + detour relay\n"
                <<"  --weave-sec N     lane/gossip interval (default 5)\n"
                <<"  --no-weave        do not take part in the 2D weave (no lane, no gossip)\n"
                <<"  (default) auto — if the hub is in web mode, replicate the whole ledger and join BFT consensus (v169).\n"
                <<"                    Edges keep confirming by 2/3 agreement even if the hub dies. If the hub is in central mode: plain edge\n"
                <<"  --web             force web mode (do not ask the hub)\n"
                <<"  --no-web          do not join web consensus (plain edge)\n"
                <<"  --web-self H:P    address other nodes use to reach this edge (default 127.0.0.1:<port>)\n\n"
                <<"Local endpoints:\n"
                <<"  POST /tx       relay a transaction (needs user Authorization header)\n"
                <<"  GET  /status   node status\n"
                <<"  GET  /earnings owner earnings from hub\n"
                <<"Mesh endpoints (edge ↔ edge):\n"
                <<"  POST /mesh/gossip     exchange hub blocks, lane heads and evidence\n"
                <<"  GET  /mesh/hubblock?h=N  original of a hub block this node verified\n"
                <<"  GET  /mesh/view       hashes of hub blocks this node verified (gwverify --edge)\n"
                <<"  GET  /mesh/lanechain  original of this node's signed lane (to compare with the hub copy)\n"
                <<"  POST /mesh/relay      forward a neighbor's detour relay request over this node's hub connection\n"
                <<"  GET  /mesh/status     lane and neighbor status\n"
                <<"  GET  /mesh/alarms     evidence of hub double-signing\n";
            return 0;
        }
    }
    if(!cfg.pin_override.empty()){
        bool hex=cfg.pin_override.size()==64;
        for(char ch : cfg.pin_override) if(!isxdigit((unsigned char)ch)) hex=false;
        if(!hex){ cerr<<"error: --pin takes the hub's 64-hex-digit public key\n"; return 1; }
    }
    if(cfg.edge_key.empty()){
        cerr<<"error: --key required. Register the node first:\n"
            <<"  curl -X POST http://HUB/api/edge/register -H 'Authorization: Bearer ADMIN_KEY' \\\n"
            <<"       -d '{\"edge_id\":\"my-node\",\"owner_account\":\"me\",\"region\":\"ASIA\"}'\n";
        return 1;
    }

    signal(SIGINT,onsig); signal(SIGTERM,onsig);

    cout<<"\n╔════════════════════════════════════════════╗\n"
        <<"║   GoldenWeb Edge Node                      ║\n"
        <<"╚════════════════════════════════════════════╝\n"
        <<"  hub    : "<<cfg.hubs[0].first << ":" << cfg.hubs[0].second<<"\n"
        <<"  listen : "<<cfg.listen_port<<"\n"
        <<"  spool  : "<<cfg.spool_dir<<"\n"
        <<"  crypto : "<<crypto::backendName()<<"\n"
        <<"  transport: "<<(cfg.hubs[0].first.rfind("https://",0)==0 ? std::string("\033[32mTLS (https, certificate verified)\033[0m") : std::string("\033[33mplaintext HTTP\033[0m — give a remote hub as https://"))<<"\n"
        <<"  hubs   : "<<cfg.hubs.size()
        <<(cfg.hubs.size()<2 ? "  (single — if the hub dies, this edge stops relaying)" : "")
        <<"\n\n";

    // ── plaintext transport check ──
    //   Connecting to a remote hub in plaintext exposes the edge API key as-is.
    //   Matches the hub's transport.h, which refuses to start in the same situation.
    {
        // relaying through neighbors also carries user keys — judged by the same standard
        auto targets = cfg.hubs;
        targets.insert(targets.end(), cfg.peers.begin(), cfg.peers.end());
        auto why = EdgeNodeApp::checkTransport(targets);
        if(!why.empty()){
            cerr << "\n\033[31m[FATAL] " << why << "\033[0m\n\n";
            return 1;
        }
    }

    // exclusive spool lock (v135) — a second gwnode on the same spool would double-sign with the same lane key
    std::string lock_why;
    int spool_lock=acquireSpoolLock(cfg.spool_dir, &lock_why);
    if(spool_lock<0){ cerr<<"\n\033[31m[FATAL] "<<lock_why<<"\033[0m\n\n"; return 1; }

    static EdgeNodeApp app(cfg);
    if(rotate_lane_key){
        // one-shot command — writes the rotation record to the spool and exits. The next normal start announces it.
        std::string msg;
        bool ok=app.rotateLaneKeyNow(msg);
        if(ok) cout<<"[WEAVE] \033[32m"<<msg<<"\033[0m\n";
        else   cerr<<"[WEAVE] \033[31mlane key rotation failed: "<<msg<<"\033[0m\n";
        releaseSpoolLock(spool_lock);
        return ok ? 0 : 1;
    }

    if(app.pin().isPinned()){
        cout<<"[NODE] trusted hub pin: "<<app.pin().pin().substr(0,16)
            <<"... ("<<app.pin().source()<<(app.pin().isLocked()?", locked":"")<<")\n";
        if(!app.verifyHub())
            cerr<<"[NODE] \033[31mHub verification failed — relaying is blocked: "
                <<app.pinStatus()<<"\033[0m\n";
        else
            cout<<"[NODE] \033[32mhub verified\033[0m\n";
    } else if(cfg.allow_tofu){
        cerr<<"[NODE] \033[33mWARNING: --trust-on-first-use — the first hub key seen will be trusted (development only).\n"
            <<"         If that first connection is intercepted, this node trusts the wrong hub.\033[0m\n";
        app.verifyHub();
    } else {
        // hub pin required — running without a pin would follow any hub. Official builds embed it with make PIN=.
        cerr<<"[NODE] \033[31mno hub pin — refusing to start.\033[0m\n"
            <<"       This build has no built-in hub key (official builds use make PIN=<hub public key>).\n"
            <<"       Give the hub's public key with --pin HEX64, or for development only --trust-on-first-use.\n";
        releaseSpoolLock(spool_lock);
        return 1;
    }

    if(!app.verifyRegistration())
        cerr<<"[NODE] warning: could not verify registration. Continuing (hub may be down).\n";

    // web mode — must start before routes are registered (routes can't be added once the server is running).
    //   If a genesis was saved, it starts right away even without the hub.
    // v169: the default is automatic — a web node if the spool has a genesis or the hub is in web mode, a plain edge if the hub is central.
    //   If the hub is unreachable and nothing is saved, it can't decide — it tries web mode (the default mode is web).
    if(web_choice<0){
        int hm = app.hasSavedWebGenesis() ? 1 : app.hubWebMode();
        cfg.web_on = hm!=0;
        app.setWebOn(cfg.web_on);
        cout<<"[MODE] "<<(hm==1 ? "web (hub is in web mode)" : hm==0 ? "plain edge (hub is in central mode)" : "trying web (hub unreachable — default)")<<endl;
    }
    if(cfg.web_on){
        bool ok=false;
        for(int i=0;i<10 && !ok;i++){
            ok=app.startWeb();
            if(!ok){ app.verifyRegistration(); this_thread::sleep_for(chrono::seconds(2)); }
        }
        if(!ok) cerr<<"[WEB] \033[31mcould not start web mode — running as a plain edge\033[0m\n";
    }

    HttpServer srv(cfg.listen_port);
    g_srv=&srv;
    // ── inbound transport security (v130) ── users bring their own key (Authorization) to this node.
    //   Same rules as the hub: loopback only by default; to open to the outside, be behind a TLS proxy (GW_BEHIND_TLS_PROXY=1 — plaintext requests with keys get 403)
    //   or explicitly accept the risk. Before, it was always open in plaintext on all interfaces. Signed messages from neighbor nodes (no keys) are not blocked.
    {
        auto tls=transport::evaluate();
        if(!tls.allowed){ cerr<<"\n\033[31m[FATAL] "<<tls.message<<"\033[0m\n"; return 1; }
        srv.setBindAddress(tls.bind_addr);
        srv.setTransportMode((int)tls.mode);
        cout<<"[NODE] listen "<<tls.bind_addr<<":"<<cfg.listen_port<<" — "<<transport::modeStr(tls.mode)<<"\n";
    }
    app.registerRoutes(srv);

    if(cfg.weave_on)
        cout<<"[WEAVE] neighbors "<<cfg.peers.size()<<", interval "<<cfg.weave_sec<<" s"
            <<(cfg.peers.empty()? "  (no neighbors — building the lane only, without gossip or detours)" : "")<<"\n";

    thread worker([&]{
        int t=0;
        uint64_t wt=0;
        while(g_run){
            this_thread::sleep_for(chrono::seconds(1));
            if(!g_run) break;
            if(t % cfg.drain_sec == 0) app.drainOnce();
            if(t % cfg.heartbeat_sec == 0) app.heartbeatOnce();
            if(cfg.weave_on && t % cfg.weave_sec == 0) app.weaveTick(wt++);
            if(t % 3 == 0){
                app.webJoinIfNeeded();
                // the consensus node stopped on a store error — don't keep using a half-changed node. Exiting the process lets
                //   the supervisor (systemd etc.) restart it, picking up from the last intact state in the store.
                if(app.webFaulted()){
                    cerr<<"[WEB] \033[31mthe consensus node stopped on an exception (check storage) — exiting\033[0m"<<endl;
                    std::_Exit(3);
                }
            }
            t++;
        }
    });

    // watch for new blocks by long poll — witnesses right after sealing (thread separate from the periodic jobs)
    thread watcher([&]{
        while(g_run){
            if(!cfg.weave_on){ this_thread::sleep_for(chrono::seconds(1)); continue; }
            if(!app.watchOnce(4000)) this_thread::sleep_for(chrono::seconds(1));
        }
    });

    cout<<"[NODE] listening on :"<<cfg.listen_port<<"  (Ctrl+C to stop)\n\n";
    srv.start();

    g_run=false;
    worker.join();
    watcher.join();
    cout<<"[NODE] stopped. queued="<<app.queued()<<"\n";
    return 0;
}
