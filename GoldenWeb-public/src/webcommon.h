#pragma once
// ═══════════════════════════════════════════════════
// webcommon.h — shared web-mode routes (both hub and edge)
//
//   The edge (gwnode) is built without the hub server code.
//   So only the routes the hub and edge share live here. Hub-only routes are in the hub server.
//
//     POST /web/msg        bundle of consensus messages from a neighbor (transport layer)
//     GET  /web/peers      my neighbor list (neighbor exchange)
//     POST /web/submit     user-signed command {cmd:{…}} → mempool
//     GET  /web/status     height, round, members, neighbors
//     GET  /web/receipt?id=  command result
//     GET  /web/balance?account=  balance and nonce
//     GET  /web/cert?h=    commit certificate (anyone can verify it)
//     GET  /web/proof?account=  light proof for an account (up to the state root) — verify together with cert(h+1)
// ═══════════════════════════════════════════════════
#include <string>
#include "http.h"
#include "meshnet.h"
inline Json webBalanceJson(const mesh::State& s, const std::string& acct){
    Json j=Json::object();
    j["account"]=acct;
    j["usd_minor"]=(int64_t)s.balance(acct,"USD");
    j["gold_minor"]=(int64_t)s.balance(acct,"GOLD");
    auto n=s.nonces.find(acct); j["nonce"]=(int64_t)(n==s.nonces.end()?0:n->second);
    j["has_key"]=s.keys.count(acct)>0;
    j["height"]=(int64_t)s.height;
    j["chain"]=s.chain_id;                 // the wallet puts this in the body when it signs
    // recovery key — if a recovery is in progress, the owner can block it with the current key (cancel_recovery). If you didn't start it, block it right away.
    Json rj=s.recoveryJson(acct, s.height+1);
    if(rj.has("recovery")) j["recovery"]=rj.obj.at("recovery");
    if(rj.has("pending")){ j["pending_recovery"]=rj.obj.at("pending");
        j["warning"]="A recovery is in progress — if you did not start it, block it now with gwwallet cancel-recovery"; }
    return j;
}

// Gets the current runtime for each request. When the hub runs as several processes, only the process holding the signing lease
//   has a runtime (standby processes get nullptr → 503); when the lease moves, it switches to the newly created one.
//   It's a shared_ptr, so a request in flight during the swap keeps it alive until that request finishes.
using WebRef = std::function<std::shared_ptr<mesh::WebRuntime>()>;

inline HttpResponse webStandby(){
    return HttpResponse::error("WEB_STANDBY — this hub process is on standby (another process is doing web signing). Send to another node or the active hub",503);
}

inline void registerWebCommon(HttpServer& srv, WebRef get);
// for when there is a single fixed runtime, as on an edge
inline void registerWebCommon(HttpServer& srv, mesh::WebRuntime* fixed){
    std::shared_ptr<mesh::WebRuntime> alias(fixed, [](mesh::WebRuntime*){});   // does not own it
    registerWebCommon(srv, WebRef([alias]{ return alias; }));
}

inline void registerWebCommon(HttpServer& srv, WebRef get){
    srv.route("POST","/web/msg",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto b=Json::tryParse(r.body);
        if(b.type!=Json::OBJ) return HttpResponse::error("invalid json");
        return HttpResponse::json(rt->handleIncoming(b).dump());
    });
    srv.route("GET","/web/peers",[get](const HttpRequest&){
        auto rt=get(); if(!rt) return webStandby();
        return HttpResponse::json(rt->peersJson().dump());
    });
    srv.route("POST","/web/submit",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto b=Json::tryParse(r.body);
        if(b.type!=Json::OBJ || !b.has("cmd")) return HttpResponse::error("cmd required");
        auto c=mesh::Command::fromJson(b.obj.at("cmd"));
        std::string why=rt->submit(c);
        Json j=Json::object(); j["id"]=c.id(); j["accepted"]=why.empty();
        if(!why.empty()) j["error"]=why;
        j["note"]="Accepted is not committed. Check the result with GET /web/receipt?id=.";
        return HttpResponse::json(j.dump(), why.empty()?202:400);
    });
    srv.route("GET","/web/status",[get](const HttpRequest&){
        auto rt=get(); if(!rt) return webStandby();
        return HttpResponse::json(rt->statusJson().dump());
    });
    srv.route("GET","/web/receipt",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto it=r.params.find("id");
        if(it==r.params.end() || !mesh::hex64(it->second)) return HttpResponse::error("id required");
        mesh::Outcome o;
        Json j=Json::object(); j["id"]=it->second;
        if(!rt->receipt(it->second,o)){ j["status"]="PENDING"; return HttpResponse::json(j.dump()); }
        j["status"]= o.ok ? "COMMITTED" : "REJECTED"; j["ok"]=o.ok; if(!o.ok) j["error"]=o.error;
        return HttpResponse::json(j.dump());
    });
    srv.route("GET","/web/balance",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto it=r.params.find("account");
        if(it==r.params.end() || !mesh::validId(it->second)) return HttpResponse::error("account required");
        // reads just one account under the lock instead of copying the whole ledger (unauthenticated path)
        return HttpResponse::json(rt->accountJson(it->second, webBalanceJson).dump());
    });
    // light proof — evidence that the account leaf is in the root of the state at height H.
    //   The root is committed as the app_hash of the block at height H+1: GET /web/cert?h=H+1 (fine to fetch from another node)
    srv.route("GET","/web/proof",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto it=r.params.find("account");
        if(it==r.params.end() || !mesh::validId(it->second)) return HttpResponse::error("account required");
        Json p=rt->proof(it->second);
        if(p.has("error")) return HttpResponse::error(p.get_str("error")+" — too many light-proof requests. Try again shortly or ask another node",429);
        p["cert_height"]=(int64_t)(p.get_int("height")+1);
        return HttpResponse::json(p.dump());
    });
    srv.route("GET","/web/cert",[get](const HttpRequest& r){
        auto rt=get(); if(!rt) return webStandby();
        auto it=r.params.find("h");
        uint64_t h=0; if(it!=r.params.end()){ try{ h=std::stoull(it->second); }catch(...){} }
        if(h==0 || h>rt->height()) return HttpResponse::error("NOT_FOUND",404);
        return HttpResponse::json(rt->cert(h).toJson().dump());
    });
}

