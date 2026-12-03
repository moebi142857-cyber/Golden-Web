#pragma once
// ═══════════════════════════════════════════════════
// relaysig.h — edge relay where the user signs every request (v141)
//
//   Before, hub-mode /tx carried the user's API key (Bearer) to the edge. The edge passed that key to the hub
//   as X-User-Authorization, and if the hub was unreachable it handed it to a neighbor edge or kept it in the spool.
//   That key was a credential not bound to the request, so the edge operator (or a neighbor the user didn't pick)
//   could later move that account's money.
//
//   Now the user registers a relay key (Ed25519 public key) **directly** with the hub and signs every transfer with it.
//   All the edge sees is the signature for that one transfer — changing the amount, recipient or idem breaks the signature,
//   and resending it unchanged has the same idem, so the same transaction comes back.
//
//   Signed message (length-prefixed — boundaries can't shift even if a field contains '|'):
//     "GWU1-SIG|" + "GWU1" + for each field "|<length>:<value>"
//     field order: from, to, amount, memo, idem, ts_ms, relay_pub
//   Time range the hub accepts: WINDOW_MS (1 hour) in the past to SKEW_MS (5 minutes) in the future.
//
//   ── hub store ──
//   relay_keys  : public key → {account, created_ms, revoked_ms, added_by (ID of the API key that registered it)}
//   relay_used_<0..5> : SHA-256(signature) → {tx_id, ts_ms}   — also blocks replays after the idempotency records are cleaned up.
//                 Split into six buckets by the hour of the signing time (v155). When a bucket is emptied everything in it has expired, so no table scan.
//                 (Up to v154 there was a single relay_used — every 1000 entries the whole table was scanned on the request thread. Leftover rows are looked up and deleted once expired.)
//   relay_index : account → {rev, active:[public keys], revoked:[public keys]}   — per-account index (v154). relay_keys is the source of truth; this is how to find them.
//
//   ── index (v154) ──
//   Before, registering, listing and revoking keys, and rotating API keys, scanned the whole relay_keys table. It slowed down as accounts grew, and the gap between
//   the limit check and the write let concurrent registrations exceed the limit (8). Now registration first claims a slot with a conditional write to the index, then writes the row.
//     · Because of this order there is never a key "with a row but not in the index" — such a key would be a live signing right that revocation misses.
//     · The opposite (a slot only in the index) has no signing right, and registering the same key again continues it. It only occupies a slot for a while.
//     · For revoked keys the index keeps only the latest MAX_REVOKED_LISTED (so it doesn't grow forever). The rows stay and keep blocking.
//   Rows from before v153 are moved into the index on first write (meta/relay_index_v1). If the move can't finish, it scans the table as before.
// ═══════════════════════════════════════════════════
#include <string>
#include <vector>
#include <algorithm>
#include <atomic>
#include <climits>
#include "json.h"
#include "crypto.h"
#include "signing.h"
#include "store.h"

namespace relaysig {

constexpr int64_t WINDOW_MS = 3600LL*1000;     // must reach the hub within this time after signing (including what was held while the hub was unreachable)
constexpr int64_t SKEW_MS   = 5LL*60*1000;     // accepted even if the user's clock is this far ahead
constexpr size_t  MAX_KEYS_PER_ACCOUNT = 8;
constexpr size_t  MAX_REVOKED_LISTED = 32;     // number of revoked keys kept in the list

inline bool hex64(const std::string& s){ return s.size()==64 && crypto::is_hex(s); }

inline std::string canonical(const std::string& from, const std::string& to, const std::string& amount,
                             const std::string& memo, const std::string& idem, int64_t ts_ms,
                             const std::string& pub){
    std::string o="GWU1";
    for(const std::string& f : {from, to, amount, memo, idem, std::to_string(ts_ms), pub})
        o+="|"+std::to_string(f.size())+":"+f;
    return o;
}
inline std::string message(const Json& b){
    return "GWU1-SIG|"+canonical(b.get_str("from"), b.get_str("to"), b.get_str("amount"), b.get_str("memo",""),
                                 b.get_str("idem"), b.get_int("ts_ms"), b.get_str("relay_pub"));
}

inline bool isSigned(const Json& b){ return b.type==Json::OBJ && b.has("relay_sig"); }

// builds a signed transfer body (gwwallet, tests)
inline Json make(const std::string& from, const std::string& to, const std::string& amount,
                 const std::string& memo, const std::string& idem, int64_t ts_ms,
                 const std::string& pub, const std::string& sec){
    Json b=Json::object();
    b["from"]=from; b["to"]=to; b["amount"]=amount; b["memo"]=memo; b["idem"]=idem;
    b["ts_ms"]=(int64_t)ts_ms; b["relay_pub"]=pub;
    b["relay_sig"]=sign::signMessage(message(b), sec);
    return b;
}

// checks possible without the registry — format, and "is the body signed by relay_pub".
//   The edge uses this before holding or forwarding to neighbors (so broken signatures can't fill the spool). Only the hub knows whether the key belongs to that account.
inline bool selfCheck(const Json& b, std::string* why=nullptr){
    auto fail=[&](const char* w){ if(why) *why=w; return false; };
    if(b.get_str("from").empty() || b.get_str("to").empty() || b.get_str("amount").empty()) return fail("from/to/amount required");
    if(b.get_str("idem").empty()) return fail("IDEMPOTENCY_KEY_REQUIRED");
    if(b.get_int("ts_ms")<=0) return fail("RELAY_SIG_MALFORMED — ts_ms required");
    if(!hex64(b.get_str("relay_pub"))) return fail("RELAY_SIG_MALFORMED — relay_pub");
    if(!sign::verifyMessage(message(b), b.get_str("relay_sig"), b.get_str("relay_pub"))) return fail("RELAY_SIG_INVALID");
    return true;
}

// ── hub-side registry ──
class Registry {
    Database* db_;
    using Pubs=std::vector<std::string>;
    static Pubs pubsOf(const Json& idx, const char* field){
        Pubs v;
        if(idx.has(field)) for(auto& e : idx.obj.at(field).arr) v.push_back(e.str);
        return v;
    }
    static Json pubsJson(const Pubs& v){ Json a=Json::array(); for(auto& p : v) a.push(Json(p)); return a; }
    static bool in(const Pubs& v, const std::string& p){ return std::find(v.begin(),v.end(),p)!=v.end(); }
    static void drop(Pubs& v, const std::string& p){ v.erase(std::remove(v.begin(),v.end(),p),v.end()); }
    static void retire(Pubs& active, Pubs& revoked, const std::string& p){
        drop(active,p);
        if(!in(revoked,p)) revoked.push_back(p);
        if(revoked.size()>MAX_REVOKED_LISTED) revoked.erase(revoked.begin(), revoked.end()-MAX_REVOKED_LISTED);
    }
    // conditionally updates one index entry. If fn returns false it stops without writing (*refused=true).
    template<class F> bool updateIndex(const std::string& account, F fn, bool* refused=nullptr){
        for(int attempt=0; attempt<64; attempt++){
            Json cur=db_->get("relay_index",account);
            int64_t rev= cur.type==Json::OBJ ? cur.get_int("rev",0) : 0;
            Pubs active=pubsOf(cur,"active"), revoked=pubsOf(cur,"revoked");
            if(!fn(active,revoked)){ if(refused) *refused=true; return false; }
            Json j=Json::object(); j["rev"]=(int64_t)(rev+1); j["active"]=pubsJson(active); j["revoked"]=pubsJson(revoked);
            if(db_->putIfVersion("relay_index",account,j,rev,"rev")) return true;
        }
        return false;
    }
    // moves rows registered before v153 into the index. Same result even if several processes do it at once.
    bool ensureIndex(){
        if(db_->get("meta","relay_index_v1").type!=Json::NUL) return true;
        bool ok=true;
        for(auto& k : db_->keys("relay_keys")){
            auto j=db_->get("relay_keys",k);
            if(j.type!=Json::OBJ) continue;
            const bool dead=j.get_int("revoked_ms")!=0;
            ok = updateIndex(j.get_str("account"), [&](Pubs& a, Pubs& r){
                if(dead) retire(a,r,k); else if(!in(a,k)) a.push_back(k);
                return true;
            }) && ok;
        }
        if(!ok) return false;
        Json f=Json::object(); f["at_ms"]=(int64_t)crypto::now_ms();
        return db_->put("meta","relay_index_v1",f);
    }
    // the account's keys — active (including those whose revocation hasn't reached the index yet). If the index can't be used, scan the table (revocation must not miss any).
    Pubs activeKeys(const std::string& account){
        if(ensureIndex()) return pubsOf(db_->get("relay_index",account),"active");
        Pubs v;
        for(auto& k : db_->keys("relay_keys")) if(db_->get("relay_keys",k).get_str("account")==account) v.push_back(k);
        return v;
    }
    Pubs allKeys(const std::string& account){
        Pubs v=activeKeys(account);
        for(auto& p : pubsOf(db_->get("relay_index",account),"revoked")) if(!in(v,p)) v.push_back(p);
        return v;
    }
public:
    explicit Registry(Database* db) : db_(db) {}

    size_t activeCount(const std::string& account){
        size_t n=0;
        for(auto& k : activeKeys(account)){
            auto j=db_->get("relay_keys",k);
            if(j.get_str("account")==account && j.get_int("revoked_ms")==0) n++;
        }
        return n;
    }
    // returns: "" = success, otherwise an error code
    std::string add(const std::string& account, const std::string& pub, const std::string& added_by=""){
        if(!hex64(pub)) return "BAD_PUBLIC_KEY";
        auto ex=db_->get("relay_keys", pub);
        if(ex.type==Json::OBJ){
            if(ex.get_str("account")!=account) return "RELAY_KEY_TAKEN";          // another account's key — one key, one account
            if(ex.get_int("revoked_ms")!=0) return "RELAY_KEY_REVOKED";          // revoked keys are never revived
            return "";                                                             // already registered — leave it
        }
        if(!ensureIndex()) return "STORAGE_WRITE_FAILED";
        // claim the slot first — the limit check and the write are one conditional write (concurrent registrations can't exceed the limit)
        bool full=false;
        if(!updateIndex(account, [&](Pubs& a, Pubs& r){
            if(in(a,pub)) return true;                                             // retry of a registration that claimed the slot and was cut off
            if(a.size()>=MAX_KEYS_PER_ACCOUNT)                                     // look for slots whose revocation never reached the index
                for(auto& p : Pubs(a)) if(db_->get("relay_keys",p).get_int("revoked_ms")!=0) retire(a,r,p);
            if(a.size()>=MAX_KEYS_PER_ACCOUNT) return false;
            a.push_back(pub); return true;
        }, &full)) return full ? "TOO_MANY_RELAY_KEYS" : "STORAGE_WRITE_FAILED";
        Json j=Json::object(); j["account"]=account; j["created_ms"]=(int64_t)crypto::now_ms(); j["revoked_ms"]=(int64_t)0; j["added_by"]=added_by;
        if(db_->putIfAbsent("relay_keys", pub, j)) return "";
        auto now=db_->get("relay_keys", pub);                                      // someone wrote it first in the meantime
        if(now.get_str("account")==account) return now.get_int("revoked_ms")!=0 ? "RELAY_KEY_REVOKED" : "";
        updateIndex(account, [&](Pubs& a, Pubs&){ drop(a,pub); return true; });
        return "RELAY_KEY_TAKEN";
    }
    std::string revoke(const std::string& account, const std::string& pub){
        if(!hex64(pub)) return "BAD_PUBLIC_KEY";
        auto ex=db_->get("relay_keys", pub);
        if(ex.type!=Json::OBJ || ex.get_str("account")!=account) return "RELAY_KEY_NOT_FOUND";
        if(ex.get_int("revoked_ms")!=0) return "";
        ex["revoked_ms"]=(int64_t)crypto::now_ms();
        if(!db_->put("relay_keys", pub, ex)) return "STORAGE_WRITE_FAILED";
        if(ensureIndex()) updateIndex(account, [&](Pubs& a, Pubs& r){ retire(a,r,pub); return true; });   // even on failure the row is the source of truth
        return "";
    }
    // ★ v146 — follows API key revocation. Before, relay keys lived separately from API keys: if a stolen API key was used to register a relay key,
    //   the attacker could keep signing and moving money with that relay key even after every API key was revoked in incident response.
    //   If added_by is empty, all keys of the account; otherwise only keys that API key registered. Returns the number revoked.
    //   ★ v154 — keys whose write failed are reported in *failed. Before they were just left out of the count, so the caller couldn't tell whether a live key remained.
    int revokeMatching(const std::string& account, const std::string& added_by, int* failed=nullptr){
        int n=0;
        for(auto& k : activeKeys(account)){
            auto j=db_->get("relay_keys",k);
            const int64_t now=crypto::now_ms();
            if(j.type!=Json::OBJ){
                // a registration that claimed a slot but has no row yet — if revoking the whole account, block that slot. Otherwise the registration could finish right after the revocation and survive.
                if(!added_by.empty()) continue;
                Json t=Json::object(); t["account"]=account; t["created_ms"]=(int64_t)now; t["revoked_ms"]=(int64_t)now; t["added_by"]="";
                db_->putIfAbsent("relay_keys",k,t);
                j=db_->get("relay_keys",k);
            }
            if(j.get_str("account")!=account) continue;
            if(j.get_int("revoked_ms")==0){
                if(!added_by.empty() && j.get_str("added_by")!=added_by) continue;
                j["revoked_ms"]=(int64_t)now;
                if(!db_->put("relay_keys",k,j)){ if(failed) ++*failed; continue; }
                n++;
            }
            updateIndex(account, [&](Pubs& a, Pubs& r){ retire(a,r,k); return true; });
        }
        return n;
    }
    Json list(const std::string& account){
        Json a=Json::array();
        for(auto& k : allKeys(account)){
            auto j=db_->get("relay_keys",k);
            if(j.get_str("account")!=account) continue;
            Json e=Json::object(); e["public_key"]=k; e["created_ms"]=j.get_int("created_ms");
            e["active"]= j.get_int("revoked_ms")==0;
            if(j.get_int("revoked_ms")) e["revoked_ms"]=j.get_int("revoked_ms");
            a.push(e);
        }
        return a;
    }

    // verifies a signed relay request — "" means it passes. now_ms can be injected for tests.
    std::string check(const Json& b, int64_t now_ms){
        std::string why;
        if(!selfCheck(b,&why)) return why;
        int64_t ts=b.get_int("ts_ms");
        if(ts < now_ms-WINDOW_MS) return "RELAY_SIG_EXPIRED — more than an hour since it was signed. Sign it again and resend";
        if(ts > now_ms+SKEW_MS)   return "RELAY_SIG_FROM_FUTURE — the signing time is more than 5 minutes ahead of the hub clock";
        auto k=db_->get("relay_keys", b.get_str("relay_pub"));
        if(k.type!=Json::OBJ) return "RELAY_KEY_UNKNOWN — register it directly with the hub via POST /api/relay-keys";
        if(k.get_int("revoked_ms")!=0) return "RELAY_KEY_REVOKED";
        if(k.get_str("account")!=b.get_str("from")) return "RELAY_KEY_NOT_OWNER — this key does not belong to the from account";
        return "";
    }
    static std::string usedKey(const Json& b){ return crypto::sha256(b.get_str("relay_sig")); }
    static constexpr int64_t HOUR_MS = 3600LL*1000;
    static constexpr int USED_BUCKETS = 6;
    static int64_t hourOf(int64_t ms){ return ms>=0 ? ms/HOUR_MS : -((-ms+HOUR_MS-1)/HOUR_MS); }
    static std::string usedTable(int64_t hour){ return "relay_used_"+std::to_string(((hour%USED_BUCKETS)+USED_BUCKETS)%USED_BUCKETS); }
    // the transaction ID if this signature was already processed. The bucket comes from the body's ts_ms — a signed value, so a replay looks in the same bucket.
    std::string usedTx(const Json& b){
        std::string t=db_->get(usedTable(hourOf(b.get_int("ts_ms"))), usedKey(b)).get_str("tx_id");
        return t.empty() ? db_->get("relay_used", usedKey(b)).get_str("tx_id") : t;   // records from before v154
    }
    void markUsed(const Json& b, const std::string& tx_id){
        Json j=Json::object(); j["tx_id"]=tx_id; j["ts_ms"]=b.get_int("ts_ms");
        db_->putIfAbsent(usedTable(hourOf(b.get_int("ts_ms"))), usedKey(b), j);
        static std::atomic<int64_t> swept{INT64_MIN};                 // once an hour per process
        int64_t h=hourOf(crypto::now_ms()), was=swept.load();
        if(was!=h && swept.compare_exchange_strong(was,h)) sweepUsed(crypto::now_ms());
    }
    // in hour H, empty bucket (H+2)%6 — it holds records signed in hour H-4, all expired (1 hour after signing + margin),
    //   and it only refills with signatures from hour H+2 (even allowing 5 minutes in the future, over an hour remains).
    //   Skipping a sweep is safe: leftover rows belong to signatures that have already expired, which check() blocks first. They only take up space.
    int sweepUsed(int64_t now_ms){
        int n=0;
        const std::string t=usedTable(hourOf(now_ms)+2);
        for(auto& k : db_->keys(t)) if(db_->del(t,k)) n++;
        const int64_t cut=now_ms-2*WINDOW_MS;
        for(auto& k : db_->keys("relay_used"))                      // the pre-v154 table — it no longer grows, so it is empty after two hours
            if(db_->get("relay_used",k).get_int("ts_ms") < cut && db_->del("relay_used",k)) n++;
        return n;
    }
};

} // namespace relaysig
