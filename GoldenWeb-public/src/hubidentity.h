#pragma once
// ═══════════════════════════════════════════════════
// hubidentity.h — hub identity and node pinning
//
//   Goal: make a node trust **only signatures from the hub it pinned**.
//   Even if someone runs another hub from the same code, nodes that didn't pin that hub's key
//   don't trust it.
//
//   Premise: asymmetric signatures. The public key is safe to embed in nodes (it can only verify),
//   and the private key lives only on the hub. HMAC doesn't work for this — the value embedded in a client
//   could also be used to sign, so anyone with the client could impersonate the hub.
//
//   ── what pinning blocks / doesn't block ──
//   blocks:          luring my node to someone else's hub (it just becomes a separate network)
//   blocks:          my node accepting approvals or receipts issued by a fake hub
//   doesn't block:   someone running a separate network **with their own nodes and their own hub**
//             (it is just a separate network using a different pin)
// ═══════════════════════════════════════════════════
#include <string>
#include <map>
#include <mutex>
#include <vector>
#include "signing.h"
#include "crypto.h"
#include "json.h"
#include "store.h"

// ── documents the hub signs ──
//   What nodes must verify. The format must be fixed for signatures to be reproducible.
struct SignedDoc {
    std::string type;        // "EDGE_APPROVAL", "RECEIPT", "ANCHOR", "HUB_INFO"
    std::string subject;     // subject (edge_id etc.)
    Json        body;
    int64_t     issued_ms = 0;
    int64_t     expires_ms = 0;
    std::string hub_key;     // public key of the signing hub (compared with the pin)
    std::string signature;

    // canonical serialization — what gets signed. Field order is fixed.
    std::string canonical() const {
        std::ostringstream o;
        o << type << '|' << subject << '|' << body.dump()
          << '|' << issued_ms << '|' << expires_ms << '|' << hub_key;
        return o.str();
    }
    Json toJson() const {
        Json j=Json::object();
        j["type"]=type; j["subject"]=subject; j["body"]=body;
        j["issued_ms"]=(int64_t)issued_ms; j["expires_ms"]=(int64_t)expires_ms;
        j["hub_key"]=hub_key; j["signature"]=signature;
        return j;
    }
    static SignedDoc fromJson(const Json& j){
        SignedDoc d;
        d.type=j.get_str("type"); d.subject=j.get_str("subject");
        if(j.has("body")) d.body=j.obj.at("body");
        d.issued_ms=j.get_int("issued_ms"); d.expires_ms=j.get_int("expires_ms");
        d.hub_key=j.get_str("hub_key"); d.signature=j.get_str("signature");
        return d;
    }
};

// ═══════════════════════════════════════
//  hub side — holds the private key, issues signatures
// ═══════════════════════════════════════
// where the private key came from. If it's in the store, a DB leak = hub impersonation.
enum class KeySource { ENV_SEED, GENERATED_STORED, LOADED_STORED };

class HubIdentity {
    sign::SignKeyPair kp_;
    KeySource   key_source_ = KeySource::GENERATED_STORED;
    bool        seed_mismatch_ = false;
    bool loaded_=false;
    std::string hub_name_;
    mutable std::mutex mu_;
    Database* db_=nullptr;

public:
    void attach(Database* db){ db_=db; }

    // loads the existing identity or creates a new one.
    // The private key lives only on disk and is never exposed through the API.
    bool loadOrCreate(const std::string& name, const std::string& seed_hex=""){
        std::lock_guard lk(mu_);
        if(!sign::available()) return false;
        hub_name_=name;
        if(db_){
            auto j=db_->get("meta","hub_identity");
            if(j.type!=Json::NUL && !j.get_str("secret_hex").empty()){
                kp_.public_hex=j.get_str("public_hex");
                kp_.secret_hex=j.get_str("secret_hex");
                hub_name_=j.get_str("name",name);
                loaded_=kp_.valid();
                key_source_=KeySource::LOADED_STORED;
                return loaded_;
            }
        }
        try{ kp_ = seed_hex.empty() ? sign::generate() : sign::fromSeed(seed_hex); }
        catch(const std::exception&){ return false; }
        loaded_=kp_.valid();

        // ── should the private key be written to the store ──
        //   ★ if the seed came from outside (GW_HUB_SEED), **the private key is not written to the DB.**
        //     The same seed regenerates the same key deterministically, so there is no reason to store it,
        //     and not storing it means a DB leak does not lead straight to hub impersonation.
        //     This is the only setup in which the "pinning defends against fake hubs" argument holds.
        //   Without a seed, the generated key has to be stored — the limitation in that case is
        //   stated in the startup log (see KeySource).
        key_source_ = seed_hex.empty() ? KeySource::GENERATED_STORED
                                       : KeySource::ENV_SEED;
        if(loaded_ && db_ && key_source_==KeySource::ENV_SEED){
            // keep only public information. For checking agreement with other nodes.
            Json pj=Json::object();
            pj["name"]=hub_name_;
            pj["public_hex"]=kp_.public_hex;
            pj["source"]="env_seed";
            pj["created"]=crypto::timestamp_str();
            if(!db_->putIfAbsent("meta","hub_identity_pub", pj)){
                auto ex=db_->get("meta","hub_identity_pub");
                if(ex.type!=Json::NUL && ex.get_str("public_hex")!=kp_.public_hex)
                    seed_mismatch_ = true;   // a different seed was set on different nodes
            }
            return loaded_;
        }
        if(loaded_ && db_){
            Json j=Json::object();
            j["name"]=hub_name_;
            j["public_hex"]=kp_.public_hex;
            j["secret_hex"]=kp_.secret_hex;   // access control on this file is what protects the private key
            j["created"]=crypto::timestamp_str();

            // ★ written with an atomic claim.
            //   Overwriting unconditionally **splits the identity** when two nodes start at the same time.
            //   Each node would get a different hub key, and the premise of pinning collapses
            //   (measured: hub1 f08df916... / hub2 85aeafc8...).
            if(!db_->putIfAbsent("meta","hub_identity", j)){
                // another node created it first — follow that identity.
                auto ex = db_->get("meta","hub_identity");
                if(ex.type!=Json::NUL && !ex.get_str("secret_hex").empty()){
                    kp_.public_hex = ex.get_str("public_hex");
                    kp_.secret_hex = ex.get_str("secret_hex");
                    hub_name_      = ex.get_str("name", hub_name_);
                    loaded_ = kp_.valid();
                } else loaded_ = false;
            }
        }
        return loaded_;
    }

    // moves to a new key (v151, WeaveHub::rotateHubKey). The old secret key is overwritten in the store.
    //   A GW_HUB_SEED setup writes no secret key and only changes the public key record — change GW_HUB_SEED to the new seed before restarting.
    bool adopt(const sign::SignKeyPair& next){
        std::lock_guard lk(mu_);
        if(!next.valid()) return false;
        if(db_){
            Json j=Json::object();
            j["name"]=hub_name_; j["public_hex"]=next.public_hex; j["created"]=crypto::timestamp_str();
            if(key_source_==KeySource::ENV_SEED){
                j["source"]="env_seed";
                if(!db_->put("meta","hub_identity_pub", j)) return false;
            } else {
                j["secret_hex"]=next.secret_hex;
                if(!db_->put("meta","hub_identity", j)) return false;
            }
        }
        kp_=next;
        return true;
    }
    // reads the new key if another hub process did the rotation (not applicable to seed setups — they must restart)
    void reloadStored(){
        std::lock_guard lk(mu_);
        if(!db_ || key_source_==KeySource::ENV_SEED) return;
        auto j=db_->get("meta","hub_identity");
        if(j.type==Json::OBJ && !j.get_str("secret_hex").empty() && j.get_str("public_hex")!=kp_.public_hex){
            kp_.public_hex=j.get_str("public_hex"); kp_.secret_hex=j.get_str("secret_hex");
        }
    }

    bool ready() const { std::lock_guard lk(mu_); return loaded_; }
    std::string publicKey() const { std::lock_guard lk(mu_); return kp_.public_hex; }
    KeySource keySource() const { return key_source_; }
    bool seedMismatch() const { return seed_mismatch_; }
    static const char* keySourceStr(KeySource s){
        switch(s){
            case KeySource::ENV_SEED:         return "env(GW_HUB_SEED) — private key not stored";
            case KeySource::GENERATED_STORED: return "generated+stored — private key is in the DB";
            default:                          return "stored — private key is in the DB";
        }
    }
    std::string name() const { std::lock_guard lk(mu_); return hub_name_; }

    // issue a signature
    SignedDoc issue(const std::string& type, const std::string& subject,
                    const Json& body, int64_t ttl_ms=0){
        std::lock_guard lk(mu_);
        if(!loaded_) throw std::runtime_error("hub identity not initialized");
        SignedDoc d;
        d.type=type; d.subject=subject; d.body=body;
        d.issued_ms=crypto::now_ms();
        d.expires_ms= ttl_ms>0 ? d.issued_ms+ttl_ms : 0;
        d.hub_key=kp_.public_hex;
        d.signature=sign::signMessage(d.canonical(), kp_.secret_hex);
        return d;
    }

    // raw message signature — for block signatures in weave.h.
    //   Callers pass only messages that already carry a domain prefix ("GWB1-SIG|" etc.).
    //   This keeps them from mixing with SignedDoc's canonical form.
    std::string signRaw(const std::string& msg){
        std::lock_guard lk(mu_);
        if(!loaded_) throw std::runtime_error("hub identity not initialized");
        return sign::signMessage(msg, kp_.secret_hex);
    }

    // public information — used by nodes to get the pin (first time only, over a safe path)
    Json publicInfoJson() const {
        std::lock_guard lk(mu_);
        Json j=Json::object();
        j["hub_name"]=hub_name_;
        j["public_key"]=kp_.public_hex;
        j["algorithm"]="Ed25519";
        j["signing_available"]=sign::available();
        if(!sign::available()) j["reason"]=sign::unavailableReason();
        return j;
    }
};

// ═══════════════════════════════════════
//  node side — holds only the public key, can only verify
// ═══════════════════════════════════════
class HubPin {
    std::string pinned_;       // trusted hub public key (the root — stays the same across rotations)
    std::string current_;      // the current key reached by following the rotation chain from the root (v151). Empty means the root
    std::string source_;       // where it came from (built in / config / TOFU)
    bool        locked_=false; // once locked it can't be changed
    mutable std::mutex mu_;

public:
    // pin built in at compile time. Each distribution embeds its own.
    // Empty means unset, and only then can it be set by config or TOFU.
    static const char* builtinPin();

    void init(){
        std::lock_guard lk(mu_);
        std::string b=builtinPin();
        if(!b.empty() && b.size()==64){
            pinned_=b; source_="builtin"; locked_=true;   // a built-in pin can't be changed
        }
    }

    bool isPinned() const { std::lock_guard lk(mu_); return !pinned_.empty(); }
    bool isLocked() const { std::lock_guard lk(mu_); return locked_; }
    std::string pin() const { std::lock_guard lk(mu_); return pinned_; }
    std::string source() const { std::lock_guard lk(mu_); return source_; }
    // called after the caller has verified the rotation chain from the root. New documents from a retired key are not accepted.
    void setCurrent(const std::string& k){ std::lock_guard lk(mu_); current_=k; }
    std::string current() const { std::lock_guard lk(mu_); return current_.empty() ? pinned_ : current_; }

    // set the pin from config (refused if there is a built-in pin)
    bool setPin(const std::string& pub_hex, const std::string& src="config"){
        std::lock_guard lk(mu_);
        if(locked_) return false;
        if(pub_hex.size()!=64) return false;
        pinned_=pub_hex; source_=src;
        return true;
    }

    // TOFU (trust on first use) — fixes the key received on first connection.
    // Useless if the first connection is intercepted, so production should use a built-in pin.
    bool trustOnFirstUse(const std::string& pub_hex){
        std::lock_guard lk(mu_);
        if(locked_ || !pinned_.empty()) return false;
        if(pub_hex.size()!=64) return false;
        pinned_=pub_hex; source_="tofu";
        return true;
    }

    // ── verification ──
    enum class Verdict { OK, NOT_PINNED, WRONG_HUB, BAD_SIGNATURE, EXPIRED, MALFORMED,
                         SIGNING_UNAVAILABLE };
    static const char* verdictStr(Verdict v){
        switch(v){
            case Verdict::OK: return "OK";
            case Verdict::NOT_PINNED: return "NOT_PINNED";
            case Verdict::WRONG_HUB: return "WRONG_HUB";
            case Verdict::BAD_SIGNATURE: return "BAD_SIGNATURE";
            case Verdict::EXPIRED: return "EXPIRED";
            case Verdict::MALFORMED: return "MALFORMED";
            default: return "SIGNING_UNAVAILABLE";
        }
    }

    Verdict verify(const SignedDoc& d) const {
        if(!sign::available()) return Verdict::SIGNING_UNAVAILABLE;
        std::string p;
        { std::lock_guard lk(mu_); p=current_.empty() ? pinned_ : current_; }
        if(p.empty()) return Verdict::NOT_PINNED;
        if(d.hub_key.empty()||d.signature.empty()) return Verdict::MALFORMED;

        // 1) is the hub this document claims to be from the hub I trust
        //    The string comparison must come first. Even with a valid signature, someone else's hub is refused.
        if(!crypto::constant_time_equal(d.hub_key, p)) return Verdict::WRONG_HUB;

        // 2) does the signature actually verify with that public key
        if(!sign::verifyMessage(d.canonical(), d.signature, p))
            return Verdict::BAD_SIGNATURE;

        // 3) validity period
        if(d.expires_ms>0 && crypto::now_ms()>d.expires_ms) return Verdict::EXPIRED;
        return Verdict::OK;
    }

    Json statusJson() const {
        std::lock_guard lk(mu_);
        Json j=Json::object();
        j["pinned"]= !pinned_.empty();
        j["pin"]= pinned_.empty()? std::string("") : pinned_;
        j["current"]= current_.empty() ? pinned_ : current_;
        j["source"]=source_;
        j["locked"]=locked_;
        j["signing_available"]=sign::available();
        if(!sign::available()) j["reason"]=sign::unavailableReason();
        return j;
    }
};

// injected at build time: g++ -DGW_HUB_PIN='"<64 hex>"' ...
// if not defined it is unset — taken from the config file or TOFU.
inline const char* HubPin::builtinPin(){
#ifdef GW_HUB_PIN
    return GW_HUB_PIN;
#else
    return "";
#endif
}
