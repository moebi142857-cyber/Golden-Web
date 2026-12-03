#pragma once
// ═══════════════════════════════════════════════════
// signing.h — asymmetric signatures (Ed25519)
//
//   Why: hub pinning only works if "public key to verify, private key to sign"
//   are separate. HMAC is a symmetric key, so once it is embedded in a client
//   it can also be used to sign. Anyone with the client could impersonate the hub.
//
//   Approach: libsodium is **loaded dynamically at run time**.
//     · no development headers needed to build (keeps external build dependencies at 0)
//     · we don't write our own crypto (nothing for an audit to flag)
//     · without it, it fails clearly — it never silently falls back to something weaker
//
//   Where libsodium is missing, features that need signatures are disabled.
//   "Doesn't work" is better than "works but isn't safe".
// ═══════════════════════════════════════════════════
#include <string>
#include <vector>
#include <mutex>
#include <stdexcept>
#include <cstring>
#include <dlfcn.h>
#include "crypto.h"

namespace sign {

// crypto.h owns the libsodium loader (avoids loading it twice).
// Here we only take out the signature symbols.
class Sodium {
public:
    static constexpr size_t PK = 32, SK = 64, SIG = 64, SEED = 32;
    static bool ready(){
        auto& L=crypto::sodium::Lib::get();
        return L.ok() && L.sign_keypair && L.sign_detached && L.sign_verify;
    }
    static std::string error(){
        auto& L=crypto::sodium::Lib::get();
        if(!L.ok()) return L.error();
        return "libsodium missing crypto_sign symbols";
    }
    static bool keypair(unsigned char* pk, unsigned char* sk){
        auto& L=crypto::sodium::Lib::get();
        return ready() && L.sign_keypair(pk,sk)==0;
    }
    static bool seedKeypair(unsigned char* pk, unsigned char* sk, const unsigned char* seed){
        auto& L=crypto::sodium::Lib::get();
        if(!ready()||!L.sign_seed_keypair) return false;
        return L.sign_seed_keypair(pk,sk,seed)==0;
    }
    static bool signDetached(unsigned char* sig, const std::string& msg, const unsigned char* sk){
        auto& L=crypto::sodium::Lib::get();
        if(!ready()) return false;
        unsigned long long n=0;
        return L.sign_detached(sig,&n,(const unsigned char*)msg.data(),msg.size(),sk)==0 && n==SIG;
    }
    static bool verifyDetached(const unsigned char* sig, const std::string& msg,
                               const unsigned char* pk){
        auto& L=crypto::sodium::Lib::get();
        if(!ready()) return false;
        return L.sign_verify(sig,(const unsigned char*)msg.data(),msg.size(),pk)==0;
    }
};

inline bool available(){ return Sodium::ready(); }
inline std::string unavailableReason(){ return Sodium::error(); }

// ── key pair ──
struct SignKeyPair {
    std::string public_hex;    // 64 hex chars (32 bytes)
    std::string secret_hex;    // 128 hex chars (64 bytes) — never distribute

    bool valid() const { return public_hex.size()==64 && secret_hex.size()==128; }
};

inline SignKeyPair generate(){
    if(!available())
        throw std::runtime_error("signing unavailable: "+unavailableReason());
    unsigned char pk[Sodium::PK], sk[Sodium::SK];
    if(!Sodium::keypair(pk,sk))
        throw std::runtime_error("keypair generation failed");
    SignKeyPair kp;
    kp.public_hex = crypto::bytes_to_hex(std::string((char*)pk, Sodium::PK));
    kp.secret_hex = crypto::bytes_to_hex(std::string((char*)sk, Sodium::SK));
    return kp;
}

// deterministic generation from a seed — for backup and recovery
inline SignKeyPair fromSeed(const std::string& seed_hex){
    if(!available())
        throw std::runtime_error("signing unavailable: "+unavailableReason());
    if(!crypto::is_hex(seed_hex))
        throw std::invalid_argument("seed must be hex");
    std::string raw = crypto::hex_to_bytes(seed_hex);
    if(raw.size() != Sodium::SEED)
        throw std::invalid_argument("seed must be 32 bytes (64 hex chars)");
    unsigned char pk[Sodium::PK], sk[Sodium::SK];
    if(!Sodium::seedKeypair(pk,sk,(const unsigned char*)raw.data()))
        throw std::runtime_error("seed keypair failed");
    SignKeyPair kp;
    kp.public_hex = crypto::bytes_to_hex(std::string((char*)pk, Sodium::PK));
    kp.secret_hex = crypto::bytes_to_hex(std::string((char*)sk, Sodium::SK));
    return kp;
}

// ── sign / verify ──
//   sign needs the private key; verify needs only the public key.
//   This separation is what pinning relies on.
inline std::string signMessage(const std::string& msg, const std::string& secret_hex){
    if(!available())
        throw std::runtime_error("signing unavailable: "+unavailableReason());
    if(!crypto::is_hex(secret_hex))
        throw std::invalid_argument("secret key must be hex");
    std::string sk = crypto::hex_to_bytes(secret_hex);
    if(sk.size()!=Sodium::SK) throw std::invalid_argument("bad secret key length");
    unsigned char sig[Sodium::SIG];
    if(!Sodium::signDetached(sig,msg,(const unsigned char*)sk.data()))
        throw std::runtime_error("sign failed");
    return crypto::bytes_to_hex(std::string((char*)sig, Sodium::SIG));
}

inline bool verifyMessage(const std::string& msg, const std::string& sig_hex,
                          const std::string& public_hex){
    if(!available()) return false;
    if(sig_hex.size()!=128 || public_hex.size()!=64) return false;
    // ★ also check that the characters are valid.
    //   If we called hex_to_bytes after checking only the length, input of the right length
    //   but with bad characters would throw. gwverify has no global try/catch, so it simply died —
    //   **the tool that verifies an untrusted hub was killed by that hub**.
    //   Returning false here gets reported normally as "verification failed".
    if(!crypto::is_hex(sig_hex) || !crypto::is_hex(public_hex)) return false;
    std::string sig = crypto::hex_to_bytes(sig_hex);
    std::string pk  = crypto::hex_to_bytes(public_hex);
    if(sig.size()!=Sodium::SIG || pk.size()!=Sodium::PK) return false;
    return Sodium::verifyDetached((const unsigned char*)sig.data(), msg,
                                        (const unsigned char*)pk.data());
}

} // namespace sign
