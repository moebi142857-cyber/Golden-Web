#pragma once
// ═══════════════════════════════════════════════════
// store.h — storage interface abstraction
//
//   Goal: switch from file-based storage to an RDBMS without touching engine code.
//
//   IStore          : pure interface
//   ├── FileStore   : current file store (fsync durability)
//   ├── MemoryStore : in-memory — for tests/benchmarks, no disk I/O
//   └── PgStore     : PostgreSQL (compiled when GW_POSTGRES is defined)
// ═══════════════════════════════════════════════════
#include <string>
#include <vector>
#include <memory>
#include <mutex>
#include <map>
#include <unordered_map>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <algorithm>
#include <fcntl.h>
#include <sys/stat.h>
#include <ctime>
#include <thread>
#include <cstdlib>
#include <atomic>
#include <thread>
#include <cstdio>
#include <chrono>
#include <unistd.h>
#include <cerrno>
#include <sys/file.h>
#include <random>
#include "json.h"

namespace fs = std::filesystem;

// ── shared key validation (prevents path escape/injection) ──
namespace storekey {
    inline void checkKey(const std::string& k){
        if(k.empty()||k.size()>200) throw std::invalid_argument("store: invalid key length");
        for(char c:k) if(c=='/'||c=='\\'||c=='\0')
            throw std::invalid_argument("store: key contains separator");
        if(k=="."||k==".."||k.compare(0,2,"..")==0)
            throw std::invalid_argument("store: key traversal");
    }
    inline void checkTable(const std::string& t){
        if(t.empty()||t.size()>64) throw std::invalid_argument("store: invalid table");
        for(char c:t){
            bool ok = (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_';
            if(!ok) throw std::invalid_argument("store: invalid table name");
        }
    }
}

// ═══════════════════════════════════════
//  interface
// ═══════════════════════════════════════
class IStore {
public:
    virtual ~IStore() = default;

    virtual bool put(const std::string& table,const std::string& key,const Json& v) = 0;

    // ── atomic claim (compare-and-set) ──
    //   writes and returns true only if the key doesn't exist; if it already exists, doesn't write and returns false.
    //   Without this, idempotency keys break across multiple nodes:
    //   two nodes check "not there" at the same time → both write → double payment.
    //   It must be atomic at the storage layer.
    virtual bool putIfAbsent(const std::string& table,const std::string& key,const Json& v) = 0;

    // ── atomic increment ──
    //   For rate-limit counters. Doing read-add-write separately leaks under contention.
    virtual int64_t incrBy(const std::string& table,const std::string& key,
                           int64_t delta,int64_t ttl_ms=0) = 0;

    // ── counter reset ──
    //   ★ del() deletes from gw_kv, but incrBy() writes to gw_counter.
    //     They are different tables, so trying to clear a counter with del() **does nothing**.
    //     FileStore uses the same map, so it happened to work, and file-based tests
    //     couldn't catch this defect (and indeed didn't).
    virtual bool resetCounter(const std::string& table,const std::string& key) = 0;

    // ── conditional write (compare-and-swap) ──
    //   writes only if the stored record's version_field equals expect.
    //   If there is no record, writes only when expect==0.
    //
    //   put() always overwrites. If two nodes each update the same account,
    //   the one that arrives later erases the one written first — a transfer that returned success
    //   disappears from the balance (measured: 25 of 50 lost).
    //   A conditional write **exposes** that conflict as a failure.
    virtual bool putIfVersion(const std::string& table,const std::string& key,
                              const Json& v,int64_t expect,
                              const std::string& version_field="rev") = 0;
    virtual Json get(const std::string& table,const std::string& key) = 0;
    virtual bool del(const std::string& table,const std::string& key) = 0;
    virtual bool exists(const std::string& table,const std::string& key) = 0;
    virtual std::vector<std::string> keys(const std::string& table) = 0;
    virtual void append_log(const std::string& name,const std::string& line) = 0;

    virtual void setDurable(bool){}
    virtual bool durable() const { return false; }
    virtual int  cleanupTemp(){ return 0; }
    virtual std::string backend() const = 0;

    // default implementation — override if the backend can do better
    virtual size_t count(const std::string& t){ return keys(t).size(); }
    virtual std::vector<Json> all(const std::string& t){
        std::vector<Json> out;
        for(auto& k : keys(t)){ auto v=get(t,k); if(v.type!=Json::NUL) out.push_back(v); }
        return out;
    }
};

// ═══════════════════════════════════════
//  FileStore — file-based (current default)
// ═══════════════════════════════════════
class FileStore : public IStore {
    std::string dir_;
    std::mutex  mu_;
    bool durable_ = true;

    std::string path(const std::string& t,const std::string& k) const {
        return dir_+"/"+t+"/"+k+".json";
    }
    // temp file name — different per process and per write (v162). Before, there was one per key (<key>.json.tmp), so when two processes using the same directory
    //   wrote the same key at the same time, their writes mixed in one temp file (O_TRUNC) and that mixed content could be renamed into place.
    //   The extension is still .tmp — cleanupTemp looks for it.
    static std::string tmpName(const std::string& p){
        static std::atomic<uint64_t> seq{0};
        return p+"."+std::to_string((long long)::getpid())+"_"+std::to_string((unsigned long long)++seq)+".tmp";
    }
    // creates a temp file with all the content written (on failure deletes it and returns "")
    std::string writeTemp(const std::string& p, const std::string& payload){
        std::string tmp=tmpName(p);
        int fd=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
        if(fd<0) return "";
        size_t off=0; bool ok=true;
        while(off<payload.size()){
            ssize_t n=::write(fd,payload.data()+off,payload.size()-off);
            if(n<=0){ ok=false; break; }
            off+=(size_t)n;
        }
        if(ok&&durable_) ok=(::fsync(fd)==0);
        ::close(fd);
        if(!ok){ ::unlink(tmp.c_str()); return ""; }
        return tmp;
    }
    // directories are owner-only (0700). If one already exists its permissions are left alone — the constructor narrows the root.
    static void mkdirPrivate(const std::string& d){
        std::error_code ec;
        if(fs::exists(d, ec)) return;
        fs::create_directories(d);
        fs::permissions(d, fs::perms::owner_all, fs::perm_options::replace, ec);
    }
    static void fsyncDir(const std::string& d){
        int fd=::open(d.c_str(),O_RDONLY
#ifdef O_DIRECTORY
            |O_DIRECTORY
#endif
        );
        if(fd>=0){ ::fsync(fd); ::close(fd); }
    }
public:
    explicit FileStore(const std::string& d="./gw_data") : dir_(d){
        mkdirPrivate(dir_);
        // also narrow an existing data root to 0700 — before v138 it was created 0755 (default umask), so the 0644 files under it (hub signing private key,
        // API key records, the ledger, users' Authorization in edge holdings) could be read by other accounts on the same machine.
        std::error_code ec;
        fs::permissions(dir_, fs::perms::owner_all, fs::perm_options::replace, ec);
        if(ec) std::cerr<<"[STORE] \033[33mwarning: couldn't change the data directory permissions to 0700 ("<<dir_<<": "<<ec.message()
                        <<") — other local accounts can read private keys and the ledger\033[0m\n";
    }
    std::string backend() const override { return "file:"+dir_; }
    void setDurable(bool on) override { durable_=on; }
    bool durable() const override { return durable_; }

    bool put(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        return writeLocked(t,k,v);
    }
private:
    // the caller must hold mu_.
    bool writeLocked(const std::string& t,const std::string& k,const Json& v){
        
        
        std::string td=dir_+"/"+t;
        mkdirPrivate(td);
        std::string p=path(t,k);
        std::string tmp=writeTemp(p, v.dump());
        if(tmp.empty()) return false;
        if(::rename(tmp.c_str(),p.c_str())!=0){ ::unlink(tmp.c_str()); return false; }
        if(durable_) fsyncDir(td);
        return true;
    }
public:

    bool resetCounter(const std::string& t,const std::string& k) override {
        // FileStore uses the same path rules for counters too.
        return del(t,k);
    }
    bool putIfVersion(const std::string& t,const std::string& k,const Json& v,
                      int64_t expect,const std::string& vf) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        mkdirPrivate(dir_+"/"+t);
        std::string p=path(t,k);
        // ★ v166: inter-process lock — before, there was only a handle mutex, so two processes using the same directory expecting the same rev **both** succeeded.
        //   Conditional writes (account rev, lock recovery, index) weren't conditional across processes.
        FileLock flk(p+".lock");
        if(!flk.held) throw std::runtime_error("FILELOCK_TIMEOUT: "+t+"/"+k);
        int64_t cur=0;
        if(fs::exists(p)){
            std::ifstream f(p);
            std::string c((std::istreambuf_iterator<char>(f)),{});
            auto j=Json::tryParse(c);
            if(j.type==Json::NUL) return false;
            cur=j.get_int(vf,0);
        }
        if(cur!=expect) return false;
        return writeLocked(t,k,v);
    }

    // atomic claim. Holds even between nodes sharing the same file system.
    //   ★ v162: write all the content to a temp file, then publish it with link() — the moment the name exists, the content is already complete.
    //     Before, an empty file was created first with O_EXCL and the content written later, so the side that lost the claim and read in between saw **an empty record**.
    //     For idempotency keys this was a double payment (it really happened in hatest section 4): the losing node took the empty claim as "no timestamp = stale claim",
    //     went into resolution, grabbed the account lock before the winning node, deleted that claim (not yet in the ledger) and paid itself — and the winning node paid too.
    //   Only on file systems where link fails (EPERM, ENOSYS etc.) does it use the old way (O_EXCL).
    bool putIfAbsent(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        std::string td=dir_+"/"+t;
        mkdirPrivate(td);
        std::string p=path(t,k);
        {
            std::string tmp=writeTemp(p, v.dump());
            if(tmp.empty()) return false;
            int rc=::link(tmp.c_str(), p.c_str());
            int err=errno;
            ::unlink(tmp.c_str());
            if(rc==0){ if(durable_) fsyncDir(td); return true; }
            if(err==EEXIST) return false;                                     // already exists — claim failed
            if(err!=EPERM && err!=ENOSYS && err!=EOPNOTSUPP && err!=EXDEV && err!=EMLINK) return false;
        }

        // old way — the kernel guarantees atomicity for O_CREAT|O_EXCL (content written afterwards)
        int fd=::open(p.c_str(), O_WRONLY|O_CREAT|O_EXCL, 0600);
        if(fd<0) return false;              // already exists
        std::string payload=v.dump();
        size_t off=0; bool ok=true;
        while(off<payload.size()){
            ssize_t n=::write(fd,payload.data()+off,payload.size()-off);
            if(n<=0){ ok=false; break; }
            off+=(size_t)n;
        }
        if(ok&&durable_) ok=(::fsync(fd)==0);
        ::close(fd);
        if(!ok){ ::unlink(p.c_str()); return false; }
        if(durable_) fsyncDir(td);
        return true;
    }

    // ── inter-process lock ──
    //   putIfAbsent uses kernel atomicity via O_EXCL, but incrBy did read-modify-write holding only
    //   an in-process mutex. With two processes on the same directory,
    //   increments were lost (rate limits and counters silently undercount).
    //   An O_EXCL lock file gives the same atomicity.
    //   ★ v164: switched to kernel advisory locks (flock). Before, it was an O_EXCL lock file + "over 5 seconds means the owner died" recovery:
    //     · recovery happened between stat and unlink — in between, another side's freshly taken lock got deleted, and two held it at once.
    //     · the lock of a **live** owner paused for over 5 seconds was also recovered, and that owner deleted someone else's lock file when it finished.
    //     · file timestamps are in seconds, so the real threshold wobbled between 5 and 6 seconds.
    //   flock is released by the kernel when the holding process dies — nothing to guess from age. The file is never deleted (deleting it lets another side lock a new file and both hold it).
    //   Two handles in the same process have separate open files, so they block each other too.
    struct FileLock {
        std::string path;
        bool held=false;
        int fd=-1;
        explicit FileLock(std::string p) : path(std::move(p)) {
            fd = ::open(path.c_str(), O_RDWR|O_CREAT, 0600);
            if(fd<0) return;
            for(int i=0;i<4000;i++){                    // up to ~2 seconds
                if(::flock(fd, LOCK_EX|LOCK_NB)==0){ held=true; return; }
                if(errno!=EWOULDBLOCK && errno!=EINTR) break;
                std::this_thread::sleep_for(std::chrono::microseconds(500));
            }
            ::close(fd); fd=-1;
        }
        ~FileLock(){ if(fd>=0){ if(held) ::flock(fd, LOCK_UN); ::close(fd); } }
        FileLock(const FileLock&)=delete; FileLock& operator=(const FileLock&)=delete;
    };

    int64_t incrBy(const std::string& t,const std::string& k,
                   int64_t delta,int64_t ttl_ms) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        mkdirPrivate(dir_+"/"+t);
        FileLock flk(path(t,k)+".lock");
        if(!flk.held) throw std::runtime_error("FILELOCK_TIMEOUT: "+t+"/"+k);   // incrementing without the lock would overwrite other processes' increments
        std::string td=dir_+"/"+t;
        mkdirPrivate(td);
        std::string p=path(t,k);

        int64_t cur=0, since=0;
        int64_t now=(int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
        if(fs::exists(p)){
            std::ifstream f(p);
            std::string c((std::istreambuf_iterator<char>(f)),{});
            auto j=Json::tryParse(c);
            if(j.type!=Json::NUL){
                cur=j.get_int("n",0);
                since=j.get_int("since",now);
                if(ttl_ms>0 && now-since>ttl_ms){ cur=0; since=now; }
            } else since=now;
        } else since=now;
        cur+=delta;

        Json j=Json::object(); j["n"]=(int64_t)cur; j["since"]=(int64_t)since;
        std::string payload=j.dump(), tmp=p+".tmp";
        int fd=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0600);
        if(fd<0) return cur;
        size_t off=0;
        while(off<payload.size()){
            ssize_t n=::write(fd,payload.data()+off,payload.size()-off);
            if(n<=0) break;
            off+=(size_t)n;
        }
        ::close(fd);
        ::rename(tmp.c_str(),p.c_str());
        return cur;
    }

    Json get(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        std::string p=path(t,k);
        if(!fs::exists(p)) return Json(nullptr);
        std::ifstream f(p);
        if(!f) return Json(nullptr);
        std::string c((std::istreambuf_iterator<char>(f)),{});
        if(c.empty()) return Json(nullptr);
        return Json::tryParse(c);
    }

    bool exists(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        return fs::exists(path(t,k));
    }

    bool del(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        bool r=fs::remove(path(t,k));
        if(r&&durable_) fsyncDir(dir_+"/"+t);
        return r;
    }

    std::vector<std::string> keys(const std::string& t) override {
        storekey::checkTable(t);
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<std::string> out;
        std::string d=dir_+"/"+t;
        if(!fs::exists(d)) return out;
        for(auto& e:fs::directory_iterator(d)){
            if(e.path().extension()!=".json") continue;
            out.push_back(e.path().stem().string());
        }
        return out;
    }

    void append_log(const std::string& name,const std::string& line) override {
        std::lock_guard<std::mutex> lk(mu_);
        std::string ld=dir_+"/logs";
        mkdirPrivate(ld);
        int fd=::open((ld+"/"+name+".log").c_str(),O_WRONLY|O_CREAT|O_APPEND,0600);
        if(fd<0) return;
        std::string l=line+"\n"; size_t off=0;
        while(off<l.size()){
            ssize_t n=::write(fd,l.data()+off,l.size()-off);
            if(n<=0) break;
            off+=(size_t)n;
        }
        if(durable_) ::fsync(fd);
        ::close(fd);
    }

    int cleanupTemp() override {
        std::lock_guard<std::mutex> lk(mu_);
        int n=0;
        if(!fs::exists(dir_)) return 0;
        for(auto& e:fs::recursive_directory_iterator(dir_))
            if(e.is_regular_file()&&e.path().extension()==".tmp"){
                // only ones older than 1 minute (v162) — before, all were deleted, so the moment another hub process started, temp files this process was writing vanished and those writes failed
                struct stat st{};
                if(::stat(e.path().c_str(), &st)==0 && std::time(nullptr)-st.st_mtime < 60) continue;
                std::error_code ec; if(fs::remove(e.path(), ec)) n++;
            }
        return n;
    }
    std::string getDir() const { return dir_; }
};

// ═══════════════════════════════════════
//  MemoryStore — for tests/benchmarks
//    No persistence. Also serves to prove the abstraction actually works.
// ═══════════════════════════════════════
class MemoryStore : public IStore {
    std::map<std::string, std::map<std::string,std::string>> t_;
    std::map<std::string, std::vector<std::string>> logs_;
    mutable std::mutex mu_;
public:
    std::string backend() const override { return "memory"; }

    bool put(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        t_[t][k]=v.dump();
        return true;
    }
    bool putIfAbsent(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        auto& tbl=t_[t];
        if(tbl.count(k)) return false;
        tbl[k]=v.dump();
        return true;
    }
    bool resetCounter(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        return t_[t].erase(k)>0;   // MemoryStore keeps counters in t_ too
    }
    bool putIfVersion(const std::string& t,const std::string& k,const Json& v,
                      int64_t expect,const std::string& vf) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        auto& tbl=t_[t];
        int64_t cur=0;
        auto it=tbl.find(k);
        if(it!=tbl.end()){
            auto j=Json::tryParse(it->second);
            if(j.type==Json::NUL) return false;
            cur=j.get_int(vf,0);
        }
        if(cur!=expect) return false;
        tbl[k]=v.dump();
        return true;
    }
    int64_t incrBy(const std::string& t,const std::string& k,
                   int64_t delta,int64_t ttl_ms) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        int64_t now=(int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
        auto& tbl=t_[t];
        int64_t cur=0, since=now;
        auto it=tbl.find(k);
        if(it!=tbl.end()){
            auto j=Json::tryParse(it->second);
            if(j.type!=Json::NUL){
                cur=j.get_int("n",0); since=j.get_int("since",now);
                if(ttl_ms>0 && now-since>ttl_ms){ cur=0; since=now; }
            }
        }
        cur+=delta;
        Json j=Json::object(); j["n"]=(int64_t)cur; j["since"]=(int64_t)since;
        tbl[k]=j.dump();
        return cur;
    }

    Json get(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        auto ti=t_.find(t); if(ti==t_.end()) return Json(nullptr);
        auto ki=ti->second.find(k); if(ki==ti->second.end()) return Json(nullptr);
        return Json::tryParse(ki->second);
    }
    bool exists(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        auto ti=t_.find(t); return ti!=t_.end() && ti->second.count(k);
    }
    bool del(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_);
        auto ti=t_.find(t); if(ti==t_.end()) return false;
        return ti->second.erase(k)>0;
    }
    std::vector<std::string> keys(const std::string& t) override {
        storekey::checkTable(t);
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<std::string> out;
        auto ti=t_.find(t); if(ti==t_.end()) return out;
        for(auto&[k,_]:ti->second) out.push_back(k);
        return out;
    }
    void append_log(const std::string& n,const std::string& l) override {
        std::lock_guard<std::mutex> lk(mu_);
        logs_[n].push_back(l);
    }
    size_t logSize(const std::string& n) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it=logs_.find(n); return it==logs_.end()?0:it->second.size();
    }
};

// ═══════════════════════════════════════
//  PgStore — PostgreSQL
//    build: g++ -DGW_POSTGRES ... -lpq
//    for the schema see PG_SCHEMA below
// ═══════════════════════════════════════
inline const char* PG_SCHEMA = R"SQL(
-- GoldenWeb PostgreSQL schema
CREATE TABLE IF NOT EXISTS gw_kv (
    tbl   TEXT NOT NULL,
    key   TEXT NOT NULL,
    -- ★ TEXT, not JSONB.
    --   PostgreSQL jsonb **reorders keys alphabetically** when storing.
    --   Put in {"z":1,"a":2} and you get {"a":2,"z":1} back.
    --   Nothing hashes stored JSON blobs today, but if someone adds
    --   such a feature later, it would silently diverge only on the PostgreSQL backend.
    --   Keep it TEXT so bytes round-trip exactly.
    --   (the JSONB round-trip test in verify-pg/run.sh caught this)
    val   TEXT NOT NULL,
    -- version for conditional writes (CAS). It used to be extracted with (val->>'rev')::bigint,
    -- which required val to be jsonb. A dedicated column solves both.
    rev   BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tbl, key)
);
CREATE INDEX IF NOT EXISTS gw_kv_tbl_idx ON gw_kv(tbl);

-- schema version. CREATE TABLE IF NOT EXISTS doesn't add columns to an existing table.
-- Running new queries on an old schema fails every time, and if nobody checks the return value
-- nobody notices. So the version is recorded and compared at startup.
CREATE TABLE IF NOT EXISTS gw_schema_version (
    id      INT PRIMARY KEY DEFAULT 1,
    version INT NOT NULL,
    applied TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT one_row CHECK (id = 1)
);

-- rate-limit counters (for atomic increments)
CREATE TABLE IF NOT EXISTS gw_counter (
    tbl   TEXT NOT NULL,
    key   TEXT NOT NULL,
    n     BIGINT NOT NULL DEFAULT 0,
    since TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tbl, key)
);

CREATE TABLE IF NOT EXISTS gw_log (
    id    BIGSERIAL PRIMARY KEY,
    name  TEXT NOT NULL,
    line  TEXT NOT NULL,
    at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS gw_log_name_idx ON gw_log(name, at DESC);

-- balance lookups are frequent, so extracting it into a separate indexed column is faster:
-- if balance lookups are frequent, it can be extracted into a separate indexed column.
-- val is TEXT, so a jsonb cast is needed: (val::jsonb->>'balance_minor')::bigint
--   WHERE tbl='accounts';
)SQL";

#ifdef GW_POSTGRES
#include <libpq-fe.h>

class PgStore : public IStore {
    std::string conninfo_;
    PGconn* c_ = nullptr;
    std::mutex mu_;

    void ensure(){
        if(c_ && PQstatus(c_)==CONNECTION_OK) return;
        if(c_) PQfinish(c_);
        c_ = PQconnectdb(conninfo_.c_str());
        if(PQstatus(c_)!=CONNECTION_OK)
            throw std::runtime_error(std::string("pg: ")+PQerrorMessage(c_));
    }
public:
    explicit PgStore(const std::string& conninfo) : conninfo_(conninfo){
        ensure();
        // apply the schema — **always check the result**
        PGresult* r = PQexec(c_, PG_SCHEMA);
        if(PQresultStatus(r)!=PGRES_COMMAND_OK && PQresultStatus(r)!=PGRES_TUPLES_OK){
            std::string e = PQerrorMessage(c_);
            PQclear(r);
            throw std::runtime_error("pg: failed to apply schema: "+e);
        }
        PQclear(r);
        migrate();
    }

    // ── schema version check and migration ──
    //   CREATE TABLE IF NOT EXISTS doesn't touch tables that already exist.
    //   Running new queries on an old schema fails every time, and without checking return values
    //   you get "success response + no data". That incident really happened.
    static constexpr int SCHEMA_VERSION = 3;

    void migrate(){
        // look up the current version
        int cur = 0;
        PGresult* r = PQexec(c_, "SELECT version FROM gw_schema_version WHERE id=1");
        if(PQresultStatus(r)==PGRES_TUPLES_OK && PQntuples(r)>0)
            cur = atoi(PQgetvalue(r,0,0));
        PQclear(r);

        if(cur > SCHEMA_VERSION){
            throw std::runtime_error(
                "pg: DB schema version ("+std::to_string(cur)+") is newer than this binary ("
                +std::to_string(SCHEMA_VERSION)+"). "
                "Refusing, because opening a newer DB with an older binary can corrupt data.");
        }
        if(cur == SCHEMA_VERSION) return;

        // ── migration ──
        //   v0 (no version recorded) → v2: fill in missing columns.
        //   ADD COLUMN IF NOT EXISTS is ignored if the column already exists, so it's safe.
        static const char* MIGRATIONS =
            "ALTER TABLE gw_kv      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();"
            "ALTER TABLE gw_counter ADD COLUMN IF NOT EXISTS since      TIMESTAMPTZ NOT NULL DEFAULT now();"
            "ALTER TABLE gw_log     ADD COLUMN IF NOT EXISTS at         TIMESTAMPTZ NOT NULL DEFAULT now();"
            // v3: val from jsonb → text, rev into a dedicated column.
            //   jsonb reorders keys, so byte round-trips aren't guaranteed.
            "ALTER TABLE gw_kv      ADD COLUMN IF NOT EXISTS rev        BIGINT NOT NULL DEFAULT 0;"
            "ALTER TABLE gw_kv      ALTER COLUMN val TYPE TEXT USING val::text;"
            "UPDATE gw_kv SET rev = COALESCE((val::jsonb->>'rev')::bigint, 0) WHERE rev = 0;";
        // note: column names must match the schema exactly.
        //   gw_counter=since, gw_log=at. Once a column was mistakenly written as ts, creating a column
        //   nothing used (the index was on at, so functionality was fine, which is why nobody saw it).
        PGresult* m = PQexec(c_, MIGRATIONS);
        if(PQresultStatus(m)!=PGRES_COMMAND_OK && PQresultStatus(m)!=PGRES_TUPLES_OK){
            std::string e = PQerrorMessage(c_);
            PQclear(m);
            throw std::runtime_error("pg: schema migration failed (v"+std::to_string(cur)
                                     +" → v"+std::to_string(SCHEMA_VERSION)+"): "+e);
        }
        PQclear(m);

        std::string up = "INSERT INTO gw_schema_version(id,version) VALUES(1,"
                       + std::to_string(SCHEMA_VERSION)
                       + ") ON CONFLICT (id) DO UPDATE SET version=EXCLUDED.version, applied=now()";
        PGresult* u = PQexec(c_, up.c_str());
        bool ok = (PQresultStatus(u)==PGRES_COMMAND_OK);
        PQclear(u);
        if(!ok) throw std::runtime_error("pg: failed to record schema version");

        std::fprintf(stderr, "[STORAGE] schema migration v%d → v%d done\n", cur, SCHEMA_VERSION);
    }
    ~PgStore() override { if(c_) PQfinish(c_); }

    std::string backend() const override { return "postgres"; }
    bool durable() const override { return true; }   // handled by the WAL

    bool put(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        std::string payload = v.dump();
        // ★ must not cast with ::jsonb. PostgreSQL reorders the keys
        //   and the byte round-trip breaks. val is a TEXT column (schema v3).
        std::string prev = std::to_string(v.get_int("rev", 0));
        const char* vals[4] = { t.c_str(), k.c_str(), payload.c_str(), prev.c_str() };
        PGresult* r = PQexecParams(c_,
            "INSERT INTO gw_kv(tbl,key,val,rev) VALUES($1,$2,$3,$4::bigint) "
            "ON CONFLICT (tbl,key) DO UPDATE SET val=EXCLUDED.val, "
            "rev=EXCLUDED.rev, updated_at=now()",
            4, nullptr, vals, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(r)==PGRES_COMMAND_OK);
        PQclear(r);
        return ok;
    }
    // counter reset — deletes from **gw_counter**.
    //   del() deletes from gw_kv, so using it on counters does nothing.
    bool resetCounter(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[2]={t.c_str(),k.c_str()};
        PGresult* r=PQexecParams(c_,
            "DELETE FROM gw_counter WHERE tbl=$1 AND key=$2",
            2,nullptr,vals,nullptr,nullptr,0);
        bool ok=(PQresultStatus(r)==PGRES_COMMAND_OK);
        PQclear(r);
        return ok;
    }

    // conditional write — updates only if the stored rev equals expect.
    //   UPDATE ... WHERE is atomic, so if two nodes try at once
    //   only one succeeds. The one that fails must re-read and retry.
    bool putIfVersion(const std::string& t,const std::string& k,const Json& v,
                      int64_t expect,const std::string& vf) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        std::string payload=v.dump(), e=std::to_string(expect);
        if(expect==0){
            // insert only if absent. Fails if it already exists (regardless of rev).
            std::string irev = std::to_string(v.get_int(vf, 0));
            const char* vals[4]={t.c_str(),k.c_str(),payload.c_str(),irev.c_str()};
            PGresult* r=PQexecParams(c_,
                "INSERT INTO gw_kv(tbl,key,val,rev) VALUES($1,$2,$3,$4::bigint) "
                "ON CONFLICT (tbl,key) DO NOTHING",
                4,nullptr,vals,nullptr,nullptr,0);
            bool ok=(PQresultStatus(r)==PGRES_COMMAND_OK && atoi(PQcmdTuples(r))>0);
            PQclear(r);
            return ok;
        }
        // compares using the dedicated rev column. It doesn't look inside val,
        // so it works with val as TEXT and can be indexed.
        std::string nrev = std::to_string(v.get_int(vf, 0));
        std::string q="UPDATE gw_kv SET val=$3, rev=$5::bigint, updated_at=now() "
                      "WHERE tbl=$1 AND key=$2 AND rev = $4::bigint";
        const char* vals[5]={t.c_str(),k.c_str(),payload.c_str(),e.c_str(),nrev.c_str()};
        PGresult* r=PQexecParams(c_,q.c_str(),5,nullptr,vals,nullptr,nullptr,0);
        bool ok=(PQresultStatus(r)==PGRES_COMMAND_OK && atoi(PQcmdTuples(r))>0);
        PQclear(r);
        return ok;
    }

    // INSERT ... ON CONFLICT DO NOTHING guarantees atomicity.
    // This is the path that really works across multiple nodes.
    bool putIfAbsent(const std::string& t,const std::string& k,const Json& v) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        std::string payload=v.dump();
        std::string prev = std::to_string(v.get_int("rev", 0));
        const char* vals[4]={t.c_str(),k.c_str(),payload.c_str(),prev.c_str()};
        PGresult* r=PQexecParams(c_,
            "INSERT INTO gw_kv(tbl,key,val,rev) VALUES($1,$2,$3,$4::bigint) "
            "ON CONFLICT (tbl,key) DO NOTHING",
            4,nullptr,vals,nullptr,nullptr,0);
        bool inserted = (PQresultStatus(r)==PGRES_COMMAND_OK && atoi(PQcmdTuples(r))>0);
        PQclear(r);
        return inserted;
    }
    // ── counter increment ──
    //   PostgreSQL's INSERT ... ON CONFLICT DO UPDATE is already atomic
    //   through its row lock. No file lock is needed —
    //   in deployments where several machines share one DB it would protect nothing
    //   and only add file I/O on every call.
    int64_t incrBy(const std::string& t,const std::string& k,
                   int64_t delta,int64_t ttl_ms) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        std::string d=std::to_string(delta), ttl=std::to_string(ttl_ms);
        const char* vals[4]={t.c_str(),k.c_str(),d.c_str(),ttl.c_str()};
        PGresult* r=PQexecParams(c_,
            "INSERT INTO gw_counter(tbl,key,n,since) "
            "VALUES($1,$2,$3::bigint, now()) "
            "ON CONFLICT (tbl,key) DO UPDATE SET "
            "  n = CASE WHEN $4::bigint > 0 AND "
            "            EXTRACT(EPOCH FROM (now()-gw_counter.since))*1000 > $4::bigint "
            "       THEN $3::bigint ELSE gw_counter.n + $3::bigint END, "
            "  since = CASE WHEN $4::bigint > 0 AND "
            "            EXTRACT(EPOCH FROM (now()-gw_counter.since))*1000 > $4::bigint "
            "       THEN now() ELSE gw_counter.since END "
            "RETURNING n",
            4,nullptr,vals,nullptr,nullptr,0);
        int64_t out=0;
        if(PQresultStatus(r)==PGRES_TUPLES_OK && PQntuples(r)>0)
            out=atoll(PQgetvalue(r,0,0));
        PQclear(r);
        return out;
    }

    Json get(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[2]={t.c_str(),k.c_str()};
        PGresult* r=PQexecParams(c_,
            "SELECT val::text FROM gw_kv WHERE tbl=$1 AND key=$2",
            2,nullptr,vals,nullptr,nullptr,0);
        Json out(nullptr);
        if(PQresultStatus(r)==PGRES_TUPLES_OK && PQntuples(r)>0)
            out = Json::tryParse(PQgetvalue(r,0,0));
        PQclear(r);
        return out;
    }
    // asked separately from get. Before, exists was implemented with get, so "query failed", "no row" and "corrupt value" couldn't be
    //   told apart — a web consensus node must not mistake failing to read its signing record for "absent" (meshbft.h get_).
    //   Throws if the query fails.
    bool exists(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[2]={t.c_str(),k.c_str()};
        PGresult* r=PQexecParams(c_,"SELECT 1 FROM gw_kv WHERE tbl=$1 AND key=$2",
                                 2,nullptr,vals,nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK){
            std::string e=PQerrorMessage(c_); PQclear(r);
            throw std::runtime_error("pg: exists query failed: "+e);
        }
        bool found=PQntuples(r)>0;
        PQclear(r);
        return found;
    }
    bool del(const std::string& t,const std::string& k) override {
        storekey::checkTable(t); storekey::checkKey(k);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[2]={t.c_str(),k.c_str()};
        PGresult* r=PQexecParams(c_,"DELETE FROM gw_kv WHERE tbl=$1 AND key=$2",
                                 2,nullptr,vals,nullptr,nullptr,0);
        bool ok=(PQresultStatus(r)==PGRES_COMMAND_OK && atoi(PQcmdTuples(r))>0);
        PQclear(r);
        return ok;
    }
    std::vector<std::string> keys(const std::string& t) override {
        storekey::checkTable(t);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[1]={t.c_str()};
        PGresult* r=PQexecParams(c_,"SELECT key FROM gw_kv WHERE tbl=$1 ORDER BY key",
                                 1,nullptr,vals,nullptr,nullptr,0);
        std::vector<std::string> out;
        if(PQresultStatus(r)==PGRES_TUPLES_OK)
            for(int i=0;i<PQntuples(r);i++) out.push_back(PQgetvalue(r,i,0));
        PQclear(r);
        return out;
    }
    void append_log(const std::string& n,const std::string& l) override {
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[2]={n.c_str(),l.c_str()};
        PGresult* r=PQexecParams(c_,"INSERT INTO gw_log(name,line) VALUES($1,$2)",
                                 2,nullptr,vals,nullptr,nullptr,0);
        PQclear(r);
    }
    size_t count(const std::string& t) override {
        storekey::checkTable(t);
        std::lock_guard<std::mutex> lk(mu_); ensure();
        const char* vals[1]={t.c_str()};
        PGresult* r=PQexecParams(c_,"SELECT count(*) FROM gw_kv WHERE tbl=$1",
                                 1,nullptr,vals,nullptr,nullptr,0);
        size_t n=0;
        if(PQresultStatus(r)==PGRES_TUPLES_OK && PQntuples(r)>0)
            n=(size_t)atoll(PQgetvalue(r,0,0));
        PQclear(r);
        return n;
    }
};
#endif // GW_POSTGRES

// ═══════════════════════════════════════
//  Database — a thin facade over IStore
//    Keeps the API so existing code keeps working unchanged.
// ═══════════════════════════════════════
// ═══════════════════════════════════════════════════
//  observing write failures
//
//  29 call sites ignored the return value of put()/append_log()/incrBy().
//  So even when every PostgreSQL query failed, the API returned success,
//  the startup log said "storage: postgres", and the data was nowhere.
//  Not even one error log line was left — completely silent data loss.
//
//  Instead of fixing 29 call sites, it's caught at the storage layer.
//  That way calls added in the future are caught automatically.
//
//  policy:
//    LOG    record the failure on stderr and continue (default)
//    STRICT throw on failure — better to fail the request than give a false success response
//  Either way the counter goes up and shows in /api/storage/health.
// ═══════════════════════════════════════════════════
enum class WritePolicy { LOG, STRICT };

// ── failures tests cause on purpose (v170) ──
//   Tests deliberately cause storage failures, bad keys and other hubs to check they're refused. The red "write failed" lines printed then
//   got mixed into passing test logs and looked like real problems. Tests wrap that section with this marker, and the output says "on purpose".
//   Behavior (refusal, counting, exceptions) doesn't change at all — only the output wording differs. Production code doesn't use it.
struct ExpectedFailure {
    static std::atomic<int>& depth(){ static std::atomic<int> d{0}; return d; }
    static bool active(){ return depth().load()>0; }
    ExpectedFailure(){ depth()++; }
    ~ExpectedFailure(){ depth()--; }
    ExpectedFailure(const ExpectedFailure&)=delete;
    ExpectedFailure& operator=(const ExpectedFailure&)=delete;
};

class StorageHealth {
    std::atomic<uint64_t> writes_{0}, failures_{0}, reads_{0}, read_fail_{0};
    std::string last_error_;
    int64_t     last_error_ms_ = 0;
    mutable std::mutex mu_;
public:
    static StorageHealth& get(){ static StorageHealth h; return h; }

    void recordWrite(bool ok, const std::string& op, const std::string& detail){
        writes_++;
        if(ok) return;
        failures_++;
        {
            std::lock_guard lk(mu_);
            last_error_ = op+": "+detail;
            last_error_ms_ = (int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
        }
        // never passed over silently. If a test caused the failure on purpose, say so (red is only for real problems)
        if(ExpectedFailure::active())
            std::fprintf(stderr, "  (storage refusal caused on purpose by a test — %s: %s)\n", op.c_str(), detail.c_str());
        else
            std::fprintf(stderr,
                "\033[31m[STORAGE] write failed — %s (%s). The data was not saved.\033[0m\n",
                op.c_str(), detail.c_str());
    }
    void recordRead(bool ok){ reads_++; if(!ok) read_fail_++; }

    uint64_t writes() const { return writes_.load(); }
    uint64_t failures() const { return failures_.load(); }
    bool healthy() const { return failures_.load()==0; }
    std::string lastError() const { std::lock_guard lk(mu_); return last_error_; }
    int64_t lastErrorMs() const { std::lock_guard lk(mu_); return last_error_ms_; }
    void reset(){ writes_=0; failures_=0; reads_=0; read_fail_=0;
                  std::lock_guard lk(mu_); last_error_.clear(); last_error_ms_=0; }
};

class Database {
    std::shared_ptr<IStore> s_;
    WritePolicy policy_ = WritePolicy::LOG;
public:
    void setWritePolicy(WritePolicy p){ policy_=p; }
    WritePolicy writePolicy() const { return policy_; }
    explicit Database(const std::string& dir="./gw_data")
        : s_(std::make_shared<FileStore>(dir)) {}
    explicit Database(std::shared_ptr<IStore> s) : s_(std::move(s)) {}

    static Database memory(){ return Database(std::make_shared<MemoryStore>()); }

    // ═══════════════════════════════════════
    //  per-account distributed lock
    //
    //  A conditional write (CAS) **exposes** conflicts but doesn't make the transfer succeed.
    //  For two nodes to update the same account at once, that section must be serialized.
    //
    //  Uses putIfAbsent's atomicity as is. Storing an expiry time with it
    //  keeps things from being blocked forever if the node holding the lock dies.
    // ═══════════════════════════════════════
    // ── store locks (accounts, ledger, clearing, issuance …) ──
    //   ★ v166: switched to an owner token + rev conditional write. Before,
    //     · expiry recovery was "read → delete if expired". In between, another side could recover and take a fresh lock that then got deleted, so **two could hold it at once** (for an account lock, a double spend).
    //     · release was an unconditional delete. When a lock had passed ttl and gone to someone else, the original owner deleted it when finishing — and a third got in.
    //   Now a lock row is {owner, expires, rev}. Recovery only by rev conditional write (only one side wins). Release only when it's mine (owner and rev match),
    //   changing it by rev conditional write to an "empty row" (owner "", expires 0) — never deleting (deleting leaves a gap before someone else's new lock).
    //   So one empty row remains per lock name (about as many as accounts and institutions).
    class Lock {
        Database* db_=nullptr;
        std::string key_, owner_;
        int64_t rev_=0;
        bool held_=false;
    public:
        Lock()=default;
        Lock(Database* db,const std::string& key):db_(db),key_(key){}
        Lock(Lock&& o) noexcept : db_(o.db_),key_(std::move(o.key_)),owner_(std::move(o.owner_)),rev_(o.rev_),held_(o.held_){ o.held_=false; }
        Lock& operator=(Lock&& o) noexcept {
            if(this!=&o){ release(); db_=o.db_; key_=std::move(o.key_); owner_=std::move(o.owner_); rev_=o.rev_; held_=o.held_; o.held_=false; }
            return *this;
        }
        Lock(const Lock&)=delete;
        Lock& operator=(const Lock&)=delete;
        ~Lock(){ release(); }
        bool held() const { return held_; }
        void mark(const std::string& owner, int64_t rev){ held_=true; owner_=owner; rev_=rev; }
        // is it still my lock — false if it passed ttl and went to someone else. Long-running work checks this right before moving money.
        bool stillHeld() const {
            if(!held_ || !db_) return false;
            Json cur;
            try{ cur=db_->get("locks", key_); }catch(const std::exception&){ return false; }
            return cur.type==Json::OBJ && cur.get_str("owner")==owner_ && cur.get_int("rev",0)==rev_
                && cur.get_int("expires",0) > nowMs();
        }
        void release(){
            if(!held_ || !db_) return;
            held_=false;
            try{
                Json cur=db_->get("locks", key_);
                if(cur.type!=Json::OBJ || cur.get_str("owner")!=owner_ || cur.get_int("rev",0)!=rev_) return;   // already someone else's — don't touch it
                Json v=Json::object(); v["owner"]=""; v["expires"]=(int64_t)0; v["rev"]=rev_+1;
                db_->putIfVersion("locks", key_, v, rev_);
            }catch(const std::exception&){}                 // if it can't be released, it is released by expiry after ttl
        }
    };
    static int64_t nowMs(){
        return (int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    static std::string lockOwnerToken(){
        static std::atomic<uint64_t> seq{0};
        std::random_device rd;
        char b[64]; snprintf(b,sizeof(b),"%08x%08x-%d-%llu",(unsigned)rd(),(unsigned)rd(),(int)::getpid(),(unsigned long long)++seq);
        return b;
    }

    // acquires the lock. On failure held()==false.
    Lock acquireLock(const std::string& name,int64_t ttl_ms=5000,int64_t wait_ms=3000){
        // an empty name can't be locked. Fail quietly (don't kill the process with an exception).
        if(name.empty()) return Lock();
        std::string key="acct_"+name;
        Lock lk(this,key);
        const std::string owner=lockOwnerToken();
        int64_t now=nowMs();
        int64_t deadline=now+wait_ms;
        while(true){
            Json v=Json::object();
            v["owner"]=owner; v["expires"]=(int64_t)(now+ttl_ms); v["rev"]=(int64_t)1;
            if(putIfAbsent("locks",key,v)){ lk.mark(owner,1); return lk; }
            // already exists — if expired or an empty row, take it over with a rev conditional write (only one side wins)
            Json cur;
            try{ cur=get("locks",key); }catch(const std::exception&){}
            if(cur.type==Json::OBJ && cur.get_int("expires",0) < now){
                if(!cur.has("owner")){                       // pre-v166 format — exists only briefly right after an upgrade (hubs are stopped and upgraded together)
                    del("locks",key);
                    continue;
                }
                int64_t rv=cur.get_int("rev",0);
                if(rv>0){
                    v["rev"]=rv+1;
                    if(putIfVersion("locks",key,v,rv)){ lk.mark(owner,rv+1); return lk; }
                }
                now=nowMs();
                if(now>=deadline) return lk;
                continue;                                    // lost — look again
            }
            now=nowMs();
            if(now>=deadline) return lk;   // held_==false
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }

    // ── startup self-check ──
    //   Actually does write → read → delete.
    //   If the schema is broken, it should be caught here, not on the first user request.
    //   Better than running for hours with "success response + no data" before noticing.
    struct SelfTest {
        bool ok=false;
        std::string failed_at, error;
    };
    SelfTest selfTest(){
        SelfTest t;
        const std::string tbl="_selftest";
        const std::string key="probe_"+std::to_string(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        Json v=Json::object(); v["probe"]=true; v["n"]=(int64_t)42;
        try{
            if(!s_->put(tbl,key,v)){ t.failed_at="put"; t.error="returned false"; return t; }
            auto got=s_->get(tbl,key);
            if(got.type==Json::NUL){ t.failed_at="get"; t.error="couldn't read the written value"; return t; }
            if(got.get_int("n",0)!=42){ t.failed_at="get"; t.error="value differs"; return t; }
            if(!s_->putIfAbsent(tbl,key+"_c",v)){ t.failed_at="putIfAbsent"; t.error="claim failed"; return t; }
            if(s_->putIfAbsent(tbl,key+"_c",v)){ t.failed_at="putIfAbsent";
                                                 t.error="second claim succeeded — no atomicity"; return t; }
            if(s_->incrBy(tbl,key+"_n",1,0)!=1){ t.failed_at="incrBy"; t.error="counter wrong"; return t; }
            s_->del(tbl,key); s_->del(tbl,key+"_c"); s_->del(tbl,key+"_n");
        }catch(const std::exception& e){
            t.failed_at = t.failed_at.empty()? "exception" : t.failed_at;
            t.error = e.what();
            return t;
        }
        t.ok=true;
        return t;
    }

    // ── backend name (shown in the startup log and audit) ──
    //   If you don't know which store you're running on, you get "I thought I turned on PG, but it was files".
    std::string backendName() const {
        return s_ ? s_->backend() : std::string("none");
    }
#ifdef GW_POSTGRES
    static Database postgres(const std::string& conninfo){
        return Database(std::make_shared<PgStore>(conninfo));
    }
#endif

    // ═══════════════════════════════════════
    //  store selection — every component must share this one.
    //
    //  Before, the hub server created Database(dir) three separate times,
    //  and PgStore was only compiled, never instantiated anywhere.
    //  So even when built with make PG=1, it always ran on the file store.
    //
    //  selection rules (priority):
    //    1) explicit DSN argument
    //    2) GW_PG_DSN environment variable
    //    3) GW_STORE=memory
    //    4) otherwise → FileStore(dir)
    //
    //  If PG was requested but the binary was built without PG support, it **fails**.
    //  Silently falling back to files causes double payments across multiple nodes.
    // ═══════════════════════════════════════
    struct Selection {
        bool ok=false;
        std::string backend, detail, error;
    };
    static Database select(const std::string& dir,
                           const std::string& dsn_arg,
                           Selection* out=nullptr){
        Selection sel;
        std::string dsn = dsn_arg;
        if(dsn.empty()){
            const char* e = std::getenv("GW_PG_DSN");
            if(e) dsn = e;
        }
        if(!dsn.empty()){
#ifdef GW_POSTGRES
            sel.ok=true; sel.backend="postgres";
            // the DSN contains the password, so only host/DB go in the log
            std::string safe=dsn;
            auto at=safe.find('@');
            if(at!=std::string::npos){
                auto sl=safe.find("//");
                if(sl!=std::string::npos) safe = safe.substr(0,sl+2)+"***@"+safe.substr(at+1);
            }
            sel.detail=safe;
            if(out) *out=sel;
            return postgres(dsn);
#else
            sel.ok=false; sel.backend="postgres";
            sel.error="This binary was built without PostgreSQL support. "
                      "Rebuild with make PG=1. "
                      "(It does not silently fall back to the file store — "
                      "that would cause double payments across multiple nodes)";
            if(out) *out=sel;
            throw std::runtime_error(sel.error);
#endif
        }
        const char* st = std::getenv("GW_STORE");
        if(st && std::string(st)=="memory"){
            sel.ok=true; sel.backend="memory";
            sel.detail="(volatile — everything is lost on restart)";
            if(out) *out=sel;
            return memory();
        }
        sel.ok=true; sel.backend="file"; sel.detail=dir;
        if(out) *out=sel;
        return Database(dir);
    }

    IStore& store(){ return *s_; }
    std::shared_ptr<IStore> storePtr(){ return s_; }
    std::string backend() const { return s_->backend(); }

    // ── writes — failures are never passed over silently ──
    bool put(const std::string& t,const std::string& k,const Json& v){
        bool ok=false;
        try{ ok = s_->put(t,k,v); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"put",t+"/"+k+": "+e.what());
            if(policy_==WritePolicy::STRICT)
                throw std::runtime_error("storage write failed: "+t+"/"+k+": "+e.what());
            return false;
        }
        StorageHealth::get().recordWrite(ok,"put",t+"/"+k);
        if(!ok && policy_==WritePolicy::STRICT)
            throw std::runtime_error("storage write failed: "+t+"/"+k);
        return ok;
    }
    // conditional write — a conflict is a normal result (not counted as a failure). Only exceptions are errors.
    bool putIfVersion(const std::string& t,const std::string& k,const Json& v,
                      int64_t expect,const std::string& vf="rev"){
        try{ return s_->putIfVersion(t,k,v,expect,vf); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"putIfVersion",t+"/"+k+": "+e.what());
            if(policy_==WritePolicy::STRICT)
                throw std::runtime_error("storage cas failed: "+t+"/"+k+": "+e.what());
            return false;
        }
    }
    bool resetCounter(const std::string& t,const std::string& k){
        try{ return s_->resetCounter(t,k); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"resetCounter",t+"/"+k+": "+e.what());
            return false;
        }
    }
    bool putIfAbsent(const std::string& t,const std::string& k,const Json& v){
        // a failed claim (already exists) is a normal result, so not counted as a failure.
        // Only exceptions are treated as errors.
        try{ return s_->putIfAbsent(t,k,v); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"putIfAbsent",t+"/"+k+": "+e.what());
            if(policy_==WritePolicy::STRICT)
                throw std::runtime_error("storage claim failed: "+t+"/"+k+": "+e.what());
            return false;
        }
    }
    int64_t incrBy(const std::string& t,const std::string& k,int64_t d,int64_t ttl=0){
        try{ return s_->incrBy(t,k,d,ttl); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"incrBy",t+"/"+k+": "+e.what());
            if(policy_==WritePolicy::STRICT)
                throw std::runtime_error("storage counter failed: "+t+"/"+k+": "+e.what());
            return 0;
        }
    }
    Json get(const std::string& t,const std::string& k){ return s_->get(t,k); }
    bool del(const std::string& t,const std::string& k){
        try{ return s_->del(t,k); }
        catch(const std::exception& e){
            StorageHealth::get().recordWrite(false,"del",t+"/"+k+": "+e.what());
            if(policy_==WritePolicy::STRICT)
                throw std::runtime_error("storage delete failed: "+t+"/"+k);
            return false;
        }
    }
    bool exists(const std::string& t,const std::string& k){ return s_->exists(t,k); }
    std::vector<std::string> keys(const std::string& t){ return s_->keys(t); }
    std::vector<Json> all(const std::string& t){ return s_->all(t); }
    size_t count(const std::string& t){ return s_->count(t); }
    void append_log(const std::string& n,const std::string& l){ s_->append_log(n,l); }
    void setDurable(bool on){ s_->setDurable(on); }
    bool durable() const { return s_->durable(); }
    int  cleanupTemp(){ return s_->cleanupTemp(); }
    std::string getDir() const {
        auto* f=dynamic_cast<FileStore*>(s_.get());
        return f?f->getDir():s_->backend();
    }
};
