// Check human.cpp - defensive verification primitives (C++17 + OpenSSL).
// Integrate behind a trusted proxy; never rely on fingerprint signals alone.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace mano_human {
using Clock=std::chrono::steady_clock;
inline std::string hex_encode(const unsigned char* p, unsigned n) {
    static const char* h="0123456789abcdef";
    std::string out; out.reserve(n*2);
    for(unsigned i=0;i<n;++i) { out.push_back(h[p[i]>>4]); out.push_back(h[p[i]&15]); }
    return out;
}
inline std::string sha256(const std::string& value) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(value.data()),value.size(),digest);
    return hex_encode(digest,sizeof digest);
}
inline std::string hmac256(const std::string& secret,const std::string& value) {
    unsigned char digest[EVP_MAX_MD_SIZE]; unsigned length=0;
    HMAC(EVP_sha256(),secret.data(),static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(value.data()),value.size(),digest,&length);
    return hex_encode(digest,length);
}
inline std::string random_hex(std::size_t bytes=16) {
    std::string raw(bytes,'\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&raw[0]),static_cast<int>(bytes))!=1) return {};
    return hex_encode(reinterpret_cast<const unsigned char*>(raw.data()),static_cast<unsigned>(raw.size()));
}
class RateLimit {
    struct Entry { double tokens; Clock::time_point touched; };
    double cap_, refill_; std::size_t max_;
    std::unordered_map<std::string,Entry> map_; std::mutex mutex_;
public:
    RateLimit(double cap=8,double refill=.2,std::size_t max=50000):cap_(cap),refill_(refill),max_(max){}
    bool allow(const std::string& key) {
        const auto now=Clock::now(); std::lock_guard<std::mutex> lock(mutex_);
        auto it=map_.find(key);
        if(it==map_.end()) {
            if(map_.size()>=max_) {
                const auto cutoff=now-std::chrono::minutes(3);
                for(auto p=map_.begin();p!=map_.end();) {
                    if(p->second.touched<cutoff) p=map_.erase(p); else ++p;
                }
            }
            if(map_.size()>=max_) return false;
            map_.emplace(key,Entry{cap_-1,now}); return cap_>=1;
        }
        const double dt=std::chrono::duration<double>(now-it->second.touched).count();
        it->second.tokens=std::min(cap_,it->second.tokens+dt*refill_);
        it->second.touched=now;
        if(it->second.tokens<1) return false;
        it->second.tokens-=1; return true;
    }
};
struct Session { std::string ip, ua_hash, nonce; std::int64_t expires; unsigned difficulty; };
class SessionStore {
    std::unordered_map<std::string,Session> sessions_; std::mutex mutex_; std::size_t max_;
public:
    explicit SessionStore(std::size_t maximum=50000):max_(maximum){}
    bool create(const std::string& ip,const std::string& ua,std::int64_t expires,
                unsigned difficulty,std::string& id,Session& result) {
        std::lock_guard<std::mutex> lock(mutex_);
        for(auto p=sessions_.begin();p!=sessions_.end();) {
            if(p->second.expires<expires-180) p=sessions_.erase(p); else ++p;
        }
        if(sessions_.size()>=max_) return false;
        id=random_hex(24); const auto nonce=random_hex(24);
        if(id.empty()||nonce.empty()) return false;
        result=Session{ip,sha256(ua),nonce,expires,std::min(5u,difficulty)};
        sessions_.emplace(id,result); return true;
    }
    bool consume(const std::string& id,Session& result) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it=sessions_.find(id); if(it==sessions_.end()) return false;
        result=it->second; sessions_.erase(it); return true;
    }
};
inline bool verify_pow(const std::string& nonce,std::uint64_t answer,unsigned difficulty) {
    if(difficulty>5) return false;
    const auto digest=sha256(nonce+":"+std::to_string(answer));
    return digest.compare(0,difficulty,std::string(difficulty,'0'))==0;
}
inline std::string sign_cookie(const std::string& secret,const std::string& payload) {
    return payload+"."+hmac256(secret,payload);
}
inline bool verify_cookie(const std::string& secret,const std::string& token) {
    const auto dot=token.rfind('.');
    if(dot==std::string::npos) return false;
    const auto payload=token.substr(0,dot), supplied=token.substr(dot+1);
    const auto expected=hmac256(secret,payload);
    if(supplied.size()!=expected.size()) return false;
    unsigned char diff=0;
    for(std::size_t i=0;i<supplied.size();++i) diff|=static_cast<unsigned char>(supplied[i]^expected[i]);
    return diff==0;
}
} // namespace mano_human
