// Check human.cpp - defensive human-verification primitives (C++17 + OpenSSL).
// HTTP adapters must enforce challenge delivery, cookie attributes, expiry and trusted-proxy policy.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cmath>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace mano_human {
using Clock = std::chrono::steady_clock;

inline std::string hex_encode(const unsigned char* p, std::size_t n) {
    static constexpr char h[] = "0123456789abcdef";
    std::string out; out.reserve(n * 2);
    for (std::size_t i=0;i<n;++i) { out.push_back(h[p[i] >> 4]); out.push_back(h[p[i] & 15]); }
    return out;
}
inline std::string sha256(const std::string& value) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest);
    return hex_encode(digest, sizeof digest);
}
inline std::string hmac256(const std::string& secret, const std::string& value) {
    if (secret.empty() || secret.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return {};
    unsigned char digest[EVP_MAX_MD_SIZE]; unsigned int length=0;
    if (!HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest, &length)) return {};
    return hex_encode(digest, length);
}
inline bool secure_equal(const std::string& a, const std::string& b) {
    return a.size()==b.size() && !a.empty() &&
           CRYPTO_memcmp(a.data(), b.data(), a.size())==0;
}
inline std::string random_hex(std::size_t bytes=24) {
    if (!bytes || bytes > 1024) return {};
    std::string raw(bytes, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&raw[0]), static_cast<int>(bytes)) != 1) return {};
    return hex_encode(reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
}
inline std::int64_t unix_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

class RateLimit {
    struct Entry { double tokens; Clock::time_point touched; };
    double cap_, refill_; std::size_t max_;
    std::unordered_map<std::string,Entry> entries_; std::mutex mutex_;
public:
    RateLimit(double cap=8, double refill=.2, std::size_t maximum=50000)
      : cap_(std::isfinite(cap)?std::max(1.0,cap):8.0),
        refill_(std::isfinite(refill)?std::max(0.0,refill):.2),
        max_(std::max<std::size_t>(1,maximum)) {}
    bool allow(const std::string& key, double cost=1.0) {
        if (key.empty() || !std::isfinite(cost) || cost<=0 || cost>cap_) return false;
        const auto now=Clock::now(); std::lock_guard<std::mutex> lock(mutex_);
        auto it=entries_.find(key);
        if (it==entries_.end()) {
            if (entries_.size()>=max_) {
                const auto cutoff=now-std::chrono::minutes(3);
                for (auto p=entries_.begin();p!=entries_.end();) {
                    if (p->second.touched<cutoff) p=entries_.erase(p); else ++p;
                }
            }
            if (entries_.size()>=max_) return false;
            entries_.emplace(key,Entry{cap_-cost,now}); return true;
        }
        const double elapsed=std::max(0.0,std::chrono::duration<double>(now-it->second.touched).count());
        it->second.tokens=std::min(cap_,it->second.tokens+elapsed*refill_);
        it->second.touched=now;
        if (it->second.tokens<cost) return false;
        it->second.tokens-=cost; return true;
    }
};

struct Challenge {
    std::string id, nonce, ip, user_agent_hash;
    std::int64_t expires_at=0;
    unsigned difficulty=0;
};
class ChallengeManager {
    std::unordered_map<std::string,Challenge> pending_;
    std::mutex mutex_; std::size_t maximum_; std::int64_t ttl_;
public:
    explicit ChallengeManager(std::size_t maximum=50000, std::int64_t ttl_seconds=180)
      : maximum_(std::max<std::size_t>(1,maximum)), ttl_(std::max<std::int64_t>(15,ttl_seconds)) {}
    bool issue(const std::string& ip, const std::string& user_agent, unsigned difficulty,
               Challenge& out) {
        if (ip.empty() || user_agent.empty() || difficulty>5) return false;
        const auto now=unix_now(); std::lock_guard<std::mutex> lock(mutex_);
        for (auto p=pending_.begin();p!=pending_.end();) {
            if (p->second.expires_at<now) p=pending_.erase(p); else ++p;
        }
        if (pending_.size()>=maximum_) return false;
        out.id=random_hex(24); out.nonce=random_hex(24);
        if (out.id.empty() || out.nonce.empty()) return false;
        out.ip=ip; out.user_agent_hash=sha256(user_agent);
        out.expires_at=now+ttl_; out.difficulty=difficulty;
        pending_.emplace(out.id,out); return true;
    }
    bool consume(const std::string& id, Challenge& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it=pending_.find(id); if (it==pending_.end()) return false;
        out=it->second; pending_.erase(it);
        return out.expires_at>=unix_now();
    }
    std::size_t size() const {
        auto* self=const_cast<ChallengeManager*>(this);
        std::lock_guard<std::mutex> lock(self->mutex_); return self->pending_.size();
    }
};

inline bool verify_pow(const std::string& nonce, std::uint64_t answer, unsigned difficulty) {
    if (nonce.empty() || difficulty>5) return false;
    const auto digest=sha256(nonce+":"+std::to_string(answer));
    return digest.compare(0,difficulty,std::string(difficulty,'0'))==0;
}
inline std::string sign_cookie(const std::string& secret, const std::string& payload) {
    const auto mac=hmac256(secret,payload);
    return mac.empty()?std::string{}:payload+"."+mac;
}
inline bool verify_cookie(const std::string& secret, const std::string& token,
                          std::string* payload_out=nullptr) {
    if (secret.empty() || token.empty() || token.size()>8192) return false;
    const auto dot=token.rfind('.');
    if (dot==std::string::npos || dot==0 || dot+1>=token.size()) return false;
    const auto payload=token.substr(0,dot), supplied=token.substr(dot+1);
    const auto expected=hmac256(secret,payload);
    if (!secure_equal(supplied,expected)) return false;
    if (payload_out) *payload_out=payload;
    return true;
}
inline std::string make_cookie_payload(const std::string& session_id, std::int64_t expires_at) {
    if (session_id.empty() || session_id.find('|')!=std::string::npos || expires_at<=unix_now()) return {};
    return session_id+"|"+std::to_string(expires_at);
}
inline bool verify_session_cookie(const std::string& secret, const std::string& token,
                                  std::string& session_id) {
    std::string payload;
    if (!verify_cookie(secret,token,&payload)) return false;
    const auto sep=payload.rfind('|'); if (sep==std::string::npos) return false;
    try {
        const auto expiry=std::stoll(payload.substr(sep+1));
        if (expiry<unix_now()) return false;
    } catch (...) { return false; }
    session_id=payload.substr(0,sep); return !session_id.empty();
}
} // namespace mano_human
