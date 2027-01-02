#include "axiam/revocation.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

#include <nlohmann/json.hpp>

#include "jose.hpp"
#include "url_origin.hpp"

namespace axiam {
namespace {

using json = nlohmann::json;

/// The only digest the feed publishes, and the only one this poller accepts.
///
/// A document naming anything else is treated as unusable — exactly as an
/// unreachable feed is — rather than as a list of entries that happen not to
/// match. Silently matching nothing is how a guard ends up reporting that it
/// honours revocations while honouring none.
constexpr const char* kSupportedAlg = "SHA-256";

/// No longer than this is believed of a `ttl`, a `max-age` or a `Retry-After`.
constexpr long kMaxFeedSeconds = 86400;

std::chrono::seconds bounded_seconds(long long value) {
    return std::chrono::seconds(std::min<long long>(std::max<long long>(value, 0),
                                                    kMaxFeedSeconds));
}

std::string header_or_empty(const HttpResponse& response, const char* name) {
    const auto it = response.headers.find(name);
    return it == response.headers.end() ? std::string() : it->second;
}

std::string strip_trailing_slash(std::string url) {
    while (!url.empty() && url.back() == '/') url.pop_back();
    return url;
}

}  // namespace

std::string revocation_entry_for(const std::string& sid) {
    return detail::jose::sha256_b64url(sid);
}

RevocationFeed::RevocationFeed(Transport transport, std::string base_url,
                               std::chrono::seconds poll_interval)
    : transport_(std::move(transport)),
      feed_url_(strip_trailing_slash(std::move(base_url)) + kRevocationFeedPath),
      poll_interval_(poll_interval < kMinRevocationPollInterval ? kMinRevocationPollInterval
                                                                : poll_interval) {
    detail::require_https(feed_url_, "RevocationFeed: base_url");
}

RevocationFeed::~RevocationFeed() {
    if (flight_.joinable()) flight_.join();
}

void RevocationFeed::set_clock_for_testing(ClockFn clock) {
    std::lock_guard<std::mutex> lock(mtx_);
    clock_ = std::move(clock);
}

void RevocationFeed::set_report(std::function<void(const std::string&)> report) {
    std::lock_guard<std::mutex> lock(mtx_);
    report_ = std::move(report);
}

std::chrono::steady_clock::time_point RevocationFeed::now() const {
    if (clock_) return clock_();
    return std::chrono::steady_clock::now();
}

bool RevocationFeed::is_revoked(const std::string& sid) {
    if (sid.empty()) return false;
    const std::string entry = revocation_entry_for(sid);

    std::unique_lock<std::mutex> lock(mtx_);
    // Attempt, not success, opens the next interval: a feed that is down must not
    // be retried on every request.
    if (!in_flight_ && (!next_poll_.has_value() || now() >= *next_poll_)) start_poll_locked();
    if (!attempted_) {
        poll_ended_.wait_for(lock, kRevocationFetchTimeout, [this] { return attempted_; });
    }
    // A disengaged set means "never successfully fetched" and is deliberately
    // distinct from a fetched-but-empty document; both answer "not revoked",
    // but only the second is an assertion about the deployment.
    return entries_.has_value() && now() < expires_at_ && entries_->count(entry) != 0;
}

void RevocationFeed::refresh() {
    std::unique_lock<std::mutex> lock(mtx_);
    // A poll already in flight may have been answered before this call: wait it out.
    poll_ended_.wait(lock, [this] { return !in_flight_; });
    start_poll_locked();
    poll_ended_.wait(lock, [this] { return !in_flight_; });
}

void RevocationFeed::start_poll_locked() {
    // The previous poll has ended: its thread is gone or on its way out.
    if (flight_.joinable()) flight_.join();
    in_flight_ = true;
    try {
        flight_ = std::thread(&RevocationFeed::run_poll, this, etag_);
    } catch (...) {  // no thread to be had: a failed attempt, never a failed request
        in_flight_ = false;
        attempted_ = true;
        next_poll_ = now() + poll_interval_;
    }
}

void RevocationFeed::run_poll(const std::string& etag) {
    Poll poll;
    try {
        poll = fetch_once(etag);
    } catch (...) {
        poll.failure = "the answer could not be read";
    }

    std::string line;
    std::function<void(const std::string&)> report;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        const auto ended = now();
        next_poll_ = ended + std::max(poll_interval_, poll.wait);
        if (poll.failure.empty() && !poll.entries.has_value() && !entries_.has_value()) {
            poll.failure = "304 with no set held";
        }
        if (poll.failure.empty()) {
            if (failures_ >= 3) line = "revocation feed: polling works again";
            failures_ = 0;
            if (poll.entries.has_value()) {
                entries_ = std::move(poll.entries);
                etag_ = poll.etag;
                ttl_ = poll.ttl;
            }
            expires_at_ = ended + ttl_;
        } else if (++failures_ == 3) {
            // The previous set stays: a blip must not un-revoke a session.
            line = "revocation feed: three polls in a row failed: " + poll.failure;
        }
        report = report_;
        attempted_ = true;
        if (line.empty()) in_flight_ = false;
    }
    poll_ended_.notify_all();

    if (!line.empty()) {
        try {
            if (report) {
                report(line);
            } else {
                std::clog << "axiam " << line << std::endl;
            }
        } catch (...) {  // a broken sink must not end the process from this thread
        }
        std::lock_guard<std::mutex> lock(mtx_);
        in_flight_ = false;
    }
    poll_ended_.notify_all();
}

RevocationFeed::Poll RevocationFeed::fetch_once(const std::string& etag) {
    HttpRequest request;
    request.method = "GET";
    request.url = feed_url_;
    request.sessionless = true;  // §6.1 rule 11: no session cookie on /oauth2/*
    request.timeout_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(kRevocationFetchTimeout).count();
    if (!etag.empty()) request.headers["If-None-Match"] = etag;

    Poll poll;
    HttpResponse response;
    try {
        response = transport_(request);
    } catch (...) {
        response.transport_error = "the transport threw";
    }
    // Every failure mode is the same answer to a guard, deliberately. The reason
    // is for the operator's report only, and holds nothing the feed sent.
    if (!response.transport_error.empty()) {
        poll.failure = "unreachable";
        return poll;
    }

    // §10.4 rule 5: a longer wait the server asks for is honoured.
    poll.wait = bounded_seconds(std::atoll(header_or_empty(response, "Retry-After").c_str()));
    const std::string cache = header_or_empty(response, "Cache-Control");
    const auto max_age = cache.find("max-age=");
    if (max_age != std::string::npos) {
        poll.wait = std::max(poll.wait, bounded_seconds(std::atoll(cache.c_str() + max_age + 8)));
    }
    if (response.status == 304 && !etag.empty()) return poll;
    if (response.status != 200) {
        poll.failure = "HTTP status " + std::to_string(response.status);
        return poll;
    }

    poll.failure = "unusable document";
    const json document = json::parse(response.body, nullptr, /*allow_exceptions=*/false);
    if (document.is_discarded() || !document.is_object()) return poll;
    if (!document.contains("alg") || !document.at("alg").is_string() ||
        document.at("alg").get<std::string>() != kSupportedAlg) {
        return poll;
    }
    if (!document.contains("revoked") || !document.at("revoked").is_array()) return poll;

    const json& revoked = document.at("revoked");
    if (revoked.size() > kMaxRevocationEntries) return poll;

    std::unordered_set<std::string> entries;
    entries.reserve(revoked.size());
    for (const auto& entry : revoked) {
        if (entry.is_string()) entries.insert(entry.get<std::string>());
    }
    const auto ttl = document.find("ttl");
    if (ttl != document.end() && ttl->is_number_unsigned() && *ttl != 0) {
        poll.ttl = bounded_seconds(static_cast<long long>(
            std::min<std::uint64_t>(ttl->get<std::uint64_t>(), kMaxFeedSeconds)));
    }
    poll.entries = std::move(entries);
    poll.etag = header_or_empty(response, "ETag");
    poll.failure.clear();
    return poll;
}

}  // namespace axiam
