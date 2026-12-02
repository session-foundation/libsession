#include <fmt/format.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <concepts>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <session/pro_backend.hpp>
#include <session/session_encrypt.hpp>
#include <session/sodium_array.hpp>
#include <session/types.hpp>
#include <session/util.hpp>

#include "internal-util.hpp"
#include "json_parser.hpp"
#include "pro_message.hpp"

namespace {

// Fractional UNIX seconds (double) -> millisecond-precision system time, preserving the provider's
// sub-second precision (rounded to the nearest millisecond).
session::sys_ms sys_ms_from_seconds(double seconds) {
    return session::sys_ms(
            std::chrono::round<std::chrono::milliseconds>(std::chrono::duration<double>(seconds)));
}

};  // namespace

namespace session::pro_backend {

namespace {

    // Endpoint paths, relative to the backend base URL.
    constexpr char generate_proof_endpoint[] = "generate_pro_proof";
    constexpr char get_pro_status_endpoint[] = "get_pro_status";
    constexpr char get_payment_details_endpoint[] = "get_payment_details";
    constexpr char get_pro_revocations_endpoint[] = "get_pro_revocations";

    // Content type for the request payload. The wire encoding is libsession's to change; the
    // content type travels alongside the payload so clients never hardcode a format.
    constexpr char application_json[] = "application/json";

}  // namespace

using namespace std::literals;

// Fixed per-provider URL sets; provider_urls() just maps a provider code to one of these. The
// values are `""sv` literals so clang-format keeps each URL on one line (it won't split a string
// literal).
constexpr ProviderURLs google_play_urls{
        .refund_platform_url = "https://support.google.com/googleplay/workflow/9813244?"sv,
        .refund_support_url = "https://getsession.org/refund-android"sv,
        .refund_status_url = "https://getsession.org/refund-android"sv,
        .update_subscription_url =
                "https://play.google.com/store/account/subscriptions?package=network.loki.messenger"sv,
        .cancel_subscription_url =
                "https://play.google.com/store/account/subscriptions?package=network.loki.messenger"sv,
};
constexpr ProviderURLs app_store_urls{
        .refund_platform_url = "https://support.apple.com/118223"sv,
        .refund_support_url = "https://support.apple.com/118223"sv,
        .refund_status_url = "https://support.apple.com/118224"sv,
        .update_subscription_url = "https://apps.apple.com/account/subscriptions"sv,
        .cancel_subscription_url =
                "https://account.apple.com/account/manage/section/subscriptions"sv,
};

const ProviderURLs* provider_urls(std::string_view provider_code) {
    if (provider_code == PAYMENT_PROVIDER_GOOGLE_PLAY)
        return &google_play_urls;
    if (provider_code == PAYMENT_PROVIDER_APP_STORE)
        return &app_store_urls;
    // STF and unknown providers have no applicable URLs
    return nullptr;
}

std::span<const std::string_view> visible_platforms() {
    static const std::array<std::string_view, 2> platforms = {
            PAYMENT_PROVIDER_GOOGLE_PLAY, PAYMENT_PROVIDER_APP_STORE};
    return platforms;
}

std::optional<ProPlanPeriod> parse_plan_period(std::string_view code) {
    // pro-wire-protocol.md §1: closed grammar. "lifetime", or "<N><unit>" with N a
    // positive integer (no leading zeros) and unit one of s/d/w/m/y. Single-unit only.
    if (code == "lifetime")
        return ProPlanPeriod{0, ProPlanUnit::lifetime};

    if (code.size() < 2)
        return std::nullopt;
    ProPlanUnit unit;
    switch (code.back()) {
        case 's': unit = ProPlanUnit::second; break;
        case 'd': unit = ProPlanUnit::day; break;
        case 'w': unit = ProPlanUnit::week; break;
        case 'm': unit = ProPlanUnit::month; break;
        case 'y': unit = ProPlanUnit::year; break;
        default: return std::nullopt;
    }

    // N = [1-9][0-9]*: reject a leading zero (or sign) up front, then require from_chars to consume
    // every remaining digit into a positive int (this also rejects overflow).
    std::string_view digits = code.substr(0, code.size() - 1);
    if (digits.empty() || digits.front() < '1' || digits.front() > '9')
        return std::nullopt;
    int count = 0;
    auto [ptr, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), count);
    if (ec != std::errc{} || ptr != digits.data() + digits.size())
        return std::nullopt;
    return ProPlanPeriod{count, unit};
}

namespace {
    // libsession-side slug when the backend's reply can't be parsed at all (malformed envelope,
    // missing/unrecognized status). Distinct from any backend error_code slug.
    constexpr std::string_view invalid_response_code = "invalid_response";

    // Read the response envelope (spec §5) into `result`: string `status` -> ResponseStatus (a
    // CLOSED set -- an unrecognized value throws, never passed through) and, on non-ok,
    // `error_code`
    // + `error`. Returns the `result` object to read the payload from when status is "ok" (an empty
    // object otherwise; the caller returns early on `!result`). Throws parse_error on a malformed
    // envelope.
    nlohmann::json::object_t read_envelope(std::string_view json_in, ResponseBase& result) {
        nlohmann::json j = json::parse(json_in);
        auto status = json::require<std::string>(j, "status");
        if (status == "ok") {
            result.status = ResponseStatus::Ok;
            return json::require<nlohmann::json::object_t>(j, "result");
        }
        if (status == "fail" || status == "error") {
            result.status = status == "fail" ? ResponseStatus::Fail : ResponseStatus::Error;
            result.error_code = json::require<std::string>(j, "error_code");
            result.error = json::require<std::string>(j, "error");
            return {};
        }
        throw parse_error{fmt::format("Unrecognized response status: '{}'", status)};
    }

    // Fills the common proof payload (add-payment and generate-proof both reply with exactly a
    // proof) from the already-extracted `result` object.
    void fill_proof(const nlohmann::json::object_t& result_obj, GenerateProProofResponse& result) {
        // No `version` to read: the format is fixed by the endpoint we asked, and is bound into the
        // proof's signature by its domain prefix rather than carried as a field. A future format is
        // a new endpoint returning its own proof type, not a version bump on this response.
        result.proof.expiry_at = json::require<std::chrono::sys_seconds>(result_obj, "expiry_ts");
        json::require_binary(result_obj, "revocation_tag", result.proof.revocation_tag);
        json::require_binary(result_obj, "rotating_pkey", result.proof.rotating_pubkey);
        json::require_binary(result_obj, "sig", result.proof.sig);

        // Advisory and unsigned (pro-wire-protocol.md §2.2) -- never fed into signature
        // verification -- but required: a proof response without it can't refresh the cached access
        // expiry, which breaks renewal, so treat a missing value as a malformed response.
        result.account_expiry =
                json::require<std::chrono::sys_seconds>(result_obj, "account_expiry_ts");

        // The two values that qualify `account_expiry_ts`. Absent -> keep the {0}/{false} default:
        // the backend sends `0`/`false` whenever grace/renewal don't apply and omits them on a
        // backend that predates them, so a missing field means "not applicable", never "keep the
        // stale value". A present value must still be well-formed (a wrong type throws).
        if (result_obj.contains("account_grace_period_duration"))
            result.account_grace_period = json::require<std::chrono::seconds>(
                    result_obj, "account_grace_period_duration");
        if (result_obj.contains("account_auto_renewing"))
            result.account_auto_renewing = json::require<bool>(result_obj, "account_auto_renewing");
    }
}  // namespace

GenerateProProofResponse parse_pro_proof(std::string_view json_in) {
    GenerateProProofResponse result = {};
    auto result_obj = read_envelope(json_in, result);
    if (!result) {
        // On a subscription_expired failure the account's (now-past) true expiry rides top-level on
        // the envelope, alongside the same grace/renewal qualifiers as the success path
        // (pro-wire-protocol.md §2.2 / §5.1), so the client can refresh all three without a
        // separate get_pro_status. They must travel together: coverage ends at `account_expiry +
        // grace`, and an expiry has typically NOT changed on this failure (it is a
        // lapse/cancellation) while the grace and flag have -- refreshing only the expiry would
        // leave a stale grace claiming coverage the backend has stopped honouring. Read leniently,
        // absent -> {0}/{false} as on the success path (the envelope already parsed, so json::parse
        // here can't throw).
        if (result.error_code == "subscription_expired") {
            auto j = json::parse(json_in);
            if (auto expiry = json::maybe<std::chrono::sys_seconds>(j, "account_expiry_ts"))
                result.account_expiry = *expiry;
            if (j.contains("account_grace_period_duration"))
                result.account_grace_period =
                        json::require<std::chrono::seconds>(j, "account_grace_period_duration");
            if (j.contains("account_auto_renewing"))
                result.account_auto_renewing = json::require<bool>(j, "account_auto_renewing");
        }
        return result;
    }
    fill_proof(result_obj, result);
    return result;
}

namespace {

    // --- generate-proof (endpoint generate_pro_proof) ---

    std::vector<std::byte> generate_proof_message(
            std::span<const std::byte, 32> master_pubkey,
            std::span<const std::byte, 32> rotating_pubkey,
            std::chrono::sys_seconds unix_ts) {
        // Must match the generate-proof signed-request message in pro-wire-protocol.md §3.1,
        // built per §1.1.
        return pro::signed_message(
                GENERATE_PROOF_DOMAIN, master_pubkey, rotating_pubkey, epoch_seconds(unix_ts));
    }

    std::string generate_proof_body(
            std::span<const std::byte, 32> master_pubkey,
            std::span<const std::byte, 32> rotating_pubkey,
            std::chrono::sys_seconds unix_ts,
            std::span<const std::byte, 64> master_sig,
            std::span<const std::byte, 64> rotating_sig) {
        return nlohmann::json{
                {"master_pkey", oxenc::to_hex(master_pubkey)},
                {"rotating_pkey", oxenc::to_hex(rotating_pubkey)},
                {"ts", epoch_seconds(unix_ts)},
                {"master_sig", oxenc::to_hex(master_sig)},
                {"rotating_sig", oxenc::to_hex(rotating_sig)}}
                .dump();
    }

}  // namespace

ProRequest pro_proof_request(
        const ed25519::PrivKeySpan& master_privkey,
        const ed25519::PrivKeySpan& rotating_privkey,
        std::chrono::sys_seconds unix_ts) {
    auto msg = generate_proof_message(master_privkey.pubkey(), rotating_privkey.pubkey(), unix_ts);
    return {generate_proof_endpoint,
            application_json,
            generate_proof_body(
                    master_privkey.pubkey(),
                    rotating_privkey.pubkey(),
                    unix_ts,
                    ed25519::sign(master_privkey, msg),
                    ed25519::sign(rotating_privkey, msg))};
}

ProRequest revocations_request(std::int64_t ticket) {
    nlohmann::json j;
    j["ticket"] = ticket;
    return {get_pro_revocations_endpoint, application_json, j.dump()};
}

GetProRevocationsResponse parse_revocations(std::string_view json_in) {
    GetProRevocationsResponse result = {};
    auto result_obj = read_envelope(json_in, result);
    if (!result)
        return result;

    // Parse payload
    result.ticket = json::require<int64_t>(result_obj, "ticket");
    result.retry_in = json::require<std::chrono::seconds>(result_obj, "retry_in");
    result.retain_for = json::require<std::chrono::seconds>(result_obj, "retain_for");

    // Clamp values against non-sensical/catastrophic values: retry_in of very small would result in
    // excess retries, and an overly long retry (e.g. 10 years) would make the client not properly
    // refresh at all.  The retain_for clamp is deliberately larger because that is only a hint as
    // to when the record can be cleaned up.
    result.retry_in = std::clamp<std::chrono::seconds>(result.retry_in, 60s, 48h);
    result.retain_for = std::clamp<std::chrono::seconds>(result.retain_for, 24h, 365 * 24h);

    auto array = json::require<nlohmann::json::array_t>(result_obj, "items");
    result.items.reserve(array.size());
    for (size_t index = 0; index < array.size(); index++) {
        const auto& it = array[index];
        if (!it.is_object())
            throw parse_error{fmt::format(
                    "Aborting parse, 'items[{}]' was not an object: {}", index, it.dump(1))};

        auto obj = it.get<nlohmann::json::object_t>();
        ProRevocationItem item = {};
        item.effective_at = json::require<std::chrono::sys_seconds>(obj, "effective_ts");
        json::require_binary(obj, "revocation_tag", item.revocation_tag);
        result.items.emplace_back(std::move(item));
    }

    return result;
}

namespace {

    // --- get-pro-status (endpoint get_pro_status) ---

    std::vector<std::byte> pro_status_message(
            std::span<const std::byte, 32> master_pubkey, std::chrono::sys_seconds unix_ts) {
        // Must match the get-pro-status signed-request message in pro-wire-protocol.md §3.2, built
        // per §1.1.
        return pro::signed_message(GET_PRO_STATUS_DOMAIN, master_pubkey, epoch_seconds(unix_ts));
    }

    std::string pro_status_body(
            std::span<const std::byte, 32> master_pubkey,
            std::span<const std::byte, 64> master_sig,
            std::chrono::sys_seconds unix_ts) {
        return nlohmann::json{
                {"master_pkey", oxenc::to_hex(master_pubkey)},
                {"master_sig", oxenc::to_hex(master_sig)},
                {"ts", epoch_seconds(unix_ts)}}
                .dump();
    }

    // --- get-payment-details (endpoint get_payment_details) ---

    std::vector<std::byte> payment_details_message(
            std::span<const std::byte, 32> master_pubkey,
            std::chrono::sys_seconds unix_ts,
            uint32_t limit,
            std::string_view before) {
        // Must match the get-payment-details signed-request message in pro-wire-protocol.md §3.3,
        // built per §1.1. `before` is the opaque pagination cursor (§5.3), empty for the newest
        // page.
        return pro::signed_message(
                GET_PAYMENT_DETAILS_DOMAIN, master_pubkey, epoch_seconds(unix_ts), limit, before);
    }

    std::string payment_details_body(
            std::span<const std::byte, 32> master_pubkey,
            std::span<const std::byte, 64> master_sig,
            std::chrono::sys_seconds unix_ts,
            uint32_t limit,
            std::string_view before) {
        return nlohmann::json{
                {"master_pkey", oxenc::to_hex(master_pubkey)},
                {"master_sig", oxenc::to_hex(master_sig)},
                {"ts", epoch_seconds(unix_ts)},
                {"limit", limit},
                {"before", before}}
                .dump();
    }

    // Parse one payment item object (shared by get-pro-status's `latest_payment` and
    // get-payment-details's `items`). Throws parse_error on any malformed field.
    ProPaymentItem parse_payment_item(const nlohmann::json::object_t& obj) {
        auto status = json::require<std::string>(obj, "status");
        auto plan_code = json::require<std::string>(obj, "plan");
        auto plan = parse_plan_period(plan_code);
        if (!plan)
            throw parse_error{
                    fmt::format("'plan' is not a recognized billing-period code: '{}'", plan_code)};
        auto payment_provider = json::require<std::string>(obj, "payment_provider");
        auto payment_id = json::require<std::string>(obj, "payment_id");
        auto auto_renewing = json::require<bool>(obj, "auto_renewing");
        // purchased_ts and revoked_ts are upstream-provider event instants: floats on the wire
        // carrying sub-second precision (kept as millisecond-precision sys_ms). All other
        // timestamps are whole-second integers.
        auto purchased_ts = json::require<double>(obj, "purchased_ts");
        auto expiry_at = json::require<std::chrono::sys_seconds>(obj, "expiry_ts");
        auto grace_period_duration =
                json::require<std::chrono::seconds>(obj, "grace_period_duration");
        auto platform_refund_expiry_at =
                json::require<std::chrono::sys_seconds>(obj, "platform_refund_expiry_ts");
        auto revoked_ts = json::require<double>(obj, "revoked_ts");

        ProPaymentItem item = {};
        item.status = std::move(status);
        // payment_provider / payment_id are opaque strings that pass through as-is.
        item.plan = *plan;
        item.payment_provider = std::move(payment_provider);
        item.payment_id = std::move(payment_id);
        item.auto_renewing = auto_renewing;
        item.purchased_at = sys_ms_from_seconds(purchased_ts);
        item.expiry_at = expiry_at;
        item.grace_period_duration = grace_period_duration;
        item.platform_refund_expiry_at = platform_refund_expiry_at;
        item.revoked_at = sys_ms_from_seconds(revoked_ts);
        return item;
    }

}  // namespace

ProRequest pro_status_request(
        const ed25519::PrivKeySpan& master_privkey, std::chrono::sys_seconds unix_ts) {
    auto msg = pro_status_message(master_privkey.pubkey(), unix_ts);
    return {get_pro_status_endpoint,
            application_json,
            pro_status_body(master_privkey.pubkey(), ed25519::sign(master_privkey, msg), unix_ts)};
}

ProRequest payment_details_request(
        const ed25519::PrivKeySpan& master_privkey,
        std::chrono::sys_seconds unix_ts,
        uint32_t limit,
        std::string_view before) {
    auto msg = payment_details_message(master_privkey.pubkey(), unix_ts, limit, before);
    return {get_payment_details_endpoint,
            application_json,
            payment_details_body(
                    master_privkey.pubkey(),
                    ed25519::sign(master_privkey, msg),
                    unix_ts,
                    limit,
                    before)};
}

ProStatusResponse parse_pro_status(std::string_view json_in) {
    ProStatusResponse result = {};
    auto result_obj = read_envelope(json_in, result);
    if (!result)
        return result;

    // Parse payload. The account Pro status is an opaque string code ("never"/"active"/"expired");
    // an unknown value passes through unchanged (§1: enums are codes) rather than failing the
    // parse.
    result.user_status = json::require<std::string>(result_obj, "user_status");
    result.auto_renewing = json::require<bool>(result_obj, "auto_renewing");
    result.expiry_at = json::require<std::chrono::sys_seconds>(result_obj, "expiry_ts");
    result.grace_period_duration =
            json::require<std::chrono::seconds>(result_obj, "grace_period_duration");

    // `latest_payment` is a single payment item, or null when the account has no payments.
    if (auto it = result_obj.find("latest_payment"); it == result_obj.end())
        throw parse_error_missing{"latest_payment"};
    else if (it->second.is_null()) {
        // No payments: latest_payment stays std::nullopt.
    } else if (it->second.is_object())
        result.latest_payment = parse_payment_item(it->second.get<nlohmann::json::object_t>());
    else
        throw parse_error_type{"latest_payment", "an object or null", it->second.dump(1)};

    return result;
}

PaymentDetailsResponse parse_payment_details(std::string_view json_in) {
    PaymentDetailsResponse result = {};
    auto result_obj = read_envelope(json_in, result);
    if (!result)
        return result;

    result.payments_total = json::require<uint32_t>(result_obj, "payments_total");

    auto array = json::require<nlohmann::json::array_t>(result_obj, "items");
    result.items.reserve(array.size());
    for (size_t index = 0; index < array.size(); index++) {
        const auto& it = array[index];
        if (!it.is_object())
            throw parse_error{fmt::format(
                    "Aborting parse, 'items[{}]' was not an object: {}", index, it.dump(1))};
        result.items.emplace_back(parse_payment_item(it.get<nlohmann::json::object_t>()));
    }

    // `next_cursor` is the opaque keyset cursor (§5.3), or null at end-of-data.
    if (auto it = result_obj.find("next_cursor"); it == result_obj.end())
        throw parse_error_missing{"next_cursor"};
    else if (it->second.is_null()) {
        // End of data: next_cursor stays std::nullopt.
    } else if (it->second.is_string())
        result.next_cursor = it->second.get<std::string>();
    else
        throw parse_error_type{"next_cursor", "a string or null", it->second.dump(1)};

    return result;
}

}  // namespace session::pro_backend
