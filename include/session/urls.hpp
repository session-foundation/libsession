#pragma once

#include <string_view>

/// Website addresses that Session clients show or open (support, FAQ, Session Pro pages, donations
/// and so on).  libsession itself uses none of them: it carries them so that every client links to
/// the same place, from one list that changes in one place.
namespace session::url {

inline constexpr std::string_view donations = "https://getsession.org/donate";
inline constexpr std::string_view donations_app = "https://getsession.org/donate#app";
inline constexpr std::string_view download = "https://getsession.org/download";
inline constexpr std::string_view faq = "https://getsession.org/faq";
inline constexpr std::string_view feedback = "https://getsession.org/feedback";
inline constexpr std::string_view network = "https://docs.getsession.org/session-network";
inline constexpr std::string_view privacy_policy = "https://getsession.org/privacy-policy";
inline constexpr std::string_view pro_access_not_found = "https://getsession.org/pro-recover";
inline constexpr std::string_view pro_faq = "https://getsession.org/pro#faq";
inline constexpr std::string_view pro_page = "https://getsession.org/pro";
inline constexpr std::string_view pro_privacy_policy = "https://getsession.org/pro-privacy";
inline constexpr std::string_view pro_roadmap = "https://getsession.org/pro#roadmap";
inline constexpr std::string_view pro_support = "https://getsession.org/pro-support";
inline constexpr std::string_view pro_terms_of_service = "https://getsession.org/pro-terms";
inline constexpr std::string_view pro_upgrade = "https://getsession.org/pro#upgrade";
inline constexpr std::string_view staking = "https://docs.getsession.org/session-network/staking";
inline constexpr std::string_view support = "https://getsession.org/support";
inline constexpr std::string_view survey = "https://getsession.org/survey";
inline constexpr std::string_view terms_of_service = "https://getsession.org/terms-of-service";
inline constexpr std::string_view token = "https://token.getsession.org";
inline constexpr std::string_view translate = "https://getsession.org/translate";
inline constexpr std::string_view website = "https://getsession.org";

}  // namespace session::url
