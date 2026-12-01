#pragma once

#include <cstdint>

namespace session::config {

enum class Namespace : std::int16_t {
    // Messages sent to an updated group which should be able to be retrieved by revoked members are
    // stored in this namespace
    RevokedRetrievableGroupMessages = -11,

    // Messages sent to one-to-one conversations are stored in this namespace
    Default = 0,
    UserProfile = 2,
    Contacts = 3,
    ConvoInfoVolatile = 4,
    UserGroups = 5,

    // Messages sent to a group:
    GroupMessages = 11,
    // Groups config namespaces (i.e. for shared config of the group itself, not one user's group
    // settings)
    GroupKeys = 12,
    GroupInfo = 13,
    GroupMembers = 14,

    // Device group namespaces:
    Devices = 21,
    AccountPubkeys = -21,

    // The local config should never be pushed but this gives us a nice identifier for each config
    // type
    Local = 9999,
};

}  // namespace session::config
