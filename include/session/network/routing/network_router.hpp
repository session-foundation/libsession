#pragma once

#include "session/network/transport/network_transport.hpp"

namespace session::network {

class IRouter {
  public:
    std::function<void()> on_status_changed;

    virtual ~IRouter() = default;

    virtual void suspend() = 0;
    virtual void resume(bool automatically_reconnect = true) = 0;
    virtual void close_connections() = 0;
    virtual void clear_cache() = 0;

    virtual ConnectionStatus get_status() const = 0;

    /// Returns true when a request sent through this router now would be carried without first
    /// waiting for the router to get onto the network.  The snode pool only sends a refresh through
    /// the router while this holds, so it must not depend on the pool having been refreshed.
    ///
    /// The default is a connected status, which suits a router that builds its routes from the
    /// pool and so cannot carry anything before the pool's first refresh.
    virtual bool can_route_requests() const { return get_status() == ConnectionStatus::connected; }
    /// The route traffic to `node` is taking right now, for showing a user where it goes.
    ///
    /// A snapshot, not a commitment: a router may rotate away from it at any time, and asking
    /// again a moment later can legitimately give a different answer.  Nullopt when there is
    /// nothing to report -- nothing has been sent to that node yet, or no route to it exists.
    ///
    /// Takes the whole node rather than its pubkey because sending direct has no route to look
    /// up: the answer is the node itself, and that needs its address.
    virtual std::optional<PathInfo> get_path_to(const service_node&) { return std::nullopt; };
    virtual std::vector<service_node> get_all_used_nodes() { return {}; };
    virtual void send_request(Request request, network_response_callback_t callback) = 0;
    [[deprecated("use upload_file() instead")]]
    virtual void upload(UploadRequest request) = 0;
    /// Upload a file from disk with streaming encryption.  The seed is consumed immediately
    /// (before this returns) to initialize the encryption key derivation state.
    virtual void upload_file(FileUploadRequest request, std::span<const std::byte> seed) = 0;
    virtual void download(DownloadRequest request) = 0;
};

}  // namespace session::network