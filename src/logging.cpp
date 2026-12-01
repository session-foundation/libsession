#include "session/logging.hpp"

#include <spdlog/common.h>

#include <memory>
#include <oxen/log.hpp>
#include <oxen/log/formatted_callback_sink.hpp>

#include "oxen/log/level.hpp"

namespace session {

namespace log = oxen::log;

static_assert(LogLevel::trace.level == spdlog::level::trace);
static_assert(LogLevel::debug.level == spdlog::level::debug);
static_assert(LogLevel::info.level == spdlog::level::info);
static_assert(LogLevel::warn.level == spdlog::level::warn);
static_assert(LogLevel::error.level == spdlog::level::err);
static_assert(LogLevel::critical.level == spdlog::level::critical);

LogLevel::LogLevel(spdlog::level::level_enum lvl) : level{static_cast<int>(lvl)} {}

spdlog::level::level_enum LogLevel::spdlog_level() const {
    return static_cast<log::Level>(level);
}

std::string_view LogLevel::to_string() const {
    return log::to_string(spdlog_level());
}

LoggerHandle add_logger(std::function<void(std::string_view msg)> cb) {
    auto sink = std::make_shared<log::formatted_callback_sink>(std::move(cb));
    log::add_sink(sink);
    return sink;
}
LoggerHandle add_logger(
        std::function<void(std::string_view msg, std::string_view category, LogLevel level)> cb) {
    auto sink = std::make_shared<log::formatted_callback_sink>(std::move(cb));
    log::add_sink(sink);
    return sink;
}

void remove_logger(const LoggerHandle& logger) {
    if (logger)
        log::remove_sink(logger);
}

void manual_log(std::string_view msg) {
    log::info(oxen::log::Cat("manual"), "{}", msg);
}

void logger_reset_level(LogLevel level) {
    log::reset_level(level.spdlog_level());
}
void logger_set_level_default(LogLevel level) {
    log::set_level_default(level.spdlog_level());
}
LogLevel logger_get_level_default() {
    return log::get_level_default();
}
void logger_set_level(std::string cat_name, LogLevel level) {
    log::set_level(std::move(cat_name), level.spdlog_level());
}
LogLevel logger_get_level(std::string cat_name) {
    return log::get_level(std::move(cat_name));
}

void clear_loggers() {
    log::clear_sinks();
}

}  // namespace session
