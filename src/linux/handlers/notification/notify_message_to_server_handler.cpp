#include "notify_message_to_server_handler.h"

#include <mutex>

#include "../../eos/eos_anticheat.h"
#include "../../eos/eos_platform.h"
#include "../../servers/websocket_server.h"
#include "base64.hpp"
#include "common/eos/eos_anticheat_types.h"
#include "common/protocol/packets/notify_message_to_server_packet.h"

namespace {
	std::mutex message_to_server_bind_mutex;
	EOS_HAntiCheatClient bound_anticheat_handle = 0;
	EOS_NotificationId bound_notification_id = 0;
}

void EOS_CALL notify_message_to_server_callback(const EOS_AntiCheatClient_OnMessageToServerCallbackInfo* data) {
	if (!data || (!data->MessageData && data->MessageDataSizeBytes > 0)) {
		return;
	}

	std::string message_base64;
	if (data->MessageDataSizeBytes > 0) {
		auto* bytes = static_cast<const char*>(data->MessageData);
		message_base64 = base64::encode_into<std::string>(bytes, bytes + data->MessageDataSizeBytes);
	}

	auto packet = std::make_shared<notify_message_to_server_packet>();
	packet->require_bind = false;
	packet->base64_message_data = nullable_string(message_base64);
	packet->message_data_size = data->MessageDataSizeBytes;
	websocket_server::send_packet(packet);
}

void anticheat_notification::ensure_message_to_server_bound(EOS_HAntiCheatClient handle, int32_t api_version) {
	if (handle == 0) {
		return;
	}

	std::lock_guard lock(message_to_server_bind_mutex);
	if (bound_anticheat_handle == handle && bound_notification_id != 0) {
		return;
	}
	if (bound_anticheat_handle != 0 && bound_notification_id != 0) {
		eos_anticheat::remove_notify_message_to_server(bound_anticheat_handle, bound_notification_id);
		bound_anticheat_handle = 0;
		bound_notification_id = 0;
	}

	EOS_AntiCheatClient_AddNotifyMessageToServerOptions options{};
	options.ApiVersion = api_version;
	auto notification_id = eos_anticheat::add_notify_message_to_server(handle, options, nullptr, &notify_message_to_server_callback);
	if (notification_id == 0) {
		PLOGE.printf("Failed to bind AntiCheatClient_AddNotifyMessageToServer");
		return;
	}

	bound_anticheat_handle = handle;
	bound_notification_id = notification_id;
}

void notify_message_to_server_handler::handle(std::shared_ptr<packet> packet) {
	auto notify_message_to_server = std::static_pointer_cast<notify_message_to_server_packet>(packet);
	if (!notify_message_to_server->require_bind) {
		return;
	}

	auto anticheat_interface = eos_platform::get_anticheat_client_interface();
	if (anticheat_interface == NULL) {
		PLOGF.printf("Could not retrieve anticheat client interface");
		return;
	}

	anticheat_notification::ensure_message_to_server_bound(anticheat_interface, notify_message_to_server->options.ApiVersion);
}
