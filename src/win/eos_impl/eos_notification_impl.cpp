#include "../emulator_client.h"
#include "../handler/handlers/client_packet_handler.h"
#include "common/eos/eos_anticheat_types.h"
#include "common/eos/eos_api.h"
#include "common/protocol/packets/notify_message_to_server_packet.h"

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_Connect_AddNotifyAuthExpiration(EOS_HConnect handle, void* options, void* clientData, void* notificationFn) {
	// TODO: impl handler
	PLOG_INFO.printf("EOS_Connect_AddNotifyAuthExpiration handled");
	return 0xdeadbeef;
}

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_AntiCheatClient_AddNotifyMessageToServer(EOS_HAntiCheatClient handle, const EOS_AntiCheatClient_AddNotifyMessageToServerOptions* options, void* clientData, const EOS_AntiCheatClient_OnMessageToServerCallback notificationFn) {
	if (!options || !notificationFn) {
		return 0;
	}

	notify_message_to_server_callback callback{};
	callback.options = *options;
	callback.client_data = clientData;
	callback.notification_fn = notificationFn;
	auto notification_id = client_packet_handler::add_notify_message_to_server(callback);

	if (auto* client = emulator_client::get_instance()) {
		auto packet = std::make_shared<notify_message_to_server_packet>();
		packet->options.ApiVersion = options->ApiVersion;
		packet->require_bind = true;
		client->send_packet(packet);
	}

	PLOGI.printf("EOS_AntiCheatClient_AddNotifyMessageToServer handled");
	return notification_id;
}

EOS_DECLARE_FUNC(void)
DummyEOS_AntiCheatClient_RemoveNotifyMessageToServer(EOS_HAntiCheatClient handle, EOS_NotificationId notificationId) {
	client_packet_handler::remove_notify_message_to_server(notificationId);
	PLOGI.printf("EOS_AntiCheatClient_RemoveNotifyMessageToServer handled");
}

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_Connect_AddNotifyLoginStatusChanged(EOS_HConnect handle, void* options, void* clientData, void* notificationFn) {
	// TODO: impl handler
	PLOG_INFO.printf("EOS_Connect_AddNotifyLoginStatusChanged handled");
	return 0xdeadbeef;
}

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_AntiCheatClient_AddNotifyClientIntegrityViolated(EOS_HConnect handle, void* options, void* clientData, void* notificationFn) {
	return 0xdeadbeef;
}

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_Achievements_AddNotifyAchievementsUnlocked(EOS_HAchievements handle, void* options, void* clientData, void* notificationFn) {
	return 0xdeadbeef;
}

EOS_DECLARE_FUNC(EOS_NotificationId)
DummyEOS_Achievements_AddNotifyAchievementsUnlockedV2(EOS_HAchievements handle, void* options, void* clientData, void* notificationFn) {
	return 0xdeadbeef;
}
