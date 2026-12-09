#include "eos_anticheat.h"

#include <plog/Log.h>

#include "eos_utils.h"
#include "linux/handlers/notification/notify_message_to_server_handler.h"

EOS_EResult eos_anticheat::begin_session(EOS_HAntiCheatClient handle, EOS_AntiCheatClient_BeginSessionOptions const& options) {
	typedef EOS_EResult (EOS_CALL*EOS_AntiCheatClient_BeginSession)(EOS_HAntiCheatClient, const EOS_AntiCheatClient_BeginSessionOptions*);
	static auto eos_anticheat_client_begin_session = reinterpret_cast<EOS_AntiCheatClient_BeginSession>(
		eos_utils::get_eos_proc_addr("EOS_AntiCheatClient_BeginSession"));
	if (!eos_anticheat_client_begin_session) {
		PLOGF.printf("Could not resolve EOS_AntiCheatClient_BeginSession");
		return -1;
	}

	// UnityMain is hooked, so the game never reaches its own
	// AddNotifyMessageToServer call; EOS still refuses to start a session without
	// the outbound transport, so bind it here before asking.
	anticheat_notification::ensure_message_to_server_bound(
		handle, EOS_ANTICHEATCLIENT_ADDNOTIFYMESSAGETOSERVER_API_LATEST);

	return eos_anticheat_client_begin_session(handle, &options);
}

EOS_EResult eos_anticheat::end_session(EOS_HAntiCheatClient handle, EOS_AntiCheatClient_EndSessionOptions const& options) {
	typedef EOS_EResult (EOS_CALL*EOS_AntiCheatClient_EndSession)(EOS_HAntiCheatClient, const EOS_AntiCheatClient_EndSessionOptions*);
	static auto eos_anticheat_client_end_session = reinterpret_cast<EOS_AntiCheatClient_EndSession>(
		eos_utils::get_eos_proc_addr("EOS_AntiCheatClient_EndSession"));
	if (!eos_anticheat_client_end_session) {
		PLOGF.printf("Could not resolve EOS_AntiCheatClient_EndSession");
		return -1;
	}

	return eos_anticheat_client_end_session(handle, &options);
}

EOS_NotificationId eos_anticheat::add_notify_message_to_server(EOS_HAntiCheatClient handle, EOS_AntiCheatClient_AddNotifyMessageToServerOptions const& options, void* client_data, EOS_AntiCheatClient_OnMessageToServerCallback notification_fn) {
	typedef EOS_NotificationId (EOS_CALL*EOS_AntiCheatClient_AddNotifyMessageToServer)(EOS_HAntiCheatClient, const EOS_AntiCheatClient_AddNotifyMessageToServerOptions*, void*, EOS_AntiCheatClient_OnMessageToServerCallback);
	static auto eos_anticheat_client_add_notify_message_to_server = reinterpret_cast<EOS_AntiCheatClient_AddNotifyMessageToServer>(
		eos_utils::get_eos_proc_addr("EOS_AntiCheatClient_AddNotifyMessageToServer"));
	if (!eos_anticheat_client_add_notify_message_to_server) {
		PLOGF.printf("Could not resolve EOS_AntiCheatClient_AddNotifyMessageToServer");
		return 0;
	}

	return eos_anticheat_client_add_notify_message_to_server(handle, &options, client_data, notification_fn);
}

void eos_anticheat::remove_notify_message_to_server(EOS_HAntiCheatClient handle, EOS_NotificationId notification_id) {
	typedef void (EOS_CALL*EOS_AntiCheatClient_RemoveNotifyMessageToServer)(EOS_HAntiCheatClient, EOS_NotificationId);
	static auto eos_anticheat_client_remove_notify_message_to_server = reinterpret_cast<EOS_AntiCheatClient_RemoveNotifyMessageToServer>(
		eos_utils::get_eos_proc_addr("EOS_AntiCheatClient_RemoveNotifyMessageToServer"));
	if (!eos_anticheat_client_remove_notify_message_to_server) {
		PLOGF.printf("Could not resolve EOS_AntiCheatClient_RemoveNotifyMessageToServer");
		return;
	}

	eos_anticheat_client_remove_notify_message_to_server(handle, notification_id);
}

void eos_anticheat::receive_message_from_server(EOS_HAntiCheatClient handle, EOS_AntiCheatClient_ReceiveMessageFromServerOptions const& options) {
	typedef void (EOS_CALL*EOS_AntiCheatClient_ReceiveMessageFromServer)(EOS_HAntiCheatClient, const EOS_AntiCheatClient_ReceiveMessageFromServerOptions*);
	static auto eos_anticheat_client_receive_message_from_server = reinterpret_cast<EOS_AntiCheatClient_ReceiveMessageFromServer>(
		eos_utils::get_eos_proc_addr("EOS_AntiCheatClient_ReceiveMessageFromServer"));
	if (!eos_anticheat_client_receive_message_from_server) {
		PLOGF.printf("Could not resolve EOS_AntiCheatClient_ReceiveMessageFromServer");
		return;
	}

	eos_anticheat_client_receive_message_from_server(handle, &options);
}