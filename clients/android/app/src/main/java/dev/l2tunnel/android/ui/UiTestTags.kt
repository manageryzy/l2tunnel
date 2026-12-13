package dev.l2tunnel.android.ui

/**
 * Stable Compose semantics `testTag` constants shared across:
 *  - JVM Robolectric Compose UI tests (`src/test/.../ComposeUiFlowsTest.kt`)
 *  - On-device / emulator instrumented Compose tests (`src/androidTest/.../MainActivityInstrumentedTest.kt`)
 *  - Real-device `uiautomator` E2E verification (`tools/verify_android_real_ui_e2e.py`) via
 *    `semantics { testTagsAsResourceId = true }`.
 */
object UiTestTags {
    // Top-level navigation tabs
    fun navTab(index: Int): String = "l2t_nav_tab_$index"
    const val NAV_OVERVIEW = "l2t_nav_tab_0"
    const val NAV_CONNECTION = "l2t_nav_tab_1"
    const val NAV_PROFILES = "l2t_nav_tab_2"
    const val NAV_STATS = "l2t_nav_tab_3"

    // Overview screen
    const val OVERVIEW_HEADLINE = "l2t_overview_headline"
    const val OVERVIEW_ERROR = "l2t_overview_error"
    const val OVERVIEW_PROFILE_CHIP = "l2t_overview_profile_chip"
    const val OVERVIEW_CONNECT_BTN = "l2t_overview_connect_btn"
    const val OVERVIEW_DISCONNECT_BTN = "l2t_overview_disconnect_btn"
    const val OVERVIEW_RECONNECT_BTN = "l2t_overview_reconnect_btn"
    const val OVERVIEW_PRIVILEGE_CARD = "l2t_overview_privilege_card"
    const val OVERVIEW_GRANT_SHIZUKU_BTN = "l2t_overview_grant_shizuku_btn"
    const val OVERVIEW_REFRESH_ROOT_BTN = "l2t_overview_refresh_root_btn"

    // Connection screen
    fun coverButton(coverId: String): String = "l2t_cover_$coverId"
    fun repairChip(repair: String): String = "l2t_repair_$repair"
    fun deviceMtuChip(mtu: Int): String = "l2t_device_mtu_$mtu"
    fun pathMtuChip(mtu: Int): String = "l2t_path_mtu_$mtu"
    fun uploadChip(mbps: Long): String = "l2t_upload_${mbps}mbps"
    fun downloadChip(mbps: Long): String = "l2t_download_${mbps}mbps"
    const val TUNING_APPLY = "l2t_tuning_apply"
    const val BUDGET_APPLY = "l2t_budget_apply"
    const val TEST_PING_BTN = "l2t_test_ping_btn"
    const val TEST_DOWNLOAD_BTN = "l2t_test_download_btn"
    const val TEST_UPLOAD_BTN = "l2t_test_upload_btn"
    const val TEST_CANCEL_BTN = "l2t_test_cancel_btn"

    // Profiles screen & dialogs
    const val PROFILES_IMPORT_ZIP_BTN = "l2t_profiles_import_zip_btn"
    const val PROFILES_IMPORT_URI_BTN = "l2t_profiles_import_uri_btn"
    const val PROFILES_NEW_BTN = "l2t_profiles_new_btn"
    const val PROFILES_STATUS_BANNER = "l2t_profiles_status_banner"
    fun profileShareBtn(id: String): String = "l2t_profile_share_$id"
    fun profileEditBtn(id: String): String = "l2t_profile_edit_$id"
    fun profileDuplicateBtn(id: String): String = "l2t_profile_dup_$id"
    fun profileDeleteBtn(id: String): String = "l2t_profile_del_$id"
    fun profileSealBtn(id: String): String = "l2t_profile_seal_$id"
    fun profileGenKeysBtn(id: String): String = "l2t_profile_genkeys_$id"
    fun profileSplitBtn(id: String): String = "l2t_profile_split_$id"
    fun profileRedirectBtn(id: String): String = "l2t_profile_redirect_$id"
    fun profileActivateBtn(id: String): String = "l2t_profile_activate_$id"
    const val NEW_PROFILE_NAME_INPUT = "l2t_new_profile_name_input"
    const val NEW_PROFILE_CONFIRM_BTN = "l2t_new_profile_confirm_btn"
    const val DUP_PROFILE_NAME_INPUT = "l2t_dup_profile_name_input"
    const val DUP_PROFILE_CONFIRM_BTN = "l2t_dup_profile_confirm_btn"
    const val DEL_PROFILE_CONFIRM_BTN = "l2t_del_profile_confirm_btn"
    const val SHARE_SECRETS_SWITCH = "l2t_share_secrets_switch"
    const val SHARE_SYSTEM_BTN = "l2t_share_system_btn"
    const val SPLIT_MODE_ALL = "l2t_split_mode_all"
    const val SPLIT_MODE_EXCLUDE = "l2t_split_mode_exclude"
    const val SPLIT_MODE_INCLUDE = "l2t_split_mode_include"
    const val SPLIT_SAVE_BTN = "l2t_split_save_btn"
    const val EDITOR_SAVE_BTN = "l2t_editor_save_btn"
    const val EDITOR_LAYER_TUN = "l2t_editor_layer_tun"
    const val EDITOR_LAYER_TAP = "l2t_editor_layer_tap"
    const val EDITOR_LAYER_VXLAN = "l2t_editor_layer_vxlan"
    const val EDITOR_CARRIER_UDP = "l2t_editor_carrier_udp"
    const val EDITOR_CARRIER_RAW_TCP = "l2t_editor_carrier_raw_tcp"
    fun editorPrivilegeChip(wire: String): String = "l2t_editor_priv_$wire"
    const val EDITOR_TAP_DEVICE_INPUT = "l2t_editor_tap_device_input"
    const val EDITOR_TAP_MAC_INPUT = "l2t_editor_tap_mac_input"
    const val EDITOR_VXLAN_BIND_INPUT = "l2t_editor_vxlan_bind_input"
    const val EDITOR_VXLAN_PEER_INPUT = "l2t_editor_vxlan_peer_input"
    const val EDITOR_VXLAN_VNI_INPUT = "l2t_editor_vxlan_vni_input"
    const val EDITOR_RAW_SNI_INPUT = "l2t_editor_raw_sni_input"
    const val EDITOR_RAW_SERVER_NAME_INPUT = "l2t_editor_raw_server_name_input"
    const val EDITOR_RAW_PIN_INPUT = "l2t_editor_raw_pin_input"
    const val IMPORT_URI_DIALOG = "l2t_import_uri_dialog"
    const val IMPORT_URI_INPUT = "l2t_import_uri_input"
    const val IMPORT_URI_NAME_INPUT = "l2t_import_uri_name_input"
    const val IMPORT_URI_PREVIEW = "l2t_import_uri_preview"
    const val IMPORT_URI_ERROR = "l2t_import_uri_error"
    const val IMPORT_URI_CONFIRM_BTN = "l2t_import_uri_confirm_btn"
    const val IMPORT_URI_CANCEL_BTN = "l2t_import_uri_cancel_btn"

    // Redirect Rules dialog
    const val REDIRECT_ENABLE_SWITCH = "l2t_redirect_enable_switch"
    fun redirectPresetBtn(presetId: String): String = "l2t_redirect_preset_$presetId"
    const val REDIRECT_RULE_INPUT = "l2t_redirect_rule_input"
    const val REDIRECT_ADD_RULE_BTN = "l2t_redirect_add_rule_btn"
    const val REDIRECT_RULE_ERROR = "l2t_redirect_rule_error"
    const val REDIRECT_TEST_IP_INPUT = "l2t_redirect_test_ip_input"
    const val REDIRECT_TEST_DECISION = "l2t_redirect_test_decision"
    const val REDIRECT_SAVE_BTN = "l2t_redirect_save_btn"

    // Stats & Diagnostics screen
    const val STATS_REDACT_CHECKBOX = "l2t_stats_redact_checkbox"
    const val STATS_EXPORT_BTN = "l2t_stats_export_btn"
}
