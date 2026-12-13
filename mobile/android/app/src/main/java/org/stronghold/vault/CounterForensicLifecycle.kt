package org.stronghold.vault

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Counter-forensic runtime monitor enforcing synchronous `< 10 ms` Rust `zeroizeNow()` upon:
 * - Dynamic USB cable / extraction attach (`android.hardware.usb.action.USB_STATE` & `UsbManager`)
 * - Screen-off (`Intent.ACTION_SCREEN_OFF`)
 * - Live `Settings.Global.ADB_ENABLED` toggle (`ContentObserver`)
 * - App backgrounding (`onStop`)
 * - `120-second` user inactivity timeout
 */
class CounterForensicLifecycle(
    private val context: Context,
    private val onZeroized: (reason: String) -> Unit
) {
    companion object {
        const val ACTION_USB_STATE = "android.hardware.usb.action.USB_STATE"
        const val INACTIVITY_TIMEOUT_MS = 120_000L
        private const val DOCUMENT_PICKER_GRACE_MS = 60_000L
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var registered = false
    private var initialUsbBroadcastIgnored = false
    private var baselineAdbEnabled: Int = readAdbEnabled()
    private var documentPickerGraceUntilElapsed: Long = 0L
    private var activityStopped: Boolean = false
    private var transferActive: Boolean = false
    private val _usbDataConnected = MutableStateFlow(false)
    val usbDataConnected: StateFlow<Boolean> = _usbDataConnected.asStateFlow()

    private val inactivityRunnable = Runnable {
        triggerImmediateZeroize("inactivity_120s")
    }

    private val pickerGraceExpiryRunnable = Runnable {
        documentPickerGraceUntilElapsed = 0L
        if (activityStopped) {
            triggerImmediateZeroize("picker_grace_expired_60s")
        }
    }

    private val eventReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            when (action) {
                Intent.ACTION_SCREEN_OFF -> {
                    triggerImmediateZeroize("screen_off")
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED,
                UsbManager.ACTION_USB_ACCESSORY_ATTACHED -> {
                    _usbDataConnected.value = true
                    triggerImmediateZeroize("usb_device_attached")
                }
                ACTION_USB_STATE -> {
                    val extras = intent.extras
                    val connected = extras?.getBoolean("connected", false) == true
                    val configured = extras?.getBoolean("configured", false) == true
                    val hostConnected = extras?.getBoolean("host_connected", false) == true
                    val active = CounterForensicTransferPolicy.isUsbDataActive(
                        connected = connected,
                        configured = configured,
                        hostConnected = hostConnected
                    )
                    _usbDataConnected.value = active
                    // Android delivers a sticky broadcast on registration; record initial USB state
                    // for the Lock-Screen warning banner without looping at launch, and wipe on any
                    // dynamic attach transition.
                    if (isInitialStickyBroadcast && !initialUsbBroadcastIgnored) {
                        initialUsbBroadcastIgnored = true
                        return
                    }
                    if (active) {
                        triggerImmediateZeroize("usb_state_attached")
                    }
                }
            }
        }
    }

    private val adbObserver = object : ContentObserver(mainHandler) {
        override fun onChange(selfChange: Boolean, uri: Uri?) {
            val current = readAdbEnabled()
            if (current == 1 && current != baselineAdbEnabled) {
                baselineAdbEnabled = current
                triggerImmediateZeroize("adb_enabled_toggled")
            } else {
                baselineAdbEnabled = current
            }
        }
    }

    fun start() {
        if (registered) return
        baselineAdbEnabled = readAdbEnabled()
        initialUsbBroadcastIgnored = false

        runCatching {
            val stickyUsb = context.registerReceiver(null, IntentFilter(ACTION_USB_STATE))
            val extras = stickyUsb?.extras
            val connected = extras?.getBoolean("connected", false) == true
            val configured = extras?.getBoolean("configured", false) == true
            val hostConnected = extras?.getBoolean("host_connected", false) == true
            _usbDataConnected.value = CounterForensicTransferPolicy.isUsbDataActive(
                connected = connected,
                configured = configured,
                hostConnected = hostConnected
            )
        }

        val filter = IntentFilter().apply {
            addAction(ACTION_USB_STATE)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED)
        }
        context.registerReceiver(eventReceiver, filter, Context.RECEIVER_NOT_EXPORTED)

        runCatching {
            context.contentResolver.registerContentObserver(
                Settings.Global.getUriFor(Settings.Global.ADB_ENABLED),
                false,
                adbObserver
            )
        }
        registered = true
        activityStopped = false
        recordUserInteraction()
    }

    fun clearAllCallbacks() {
        mainHandler.removeCallbacks(inactivityRunnable)
        mainHandler.removeCallbacks(pickerGraceExpiryRunnable)
    }

    fun stop() {
        clearAllCallbacks()
        if (!registered) return
        runCatching { context.unregisterReceiver(eventReceiver) }
        runCatching { context.contentResolver.unregisterContentObserver(adbObserver) }
        registered = false
    }

    /**
     * Grants a timer-bounded `60 s` window while Android's system SAF Document Picker is open for
     * file import/export. If the app is still stopped when the `60 s` grace elapses, the expiry
     * runnable immediately locks and zeroizes the vault.
     * Note: Screen-off, USB attach, and ADB toggles STILL wipe unconditionally even during picker flow.
     */
    fun beginSystemDocumentPickerFlow() {
        mainHandler.removeCallbacks(pickerGraceExpiryRunnable)
        documentPickerGraceUntilElapsed = SystemClock.elapsedRealtime() + DOCUMENT_PICKER_GRACE_MS
        mainHandler.postDelayed(pickerGraceExpiryRunnable, DOCUMENT_PICKER_GRACE_MS)
    }

    fun endSystemDocumentPickerFlow() {
        documentPickerGraceUntilElapsed = 0L
        mainHandler.removeCallbacks(pickerGraceExpiryRunnable)
        recordUserInteraction()
    }

    /**
     * Suspends ONLY the 120-second touch-inactivity timer while a streamed import,
     * export, or 2 GiB BLAKE3 integrity verification is actively running.
     * Power-button `SCREEN_OFF`, `onStop` backgrounding, `USB_STATE` attach, and
     * `ADB_ENABLED` still zeroize immediately!
     */
    fun setTransferActive(active: Boolean) {
        transferActive = active
        if (active) {
            mainHandler.removeCallbacks(inactivityRunnable)
        } else {
            recordUserInteraction()
        }
    }

    fun onActivityStarted() {
        activityStopped = false
    }

    fun onActivityStopped(isChangingConfigurations: Boolean) {
        if (isChangingConfigurations) return
        activityStopped = true
        val now = SystemClock.elapsedRealtime()
        if (now < documentPickerGraceUntilElapsed) {
            return
        }
        triggerImmediateZeroize("app_background_on_stop")
    }

    fun recordUserInteraction() {
        mainHandler.removeCallbacks(inactivityRunnable)
        if (!transferActive) {
            mainHandler.postDelayed(inactivityRunnable, INACTIVITY_TIMEOUT_MS)
        }
    }

    fun triggerImmediateZeroize(reason: String) {
        documentPickerGraceUntilElapsed = 0L
        transferActive = false
        clearAllCallbacks()
        // Invoke `onZeroized` FIRST so `StrongHoldViewModel` increments `uiEpoch` BEFORE
        // `StrongHoldBridge.zeroizeNow()` runs, then run an idempotent `zeroizeNow()` guard.
        onZeroized(reason)
        StrongHoldBridge.zeroizeNow()
    }

    private fun readAdbEnabled(): Int =
        runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        }.getOrDefault(0)
}
