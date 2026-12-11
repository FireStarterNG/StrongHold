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
    private var transferActive: Boolean = false

    private val inactivityRunnable = Runnable {
        triggerImmediateZeroize("inactivity_120s")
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
                    triggerImmediateZeroize("usb_device_attached")
                }
                ACTION_USB_STATE -> {
                    // Android delivers a sticky broadcast on registration; ignore the sticky snapshot
                    // if already tethered at registration, and wipe on any active data/adb transition.
                    if (isInitialStickyBroadcast && !initialUsbBroadcastIgnored) {
                        initialUsbBroadcastIgnored = true
                        return
                    }
                    val extras = intent.extras
                    val connected = extras?.getBoolean("connected", false) == true
                    val configured = extras?.getBoolean("configured", false) == true
                    val hostConnected = extras?.getBoolean("host_connected", false) == true
                    if (connected || configured || hostConnected) {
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
        recordUserInteraction()
    }

    fun stop() {
        mainHandler.removeCallbacks(inactivityRunnable)
        if (!registered) return
        runCatching { context.unregisterReceiver(eventReceiver) }
        runCatching { context.contentResolver.unregisterContentObserver(adbObserver) }
        registered = false
    }

    /**
     * Grants a bounded window while Android's system SAF Document Picker is open for file import/export.
     * Note: Screen-off, USB attach, and ADB toggles STILL wipe unconditionally even during picker flow.
     */
    fun beginSystemDocumentPickerFlow() {
        documentPickerGraceUntilElapsed = SystemClock.elapsedRealtime() + DOCUMENT_PICKER_GRACE_MS
    }

    fun endSystemDocumentPickerFlow() {
        documentPickerGraceUntilElapsed = 0L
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

    fun onActivityStopped(isChangingConfigurations: Boolean) {
        if (isChangingConfigurations) return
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
        mainHandler.removeCallbacks(inactivityRunnable)
        StrongHoldBridge.zeroizeNow()
        onZeroized(reason)
    }

    private fun readAdbEnabled(): Int =
        runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        }.getOrDefault(0)
}
