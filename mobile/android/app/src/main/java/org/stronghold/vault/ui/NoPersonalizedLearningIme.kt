package org.stronghold.vault.ui

import android.text.InputType
import android.view.inputmethod.EditorInfo
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputMethodRequest

/**
 * Intercepts all Jetpack Compose `InputConnection` requests inside StrongHold and enforces
 * Android's platform counter-forensic IME flags (`EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`
 * and `InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS`) so system keyboards (Gboard, Samsung Keyboard,
 * AOSP IME) are instructed never to persist typed words or passphrases into personalized
 * dictionary caches.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun NoPersonalizedLearningImeScope(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            val hardenedRequest = PlatformTextInputMethodRequest { outAttrs ->
                val connection = request.createInputConnection(outAttrs)
                outAttrs.imeOptions =
                    outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                if ((outAttrs.inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT) {
                    outAttrs.inputType =
                        outAttrs.inputType or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                }
                connection
            }
            nextHandler.startInputMethod(hardenedRequest)
        },
        content = content
    )
}
