package org.everydesk.client

import android.content.Context

// Implementada em crates/everydesk-ffi/src/android.rs; o nome da classe e a assinatura fazem parte da ponte.
object NativeBridge {
    init {
        System.loadLibrary("everydesk_ffi")
    }

    @JvmStatic
    external fun init(context: Context, filesDir: String)
}
