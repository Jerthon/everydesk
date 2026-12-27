package org.everydesk.client

import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager

/**
 * Foco do áudio enquanto o som do computador remoto sai aqui (T-271). Quem toca é o núcleo, pelo AAudio, e o Android
 * não baixa nem cala esse som sozinho: o volume que cada mudança de foco pede vai para lá.
 */
class AudioFocus(
    private val manager: AudioManager,
) {
    var onVolume: ((Int) -> Unit)? = null

    private var request: AudioFocusRequest? = null

    /** Repetido, só pede de novo o foco que outro aplicativo tomou de vez. */
    fun hold(on: Boolean) {
        if (!on) {
            release()
            return
        }
        if (request != null) {
            return
        }
        val asked =
            AudioFocusRequest
                .Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK)
                .setAudioAttributes(
                    AudioAttributes
                        .Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                        .build(),
                )
                // Numa ligação o foco não vem agora: vem quando ela acabar.
                .setAcceptsDelayedFocusGain(true)
                .setOnAudioFocusChangeListener(::changed)
                .build()
        request = asked
        when (manager.requestAudioFocus(asked)) {
            AudioManager.AUDIOFOCUS_REQUEST_GRANTED -> onVolume?.invoke(FULL)
            AudioManager.AUDIOFOCUS_REQUEST_DELAYED -> onVolume?.invoke(SILENT)
            else -> {
                request = null
                onVolume?.invoke(SILENT)
            }
        }
    }

    private fun changed(change: Int) {
        when (change) {
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> onVolume?.invoke(DUCKED)
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> onVolume?.invoke(SILENT)
            AudioManager.AUDIOFOCUS_LOSS -> {
                release()
                onVolume?.invoke(SILENT)
            }
            else -> onVolume?.invoke(FULL)
        }
    }

    private fun release() {
        request?.let { manager.abandonAudioFocusRequest(it) }
        request = null
    }

    private companion object {
        const val FULL = 100
        const val DUCKED = 20
        const val SILENT = 0
    }
}
